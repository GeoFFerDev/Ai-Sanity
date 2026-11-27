import os from "node:os";
import path from "node:path";
import { EXIT_CODES, GATE_CODES, SanityGateError } from "../core/errors.mjs";
import { stripBom } from "../core/digest.mjs";
import { createEngine } from "../core/guards.mjs";

function resolveHomeDir(homeDir) {
  return homeDir || process.env.AISANITY_HOME || path.join(os.homedir(), ".ai-sanity");
}

function inferCursorFileEditTool(payload) {
  if (payload?.tool_name) return String(payload.tool_name);
  if (typeof payload?.old_string === "string" && payload.old_string.length > 0) {
    return "edit";
  }
  if (
    Array.isArray(payload?.edits) &&
    payload.edits.some((item) => item && typeof item.old_string === "string" && item.old_string.length > 0)
  ) {
    return "edit";
  }
  return "write";
}

export function runJsonHook({ provider = "claude", stdinText = "", cwd, homeDir } = {}) {
  const normProvider = String(provider || "claude")
    .trim()
    .toLowerCase();
  const cleaned = stripBom(stdinText ?? "").trim();
  if (!cleaned) {
    return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
  }

  let payload;
  try {
    payload = JSON.parse(cleaned);
  } catch {
    return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
  }

  let engine = null;
  try {
    engine = createEngine({ homeDir: resolveHomeDir(homeDir) });
    const rawEvent = String(
      payload.hook_event_name ?? payload.event ?? payload.phase ?? payload.type ?? "",
    ).trim();
    const evLower = rawEvent.toLowerCase();

    const effectiveCwd =
      payload.cwd ??
      payload.workdir ??
      (Array.isArray(payload.workspace_roots) && payload.workspace_roots[0]
        ? payload.workspace_roots[0]
        : null) ??
      cwd ??
      process.cwd();

    const sessionId = String(
      payload.session_id ??
        payload.conversation_id ??
        payload.thread_id ??
        payload.sessionId ??
        "default",
    );
    const agentId = String(
      payload.agent_id ??
        payload.subagent_id ??
        payload.agent_type ??
        payload.agent ??
        payload.agentId ??
        "main",
    );
    const parentSessionId = payload.parent_session_id ?? payload.parentSessionId ?? null;
    const parentAgentId = payload.parent_agent_id ?? payload.parentAgentId ?? null;

    const baseCtx = {
      workspaceCwd: effectiveCwd,
      sessionId,
      agentId,
      parentSessionId,
      parentAgentId,
      host: normProvider,
    };

    // Pre-tool interception (Claude PreToolUse, Cursor before*, Codex pre_tool_use)
    if (
      evLower === "pretooluse" ||
      evLower === "pre_tool_use" ||
      evLower === "before_tool" ||
      evLower === "beforetool"
    ) {
      const toolName = payload.tool_name ?? payload.tool ?? payload.name ?? "";
      const toolInput = payload.tool_input ?? payload.input ?? payload.args ?? payload;
      engine.beforeTool({ ...baseCtx, toolName, input: toolInput });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "beforeshellexecution") {
      const toolName = payload.tool_name ?? "bash";
      const toolInput = payload.tool_input ?? { command: payload.command ?? "" };
      engine.beforeTool({ ...baseCtx, toolName, input: toolInput });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "beforefileedit") {
      const filePath =
        payload.file_path ?? payload.path ?? payload.filePath ?? payload.target_file ?? null;
      const toolName = inferCursorFileEditTool(payload);
      const toolInput = payload.tool_input ?? {
        file_path: filePath,
        edits: payload.edits,
        content: payload.content,
      };
      engine.beforeTool({ ...baseCtx, toolName, input: toolInput });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "beforereadfile" || evLower === "beforetabfileread") {
      const filePath = payload.file_path ?? payload.path ?? payload.filePath ?? null;
      engine.beforeTool({ ...baseCtx, toolName: "read", input: { file_path: filePath } });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    // Post-tool observation & vitals sync
    if (
      evLower === "posttooluse" ||
      evLower === "post_tool_use" ||
      evLower === "after_tool" ||
      evLower === "aftertool" ||
      evLower === "posttoolusefailure" ||
      evLower === "post_tool_use_failure"
    ) {
      const toolName = payload.tool_name ?? payload.tool ?? payload.name ?? "";
      const toolInput = payload.tool_input ?? payload.input ?? payload.args ?? payload;
      const resp =
        payload.tool_response ?? payload.tool_output ?? payload.output ?? payload.result ?? null;
      const exitCode =
        payload.exit_code ??
        payload.exitCode ??
        (resp && typeof resp === "object" ? resp.exit_code ?? resp.exitCode : undefined);
      const isError =
        evLower.includes("failure") ||
        payload.is_error === true ||
        payload.isError === true ||
        Boolean(payload.error) ||
        (resp &&
          typeof resp === "object" &&
          (resp.is_error === true || resp.isError === true || Boolean(resp.error))) ||
        (exitCode !== undefined && exitCode !== null && Number(exitCode) !== 0);
      const errorText =
        payload.error_message ??
        (typeof payload.error === "string" ? payload.error : payload.error?.message) ??
        (resp && typeof resp === "object"
          ? typeof resp.error === "string"
            ? resp.error
            : resp.stderr
          : undefined);

      engine.afterTool({
        ...baseCtx,
        toolName,
        input: toolInput,
        output: resp,
        exitCode,
        isError,
        status: isError ? "error" : "completed",
        errorText: isError ? errorText || "tool failed" : undefined,
      });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "aftershellexecution") {
      const exitCode = payload.exit_code ?? payload.exitCode ?? 0;
      const isError = Number(exitCode) !== 0 || Boolean(payload.error);
      engine.afterTool({
        ...baseCtx,
        toolName: "bash",
        input: { command: payload.command ?? "" },
        output: payload.output,
        exitCode,
        isError,
        status: isError ? "error" : "completed",
      });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "afterfileedit") {
      const filePath =
        payload.file_path ?? payload.path ?? payload.filePath ?? payload.target_file ?? null;
      engine.afterTool({
        ...baseCtx,
        toolName: payload.tool_name ?? "edit",
        input: { file_path: filePath, edits: payload.edits },
        status: "completed",
      });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    if (evLower === "afterreadfile") {
      const filePath = payload.file_path ?? payload.path ?? payload.filePath ?? null;
      engine.afterTool({
        ...baseCtx,
        toolName: "read",
        input: { file_path: filePath },
        status: "completed",
      });
      return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
    }

    // Session & subagent startup knowledge capsule injection (without compaction)
    if (
      evLower === "sessionstart" ||
      evLower === "session_start" ||
      evLower === "subagentstart" ||
      evLower === "subagent_start"
    ) {
      engine.ledger.ensureAgentSession(baseCtx);
      const capsule = engine.buildKnowledgeCapsule(baseCtx);
      return { exitCode: EXIT_CODES.OK, stdout: capsule ? `${capsule}\n` : "", stderr: "" };
    }

    // User prompt URL harvesting + high-load/strained recall
    if (
      evLower === "userpromptsubmit" ||
      evLower === "user_prompt_submit" ||
      evLower === "beforesubmitprompt" ||
      evLower === "before_submit_prompt"
    ) {
      const promptText = String(
        payload.prompt ?? payload.user_prompt ?? payload.text ?? payload.message ?? "",
      );
      if (promptText) {
        engine.harvestPromptKnowledge({ ...baseCtx, text: promptText });
      }
      const blocks = [
        engine.buildWorkingMemoryBlock(baseCtx),
        engine.buildContextNudge(baseCtx),
      ].filter(Boolean);
      return {
        exitCode: EXIT_CODES.OK,
        stdout: blocks.length > 0 ? `${blocks.join("\n")}\n` : "",
        stderr: "",
      };
    }

    // Compaction anchor injection
    if (evLower === "precompact" || evLower === "pre_compact" || evLower === "compacting") {
      const anchors = engine.buildCompactionInjection(baseCtx);
      return { exitCode: EXIT_CODES.OK, stdout: `${anchors}\n`, stderr: "" };
    }

    return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
  } catch (err) {
    if (
      err instanceof SanityGateError ||
      err?.code === GATE_CODES.TAMPERED ||
      err?.code === GATE_CODES.PROTECTED_PATH
    ) {
      return {
        exitCode: EXIT_CODES.HOOK_DENY,
        stdout: "",
        stderr: `${err.message}\n`,
      };
    }
    return { exitCode: EXIT_CODES.OK, stdout: "", stderr: "" };
  } finally {
    engine?.close();
  }
}
