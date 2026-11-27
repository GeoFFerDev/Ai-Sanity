import os from "node:os";
import path from "node:path";
import { createEngine } from "../core/guards.mjs";

const MAX_PENDING_CALLS = 512;

function resolveHomeDir(homeDir) {
  return homeDir || process.env.AISANITY_HOME || path.join(os.homedir(), ".ai-sanity");
}

function buildPluginTools(engine, defaultCwd) {
  const resolveToolCtx = (input, toolCtx) => ({
    cwd: toolCtx?.directory ?? toolCtx?.cwd ?? input?.cwd ?? defaultCwd,
    sessionId:
      toolCtx?.sessionID ?? toolCtx?.sessionId ?? input?.sessionId ?? input?.sessionID ?? "default",
    agentId:
      toolCtx?.agent ?? toolCtx?.agentID ?? toolCtx?.agentId ?? input?.agentId ?? "main",
  });

  return [
    {
      name: "vitals",
      description:
        "Inspect current Ai-Sanity score (S, x, c, u), load band, active pins, and optional knowledge recall.",
      parameters: {
        type: "object",
        properties: {
          sessionId: { type: "string" },
          agentId: { type: "string" },
          query: { type: "string" },
          brief: { type: "boolean" },
        },
      },
      async execute(input = {}, toolCtx = {}) {
        const { cwd, sessionId, agentId } = resolveToolCtx(input, toolCtx);
        const base = input?.brief
          ? engine.getBrief({ workspaceCwd: cwd, sessionId, agentId, host: "opencode" })
          : engine.getStatus({ workspaceCwd: cwd, sessionId, agentId, host: "opencode" });
        const payload =
          typeof input?.query === "string" && input.query.trim().length > 0
            ? { ...base, recall: engine.recall({ workspaceCwd: cwd, query: input.query }) }
            : base;
        return { content: JSON.stringify(payload) };
      },
    },
    {
      name: "pin",
      description: "Pin a critical URL, architectural rule, or verified fact to survive compaction.",
      parameters: {
        type: "object",
        properties: {
          kind: { type: "string", enum: ["url", "rule", "fact"] },
          content: { type: "string" },
          global: { type: "boolean" },
        },
        required: ["kind", "content"],
      },
      async execute(input = {}, toolCtx = {}) {
        const { cwd, agentId } = resolveToolCtx(input, toolCtx);
        const kind = String(input?.kind ?? "").trim();
        const content = String(input?.content ?? "").trim();
        if (!["url", "rule", "fact"].includes(kind) || !content) {
          throw new Error("Invalid pin input: kind ('url'|'rule'|'fact') and non-empty content are required.");
        }
        const workspaceId = input?.global ? null : engine.ledger.resolveWorkspace(cwd).workspaceId;
        const row = engine.ledger.addPin({
          workspaceId,
          kind,
          content,
          createdBy: agentId || "opencode",
        });
        return {
          content: JSON.stringify({
            ok: true,
            pinId: row.pin_id,
            kind: row.kind,
            scope: row.workspace_id ? "workspace" : "global",
            content: row.content,
          }),
        };
      },
    },
    {
      name: "heal",
      description: "Re-synchronize stale file observations with current disk digests.",
      parameters: {
        type: "object",
        properties: {
          sessionId: { type: "string" },
          agentId: { type: "string" },
        },
      },
      async execute(input = {}, toolCtx = {}) {
        const { cwd, sessionId, agentId } = resolveToolCtx(input, toolCtx);
        const res = engine.healAgent({
          workspaceCwd: cwd,
          sessionId,
          agentId,
          host: "opencode",
        });
        return { content: JSON.stringify(res) };
      },
    },
    {
      name: "handoff_check",
      description: "Check whether all workspace file mutations since the last verify_pass are verified.",
      parameters: {
        type: "object",
        properties: {},
      },
      async execute(input = {}, toolCtx = {}) {
        const { cwd } = resolveToolCtx(input, toolCtx);
        const res = engine.handoffCheck(cwd);
        return { content: JSON.stringify(res) };
      },
    },
  ].map((def) => ({ ...def, input: def.parameters }));
}

function extractEventMeta(ev, baseCwd) {
  return {
    workspaceCwd: ev?.directory ?? ev?.cwd ?? ev?.workspaceCwd ?? ev?.location?.directory ?? baseCwd,
    sessionId: ev?.sessionID ?? ev?.sessionId ?? ev?.session_id ?? "default",
    agentId: ev?.agent ?? ev?.agentID ?? ev?.agentId ?? ev?.agent_id ?? "main",
    parentSessionId: ev?.parentSessionID ?? ev?.parentSessionId ?? ev?.parent_session_id ?? null,
    parentAgentId: ev?.parentAgentID ?? ev?.parentAgentId ?? ev?.parent_agent_id ?? null,
    host: "opencode",
  };
}

function rememberCallArgs(pendingCalls, callId, rawInput) {
  if (!callId) return;
  if (pendingCalls.size >= MAX_PENDING_CALLS) {
    const oldest = pendingCalls.keys().next().value;
    if (oldest !== undefined) pendingCalls.delete(oldest);
  }
  pendingCalls.set(callId, rawInput);
}

export function createOpenCodePlugin({ homeDir, workspaceCwd } = {}) {
  return {
    id: "ai-sanity",

    async setup(ctx = {}) {
      // The live 2.4.1 host exposes the workspace as ctx.location.directory and
      // does NOT set ctx.directory. Falling through to process.cwd() silently
      // pointed the engine at whatever directory the CLI was started from.
      const baseCwd =
        workspaceCwd ||
        ctx?.location?.directory ||
        ctx?.location?.project?.directory ||
        ctx?.directory ||
        ctx?.worktree ||
        ctx?.cwd ||
        process.cwd();
      const engine = createEngine({ homeDir: resolveHomeDir(homeDir) });
      const pendingCalls = new Map();
      const eventController = new AbortController();

      const safeAppLog = (level, message, extra = {}) => {
        try {
          ctx?.app?.log?.({
            body: { service: "ai-sanity-observer", level, message, extra },
          });
        } catch {
          // Never break host execution on log failures.
        }
      };

      if (typeof ctx?.tool?.hook === "function") {
        await ctx.tool.hook("execute.before", (ev = {}, output) => {
          const meta = extractEventMeta(ev, baseCwd);
          const toolName = ev?.tool ?? ev?.toolName ?? ev?.name ?? "";
          const rawInput = ev?.input ?? ev?.args ?? output?.args ?? ev?.output?.args ?? {};
          const callId = ev?.callID ?? ev?.callId ?? null;
          rememberCallArgs(pendingCalls, callId, rawInput);
          try {
            engine.beforeTool({
              ...meta,
              toolName,
              input: rawInput,
              output: output ?? ev?.output,
            });
          } catch (err) {
            if (callId) pendingCalls.delete(callId);
            safeAppLog("warn", String(err?.message ?? err), {
              sessionId: meta.sessionId,
              agentId: meta.agentId,
              toolName,
            });
            throw err;
          }
        });

        await ctx.tool.hook("execute.after", (ev = {}, output) => {
          const meta = extractEventMeta(ev, baseCwd);
          const toolName = ev?.tool ?? ev?.toolName ?? ev?.name ?? "";
          const callId = ev?.callID ?? ev?.callId ?? null;
          const cachedInput = callId ? pendingCalls.get(callId) : undefined;
          if (callId) pendingCalls.delete(callId);

          const rawInput =
            ev?.input ?? ev?.args ?? output?.args ?? ev?.output?.args ?? cachedInput ?? {};
          const toolOutput = output?.output ?? ev?.output ?? output?.result ?? ev?.result;
          const exitCode =
            ev?.exitCode ??
            ev?.metadata?.exitCode ??
            ev?.metadata?.exit ??
            output?.exitCode ??
            output?.metadata?.exitCode ??
            output?.metadata?.exit ??
            ev?.output?.metadata?.exitCode ??
            ev?.output?.metadata?.exit ??
            undefined;
          const error = ev?.error ?? output?.error ?? ev?.output?.error ?? undefined;
          const errorText =
            ev?.errorText ??
            output?.errorText ??
            (typeof error === "string" ? error : error?.message) ??
            undefined;
          const status = ev?.status ?? output?.status ?? (error ? "error" : undefined);
          const isError = ev?.isError ?? output?.isError ?? Boolean(error);

          engine.afterTool({
            ...meta,
            toolName,
            input: rawInput,
            output: toolOutput,
            status,
            isError,
            error,
            errorText,
            exitCode,
          });
        });
      }

      if (typeof ctx?.tool?.transform === "function") {
        await ctx.tool.transform((registry) => {
          // Documented V2 ToolEditor: namespace({name, description}) returns
          // nothing, and definitions are added with editor.add(). Fall back to
          // a scoped editor only if a host actually provides one.
          let target = registry;
          try {
            const scoped =
              typeof registry?.namespace === "function"
                ? registry.namespace({ name: "aisanity", description: "Ai-Sanity cognitive vitals" })
                : null;
            if (scoped && typeof scoped.add === "function") target = scoped;
          } catch {
            target = registry;
          }
          if (typeof target?.add === "function") {
            for (const def of buildPluginTools(engine, baseCwd)) {
              target.add(def);
            }
          }
        });
      }

      if (typeof ctx?.session?.hook === "function") {
        // Registering an unsupported hook name could reject setup() and take
        // the ENTIRE plugin down with it — including the pre-tool gate that is
        // the whole point. Each optional hook is therefore isolated: if the
        // host refuses it, we lose that anchor and keep the gate.
        const safeHook = async (name, fn) => {
          try {
            await ctx.session.hook(name, fn);
            return true;
          } catch (err) {
            try {
              process.stderr.write(`[ai-sanity] optional hook "${name}" unavailable: ${err?.message ?? err}\n`);
            } catch {
              // Never let diagnostics break setup.
            }
            return false;
          }
        };

        await safeHook("prompt", (ev = {}, output) => {
          try {
            const meta = extractEventMeta(ev, baseCwd);
            const partsText = Array.isArray(output?.parts)
              ? output.parts.map((p) => p?.text ?? "").join("\n")
              : Array.isArray(ev?.parts)
                ? ev.parts.map((p) => p?.text ?? "").join("\n")
                : "";
            const text = String(ev?.prompt?.text ?? ev?.text ?? partsText ?? "");
            if (text) {
              engine.harvestPromptKnowledge({ ...meta, text });
            }
          } catch {
            // Fail-open on prompt harvesting.
          }
        });

        await safeHook("context", (ev = {}, output) => {
          try {
            const meta = extractEventMeta(ev, baseCwd);
            const blocks = [
              engine.buildKnowledgeCapsule(meta),
              engine.buildWorkingMemoryBlock(meta),
              engine.buildContextNudge(meta),
              engine.consumeObserverAlert(meta),
            ].filter(Boolean);
            for (const text of blocks) {
              if (Array.isArray(ev?.system)) {
                ev.system.push({ type: "text", text });
              } else if (Array.isArray(output?.system)) {
                output.system.push({ type: "text", text });
              }
            }
          } catch {
            // Fail-open on unexpected session context errors.
          }
        });

        await safeHook("compaction", (ev = {}, output) => {
          try {
            const anchors = engine.buildCompactionInjection(extractEventMeta(ev, baseCwd));
            if (Array.isArray(ev?.system)) {
              ev.system.push({ type: "text", text: anchors });
            } else if (Array.isArray(ev?.context)) {
              ev.context.push({ type: "text", text: anchors });
            } else if (Array.isArray(output?.context)) {
              output.context.push(anchors);
            } else if (Array.isArray(output?.system)) {
              output.system.push({ type: "text", text: anchors });
            }
          } catch {
            // Fail-open on unexpected compaction errors.
          }
        });
      }

      if (typeof ctx?.event?.subscribe === "function") {
        void (async () => {
          try {
            for await (const event of ctx.event.subscribe({ signal: eventController.signal })) {
              if (!event || typeof event !== "object") continue;
              if (event.type === "session.idle") {
                const info = event.data ?? event.properties ?? event.session ?? event;
                const idleSession = String(info?.id ?? info?.sessionID ?? event.sessionID ?? "default");
                const idleAgent = String(info?.agent ?? event.agent ?? "main");
                const hc = engine.handoffCheck(baseCwd);
                const subLeftUnverified = hc.unverifiedMutations.filter(
                  (m) =>
                    m.sessionId === idleSession &&
                    m.agentId !== "main" &&
                    m.agentId !== "build",
                );
                if (subLeftUnverified.length > 0) {
                  engine.ledger.recordIncident({
                    workspaceId: hc.workspaceId,
                    sessionId: idleSession,
                    agentId: idleAgent,
                    host: "opencode",
                    severity: "warn",
                    code: "UNVERIFIED_SUBAGENT",
                    summary: `Subagent '${idleAgent}' went idle leaving ${subLeftUnverified.length} unverified file mutation(s) (${subLeftUnverified.map((m) => m.relPath).slice(0, 3).join(", ")}).`,
                    action: "Run 'aisanity handoff-check' and 'aisanity verify -- <test-cmd>' before accepting subagent output.",
                    detail: { files: subLeftUnverified.map((m) => m.relPath) },
                  });
                  safeAppLog("warn", `Subagent ${idleAgent} left unverified mutations`, {
                    sessionId: idleSession,
                    files: subLeftUnverified.map((m) => m.relPath),
                  });
                }
              }
            }
          } catch {
            // Aborting subscription on unload is expected.
          }
        })();
      }

      return () => {
        try {
          eventController.abort();
        } catch {
          // Ignore abort errors.
        }
        engine.close();
      };
    },

    async server(input = {}) {
      const baseCwd =
        workspaceCwd || input?.directory || input?.worktree || input?.cwd || process.cwd();
      const engine = createEngine({ homeDir: resolveHomeDir(homeDir) });
      const pendingCalls = new Map();

      const safeAppLog = (level, message, extra = {}) => {
        try {
          input?.client?.app?.log?.({
            body: { service: "ai-sanity-observer", level, message, extra },
          });
        } catch {
          // Never break host execution on log failures.
        }
      };

      return {
        "tool.execute.before": (ev = {}, output) => {
          const meta = extractEventMeta(ev, baseCwd);
          const toolName = ev?.tool ?? ev?.toolName ?? ev?.name ?? "";
          const rawInput = output?.args ?? ev?.output?.args ?? ev?.args ?? ev?.input ?? {};
          const callId = ev?.callID ?? ev?.callId ?? null;
          rememberCallArgs(pendingCalls, callId, rawInput);
          try {
            engine.beforeTool({
              ...meta,
              toolName,
              input: rawInput,
              output: output ?? ev?.output,
            });
          } catch (err) {
            if (callId) pendingCalls.delete(callId);
            safeAppLog("warn", String(err?.message ?? err), {
              sessionId: meta.sessionId,
              agentId: meta.agentId,
              toolName,
            });
            throw err;
          }
        },

        "tool.execute.after": (ev = {}, output) => {
          const meta = extractEventMeta(ev, baseCwd);
          const toolName = ev?.tool ?? ev?.toolName ?? ev?.name ?? "";
          const callId = ev?.callID ?? ev?.callId ?? null;
          const cachedInput = callId ? pendingCalls.get(callId) : undefined;
          if (callId) pendingCalls.delete(callId);

          const rawInput =
            ev?.args ?? ev?.input ?? output?.args ?? ev?.output?.args ?? cachedInput ?? {};
          const toolOutput = output?.output ?? ev?.output ?? output?.result ?? ev?.result;
          const exitCode =
            output?.metadata?.exitCode ??
            output?.metadata?.exit ??
            ev?.metadata?.exitCode ??
            ev?.metadata?.exit ??
            output?.exitCode ??
            ev?.exitCode ??
            undefined;
          const error = output?.error ?? ev?.error ?? undefined;
          const errorText =
            output?.errorText ??
            ev?.errorText ??
            (typeof error === "string" ? error : error?.message) ??
            undefined;
          const status = output?.status ?? ev?.status ?? (error ? "error" : undefined);
          const isError = output?.isError ?? ev?.isError ?? Boolean(error);

          engine.afterTool({
            ...meta,
            toolName,
            input: rawInput,
            output: toolOutput,
            status,
            isError,
            error,
            errorText,
            exitCode,
          });
        },

        "chat.message": (ev = {}, output) => {
          try {
            const meta = extractEventMeta(ev, baseCwd);
            const partsText = Array.isArray(output?.parts)
              ? output.parts.map((p) => p?.text ?? "").join("\n")
              : "";
            const text = String(output?.message?.text ?? partsText ?? "");
            if (text) {
              engine.harvestPromptKnowledge({ ...meta, text });
            }
          } catch {
            // Fail-open.
          }
        },

        "experimental.chat.system.transform": (ev = {}, output) => {
          try {
            const meta = extractEventMeta(ev, baseCwd);
            const blocks = [
              engine.buildKnowledgeCapsule(meta),
              engine.buildWorkingMemoryBlock(meta),
              engine.buildContextNudge(meta),
              engine.consumeObserverAlert(meta),
            ].filter(Boolean);
            for (const text of blocks) {
              if (Array.isArray(output?.system)) {
                output.system.push(text);
              } else if (Array.isArray(ev?.system)) {
                ev.system.push(text);
              }
            }
          } catch {
            // Fail-open.
          }
        },

        "experimental.session.compacting": (ev = {}, output) => {
          try {
            const anchors = engine.buildCompactionInjection(extractEventMeta(ev, baseCwd));
            if (Array.isArray(output?.context)) {
              output.context.push(anchors);
            } else if (Array.isArray(output?.system)) {
              output.system.push(anchors);
            } else if (Array.isArray(ev?.context)) {
              ev.context.push(anchors);
            } else if (Array.isArray(ev?.system)) {
              ev.system.push(anchors);
            }
          } catch {
            // Fail-open.
          }
        },

        dispose() {
          engine.close();
        },
      };
    },
  };
}

export default createOpenCodePlugin();
