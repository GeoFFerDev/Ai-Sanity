import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "./errors.mjs";
import { canonicalizePath, computeFileDigest, toWorkspaceRelPath } from "./digest.mjs";
import { openLedger } from "./ledger.mjs";
import { checkWorkspaceHandoff, deriveAgentVitals } from "./vitals.mjs";

const READ_TOOLS = new Set([
  "read",
  "read_file",
  "readfile",
  "view",
  "view_file",
  "cat",
  "notebookread",
  "read_notebook",
]);

const WRITE_TOOLS = new Set([
  "write",
  "write_file",
  "writefile",
  "create_file",
  "create",
  "save_file",
]);

const EDIT_TOOLS = new Set([
  "edit",
  "edit_file",
  "str_replace",
  "str_replace_editor",
  "str_replace_based_edit_tool",
  "replace_file_content",
  "multi_replace_file_content",
  "multiedit",
  "multi_edit",
  "patch",
  "apply_patch",
  "notebookedit",
  "delete",
  "delete_file",
  "remove_file",
]);

const SHELL_TOOLS = new Set([
  "bash",
  "sh",
  "zsh",
  "pwsh",
  "powershell",
  "cmd",
  "shell",
  "run_command",
  "execute_command",
  "terminal",
  "exec",
]);

const BREAKER_ALLOWED_OTHER_TOOLS = new Set([
  "list",
  "ls",
  "list_dir",
  "glob",
  "find_by_name",
  "grep",
  "grep_search",
  "search",
  "codesearch",
  "lsp",
  "todoread",
  "webfetch",
  "vitals",
  "pin",
  "pins",
  "heal",
  "handoff_check",
]);

const MAX_NUDGE_CHARS = 280;

function canonicalJson(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Buffer.isBuffer(value)) return JSON.stringify(value.toString("base64"));
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  }
  return `{${pairs.join(",")}}`;
}

function unwrapInputEnvelope(rawInput) {
  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return {};
  }
  if (rawInput.input && typeof rawInput.input === "object" && !Array.isArray(rawInput.input)) {
    return rawInput.input;
  }
  if (rawInput.args && typeof rawInput.args === "object" && !Array.isArray(rawInput.args)) {
    return rawInput.args;
  }
  if (
    rawInput.tool_input &&
    typeof rawInput.tool_input === "object" &&
    !Array.isArray(rawInput.tool_input)
  ) {
    return rawInput.tool_input;
  }
  return rawInput;
}

function extractPatchTarget(patchText) {
  if (typeof patchText !== "string") return null;
  const match = patchText.match(/^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+)$/m);
  return match ? match[1].trim() : null;
}

export function normalizeToolTarget(toolName, rawInput) {
  const normName = String(toolName ?? "")
    .trim()
    .toLowerCase();
  const unwrapped = unwrapInputEnvelope(rawInput);

  let kind = "other";
  if (READ_TOOLS.has(normName)) {
    kind = "read";
  } else if (WRITE_TOOLS.has(normName)) {
    kind = "write";
  } else if (EDIT_TOOLS.has(normName)) {
    kind = "edit";
  } else if (SHELL_TOOLS.has(normName)) {
    kind = "shell";
  }

  let rawPath =
    unwrapped.path ??
    unwrapped.filePath ??
    unwrapped.file_path ??
    unwrapped.target_file ??
    unwrapped.notebook_path ??
    null;

  if (rawPath == null && kind === "edit") {
    rawPath = extractPatchTarget(unwrapped.patchText ?? unwrapped.patch);
  }

  const pathArg =
    rawPath !== null && rawPath !== undefined && String(rawPath).trim() !== ""
      ? String(rawPath)
      : null;

  const rawCmd =
    unwrapped.command ??
    unwrapped.cmd ??
    (kind === "shell" && Array.isArray(unwrapped.args) ? unwrapped.args.join(" ") : null);
  const command =
    kind === "shell" && rawCmd !== null && rawCmd !== undefined ? String(rawCmd) : null;

  const canonicalObj = { ...unwrapped };
  if (pathArg !== null) {
    delete canonicalObj.filePath;
    delete canonicalObj.file_path;
    delete canonicalObj.target_file;
    canonicalObj.path = pathArg.replace(/\\/g, "/");
  }

  const serialized = canonicalJson(canonicalObj);
  const callSig = crypto
    .createHash("sha256")
    .update(`${normName}\0${serialized}`)
    .digest("hex");
  const byteEstimate = Buffer.byteLength(normName, "utf8") + Buffer.byteLength(serialized, "utf8");

  return {
    kind,
    pathArg,
    command,
    callSig,
    byteEstimate,
  };
}

function hasUnsafeShellRedirectsOrSubshells(cmd) {
  let inSingle = false;
  let inDouble = false;
  const strippedSafeRedirects = cmd
    .replace(/\b[12]?>&[12]\b/g, " ")
    .replace(/(?:&|[12])?>\s*(?:\/dev\/null|\$null)\b/gi, " ");

  for (let i = 0; i < strippedSafeRedirects.length; i++) {
    const ch = strippedSafeRedirects[i];
    if (ch === "\\" && !inSingle) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle) {
      if (ch === "`") return true;
      if (ch === "$" && strippedSafeRedirects[i + 1] === "(") return true;
    }
    if (!inSingle && !inDouble && ch === ">") {
      return true;
    }
  }
  return false;
}

function splitShellSegments(cmd) {
  const segments = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (ch === "\\" && !inSingle) {
      cur += ch + (cmd[i + 1] ?? "");
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === ";" || ch === "\n" || ch === "\r") {
        if (cur.trim()) segments.push(cur.trim());
        cur = "";
        continue;
      }
      if ((ch === "&" && cmd[i + 1] === "&") || (ch === "|" && cmd[i + 1] === "|")) {
        if (cur.trim()) segments.push(cur.trim());
        cur = "";
        i += 1;
        continue;
      }
      if (ch === "|") {
        if (cur.trim()) segments.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function normalizeSegmentHead(seg) {
  let s = seg.trim();
  // Strip PowerShell call operator `& `
  s = s.replace(/^&\s+/, "");
  // Strip POSIX inline env assignments: KEY=VAL cmd ...
  while (/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+/.test(s)) {
    s = s.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+/, "");
  }
  // Normalize quoted executable path to basename + rest (e.g. "C:\...\opencode-cli.exe" test ...)
  const quotedExec = s.match(/^["']([^"']+)["'](\s+.*|$)/);
  if (quotedExec) {
    const base = path.basename(quotedExec[1]);
    s = `${base}${quotedExec[2]}`;
  } else {
    const bareExec = s.match(/^([^\s"']+)(\s+.*|$)/);
    if (bareExec && (bareExec[1].includes("/") || bareExec[1].includes("\\"))) {
      const base = path.basename(bareExec[1]);
      s = `${base}${bareExec[2]}`;
    }
  }
  return s.trim();
}

function isPureEnvOrCdSegment(seg) {
  const s = seg.trim();
  if (/^\$env:[A-Za-z_][A-Za-z0-9_]*\s*=/.test(s)) return true;
  if (/^(?:export|set)\s+[A-Za-z_][A-Za-z0-9_]*=/.test(s)) return true;
  if (/^(?:cd|pushd|popd|Set-Location)\b/i.test(s)) return true;
  return false;
}

function isSingleVerificationSegment(rawSeg) {
  const s = normalizeSegmentHead(rawSeg);
  if (!s) return false;

  // Reject mutating autofix flags on linters/formatters
  if (/(?:^|\s)(?:--fix|--write|--apply|--update|-u)(?:\s|$)/.test(s)) {
    return false;
  }

  if (/^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+(?:verify|handoff-check|selftest)\b/i.test(s)) {
    return true;
  }
  if (/^node(?:\.exe)?\s+(?:[^\s]+\s+)*--test(?:\s|$)/i.test(s)) {
    return true;
  }
  if (/^opencode(?:-cli)?(?:\.exe)?\s+test(?:\s|$)/i.test(s)) {
    return true;
  }
  if (
    /^(?:npm|pnpm|yarn|bun)(?:\.cmd|\.exe)?\s+(?:run\s+)?(?:test(?::[A-Za-z0-9:_-]+)?|check|typecheck|lint|verify)(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }
  if (/^deno(?:\.exe)?\s+(?:test|check|lint)(?:\s|$)/i.test(s)) {
    return true;
  }

  // Strip package-runner wrappers (npx, bunx, pnpm exec, yarn exec, uv run, poetry run, bundle exec)
  const unwrapped = s
    .replace(/^(?:npx|bunx)(?:\.cmd|\.exe)?\s+(?:--no-install\s+)?/i, "")
    .replace(/^(?:pnpm|yarn)(?:\.cmd)?\s+(?:exec|dlx)\s+/i, "")
    .replace(/^(?:uv|poetry)\s+run\s+/i, "")
    .replace(/^bundle\s+exec\s+/i, "")
    .replace(/^(?:python3?|py)(?:\.exe)?\s+-m\s+/i, "");

  if (
    /^(?:vitest|jest|mocha|ava|tap|tsc|eslint|oxlint|pytest|py\.test|unittest|mypy|pyright|flake8|tox|rspec|phpunit|ctest)(?:\.cmd|\.exe)?(?:\s|$)/i.test(
      unwrapped,
    )
  ) {
    return true;
  }
  if (/^biome(?:\.cmd|\.exe)?\s+(?:check|lint|ci)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^prettier(?:\.cmd|\.exe)?\s+(?:--check|-c)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^ruff(?:\.exe)?\s+check(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^cargo(?:\.exe)?\s+(?:test|check|clippy)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^go(?:\.exe)?\s+(?:test|vet)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^dotnet(?:\.exe)?\s+test(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^(?:mvn|mvnw)(?:\.cmd)?\s+(?:test|verify)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^gradle(?:w)?(?:\.bat)?\s+(?:test|check)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }
  if (/^make\s+(?:test|check)(?:\s|$)/i.test(unwrapped)) {
    return true;
  }

  return false;
}

function isMutatingShellSegment(rawSeg) {
  const s = normalizeSegmentHead(rawSeg);
  if (!s) return false;

  if (/^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+operator\b/i.test(s)) {
    return true;
  }

  // Mutating autofix / write flags on linters & formatters
  if (/(?:^|\s)(?:--fix|--write|--apply|--in-place)(?:\s|$|=)/.test(s)) {
    return true;
  }

  // Direct filesystem mutation commands (POSIX + Windows CMD/PowerShell)
  if (
    /^(?:rm|rmdir|del|erase|rd|ri|Remove-Item|mv|move|ren|rename|mi|Move-Item|cp|copy|xcopy|robocopy|cpi|Copy-Item|mkdir|md|ni|New-Item|touch|truncate|dd|install|ln|chmod|chown|chgrp|attrib|icacls|takeown|tee|Tee-Object|Set-Content|Add-Content|Clear-Content|Out-File|patch|gofmt|rustfmt)(?:\.exe|\.cmd)?(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }
  if (/^curl(?:\.exe)?\s+.*(?:^|\s)(?:-o|-O|--output)(?:\s|$|=)/i.test(s)) {
    return true;
  }
  if (/^(?:wget|Invoke-WebRequest|iwr)(?:\.exe)?\s+.*(?:^|\s)(?:-O|--output-document|-OutFile)(?:\s|$|=)/i.test(s)) {
    return true;
  }

  // In-place stream editors & inline script evals
  if (/^sed(?:\.exe)?\s+(?:[^\s]+\s+)*(?:-[A-Za-z]*i|--in-place)\b/i.test(s)) {
    return true;
  }
  if (/^perl(?:\.exe)?\s+(?:[^\s]+\s+)*-[A-Za-z]*(?:i|e)\b/i.test(s)) {
    return true;
  }
  if (/^awk(?:\.exe)?\s+.*\binplace\b/i.test(s)) {
    return true;
  }
  if (/^(?:node|bun|deno)(?:\.exe)?\s+(?:[^\s]+\s+)*(?:-e|--eval|-p|--print)(?:\s|$)/i.test(s)) {
    return true;
  }
  if (/^(?:python3?|py|ruby|php)(?:\.exe)?\s+(?:[^\s]+\s+)*-(?:c|r)(?:\s|$)/i.test(s)) {
    return true;
  }
  if (/^(?:sh|bash|zsh|pwsh|powershell|cmd)(?:\.exe)?\s+(?:\/c|-c|-Command)\b/i.test(s)) {
    return true;
  }
  if (/^find\b/i.test(s) && /(?:^|\s)-(?:delete|exec|execdir|ok|okdir|fprint|fls)\b/.test(s)) {
    return true;
  }

  // Git: allow only strictly read-only subcommands
  if (/^git(?:\.exe)?(?:\s|$)/i.test(s)) {
    if (
      /^git(?:\.exe)?\s+(?:status|diff|log|show|rev-parse|ls-files|grep|blame|shortlog|describe)(?:\s|$)/i.test(
        s,
      ) ||
      /^git(?:\.exe)?\s+branch\s+(?:--show-current|-a|-r|--list)(?:\s|$)/i.test(s) ||
      /^git(?:\.exe)?\s+remote\s+-v(?:\s|$)/i.test(s) ||
      /^git(?:\.exe)?\s+config\s+(?:--get|--list)(?:\s|$)/i.test(s)
    ) {
      return false;
    }
    return true;
  }

  // Package & build tool mutating subcommands
  if (
    /^(?:npm|pnpm|yarn|bun)(?:\.cmd|\.exe)?\s+(?:install|i|ci|add|remove|rm|uninstall|un|update|up|init|create|link|unlink|publish|pack|patch)(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }
  if (
    /^(?:pip3?|uv|poetry|cargo|go|dotnet|gem|composer)(?:\.exe|\.cmd)?\s+(?:install|add|remove|uninstall|init|new|clean|fix|fmt)(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }

  return false;
}

export function isVerificationCommand(cmd) {
  if (typeof cmd !== "string") return false;
  const trimmed = cmd.trim();
  if (!trimmed) return false;
  if (hasUnsafeShellRedirectsOrSubshells(trimmed)) return false;

  const segments = splitShellSegments(trimmed);
  if (segments.length === 0) return false;

  let verifyCount = 0;
  for (const seg of segments) {
    if (isPureEnvOrCdSegment(seg)) continue;
    if (isSingleVerificationSegment(seg)) {
      verifyCount += 1;
      continue;
    }
    return false;
  }
  return verifyCount > 0;
}

export function isRecoveryShellCommand(cmd) {
  if (typeof cmd !== "string") return false;
  const trimmed = cmd.trim();
  if (!trimmed) return false;
  if (hasUnsafeShellRedirectsOrSubshells(trimmed)) return false;

  const segments = splitShellSegments(trimmed);
  if (segments.length === 0) return false;

  let actionCount = 0;
  for (const seg of segments) {
    if (isPureEnvOrCdSegment(seg)) continue;
    if (isSingleVerificationSegment(seg)) {
      actionCount += 1;
      continue;
    }
    if (isMutatingShellSegment(seg)) {
      return false;
    }
    actionCount += 1;
  }
  return actionCount > 0;
}

function buildProtectedDirs(rawHome, canonHome) {
  const dirs = new Set();
  const addDir = (p) => {
    if (!p) return;
    const norm = String(p)
      .replace(/\\/g, "/")
      .replace(/^\/\/\?\/([A-Za-z]:)/, "$1")
      .replace(/\/+$/, "")
      .toLowerCase();
    if (norm) dirs.add(norm);
  };

  addDir(canonHome);
  if (rawHome) {
    addDir(path.resolve(String(rawHome)));
    try {
      addDir(canonicalizePath(rawHome));
    } catch {
      // Ignore unresolvable path.
    }
  }
  const defaultDotDir = path.join(os.homedir(), ".ai-sanity");
  addDir(defaultDotDir);
  try {
    addDir(canonicalizePath(defaultDotDir));
  } catch {
    // Ignore if missing.
  }

  return Array.from(dirs);
}

function isProtectedFileTarget(absPath, protectedDirs) {
  const candidates = [
    path.resolve(absPath).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase(),
  ];
  try {
    candidates.push(canonicalizePath(absPath).toLowerCase());
  } catch {
    // Use resolved path candidate.
  }

  for (const norm of candidates) {
    for (const dir of protectedDirs) {
      if (norm === dir || norm.startsWith(`${dir}/`)) {
        return true;
      }
    }
    if (norm.endsWith("/.ai-sanity") || norm.includes("/.ai-sanity/")) {
      return true;
    }
    if (/\/(?:\.config\/)?opencode\/plugins\/ai-sanity[^/]*(?:\/|$)/.test(norm)) {
      return true;
    }
    if (norm.endsWith("/.config/opencode/opencode.json") || norm.endsWith("/opencode/opencode.json")) {
      return true;
    }
    if (norm.endsWith("/.claude/settings.json") || norm.endsWith("/.claude/settings.local.json")) {
      return true;
    }
    if (norm.endsWith("/.cursor/hooks.json")) {
      return true;
    }
  }
  return false;
}

function referencesProtectedTokens(cmd, protectedDirs) {
  const norm = cmd.replace(/\\/g, "/").toLowerCase();
  if (/\baisanity(?:\.[a-z0-9]+)?\s+operator\b/.test(norm)) {
    return true;
  }
  if (/\baisanity_home\b/.test(norm)) {
    return true;
  }
  for (const dir of protectedDirs) {
    if (dir && norm.includes(dir)) {
      return true;
    }
  }
  if (/(?:^|[\s"'=/~])\.ai-sanity(?:$|[\s"'/])/.test(norm)) {
    return true;
  }
  if (norm.includes(".config/opencode/plugins/ai-sanity")) {
    return true;
  }
  if (norm.includes(".config/opencode/opencode.json")) {
    return true;
  }
  if (norm.includes(".claude/settings.json") || norm.includes(".claude/settings.local.json")) {
    return true;
  }
  if (norm.includes(".cursor/hooks.json")) {
    return true;
  }
  return false;
}

function isSafeAisanityCliInvocation(cmd, protectedDirs) {
  const trimmed = cmd.trim();
  if (!trimmed || hasUnsafeShellRedirectsOrSubshells(trimmed)) return false;
  const segments = splitShellSegments(trimmed);
  if (segments.length !== 1) return false;

  const head = normalizeSegmentHead(segments[0]);
  const verifyMatch = head.match(
    /^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+verify(?:\s+--)?\s+(.+)$/i,
  );
  if (verifyMatch) {
    return !referencesProtectedTokens(verifyMatch[1], protectedDirs);
  }

  const safeMatch = head.match(
    /^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+(status|pins|pin|heal|handoff-check|doctor|selftest)(?:\s+(.*))?$/i,
  );
  if (!safeMatch) return false;

  const subcmd = safeMatch[1].toLowerCase();
  const rest = safeMatch[2] ?? "";
  if (subcmd !== "pin" && referencesProtectedTokens(rest, protectedDirs)) {
    return false;
  }
  return true;
}

function isProtectedShellCommand(cmd, protectedDirs) {
  if (typeof cmd !== "string" || !cmd.trim()) return false;
  if (isSafeAisanityCliInvocation(cmd, protectedDirs)) return false;
  return referencesProtectedTokens(cmd, protectedDirs);
}

function isPermittedBreakerOtherTool(toolName) {
  const norm = String(toolName ?? "")
    .trim()
    .toLowerCase();
  if (!norm) return false;
  if (
    norm.startsWith("aisanity_") ||
    norm.startsWith("aisanity.") ||
    norm.startsWith("aisanity:") ||
    norm.startsWith("mcp__aisanity__")
  ) {
    return true;
  }
  return BREAKER_ALLOWED_OTHER_TOOLS.has(norm);
}

function resolveCtx(ledger, ctx = {}) {
  const cwd = ctx?.workspaceCwd ?? ctx?.cwd ?? ctx?.directory ?? process.cwd();
  const ws = ledger.resolveWorkspace(cwd);
  const sessionId = String(ctx?.sessionId ?? "default");
  const agentId = String(ctx?.agentId ?? "main");
  const parentSessionId = ctx?.parentSessionId ?? null;
  const parentAgentId = ctx?.parentAgentId ?? null;
  const host = String(ctx?.host ?? "cli");
  return {
    workspaceId: ws.workspaceId,
    workspaceCanon: ws.canonicalRealpath,
    sessionId,
    agentId,
    parentSessionId,
    parentAgentId,
    host,
  };
}

function resolveTargetAbsPath(workspaceCanon, pathArg) {
  return path.isAbsolute(pathArg)
    ? path.resolve(pathArg)
    : path.resolve(workspaceCanon, pathArg);
}

function collectExtraEditPaths(rawInput) {
  const unwrapped = unwrapInputEnvelope(rawInput);
  if (!Array.isArray(unwrapped.edits)) return [];
  const extras = [];
  for (const item of unwrapped.edits) {
    if (!item || typeof item !== "object") continue;
    const p = item.path ?? item.filePath ?? item.file_path ?? item.target_file ?? null;
    if (p != null && String(p).trim() !== "") {
      extras.push(String(p));
    }
  }
  return extras;
}

export function createEngine({ homeDir } = {}) {
  const rawHome = homeDir ?? process.env.AISANITY_HOME ?? path.join(os.homedir(), ".ai-sanity");
  const ledger = openLedger({ homeDir: rawHome });
  const protectedDirs = buildProtectedDirs(rawHome, ledger.homeDir);

  return {
    ledger,

    beforeTool(ctx = {}) {
      let resolved = null;
      const rawInput = ctx?.input ?? ctx?.args ?? ctx?.output?.args ?? ctx?.tool_input ?? {};
      const target = normalizeToolTarget(ctx?.toolName, rawInput);

      try {
        // Guard 0a — Tamper Self-Defense (check chain before mutating/shell calls)
        let chain;
        try {
          chain = ledger.verifyChain();
        } catch (err) {
          chain = { ok: false, brokenSeq: 0, reason: String(err?.message ?? err) };
        }
        if (!chain.ok && (target.kind === "write" || target.kind === "edit" || target.kind === "shell")) {
          throw new SanityGateError(
            GATE_CODES.TAMPERED,
            `Ledger integrity verification failed (${chain.reason ?? "tampered chain"}). Operator action required.`,
            { brokenSeq: chain.brokenSeq ?? null },
          );
        }

        resolved = resolveCtx(ledger, ctx);
        const { workspaceId, workspaceCanon, sessionId, agentId, parentSessionId, parentAgentId, host } =
          resolved;

        ledger.ensureAgentSession({
          workspaceId,
          sessionId,
          agentId,
          parentSessionId,
          parentAgentId,
          host,
        });

        const blockWithGate = (code, detail, meta = {}) => {
          try {
            ledger.appendEvent({
              workspaceId,
              sessionId,
              agentId,
              kind: "gate_block",
              toolName: String(ctx?.toolName ?? ""),
              relPath: meta.relPath ?? null,
              byteEstimate: 0,
              payload: {
                code,
                callSig: target.callSig,
                detail,
                ...meta,
              },
            });
          } catch {
            // Preserve fail-closed throw even if ledger append fails.
          }
          throw new SanityGateError(code, detail, meta);
        };

        // Guard 0b — Protected-Path Self-Defense
        if (!ledger.hasActiveOperatorLease()) {
          if (target.kind === "write" || target.kind === "edit") {
            const allPathArgs = [
              ...(target.pathArg ? [target.pathArg] : []),
              ...collectExtraEditPaths(rawInput),
            ];
            for (const pArg of allPathArgs) {
              const absPath = resolveTargetAbsPath(workspaceCanon, pArg);
              if (isProtectedFileTarget(absPath, protectedDirs)) {
                blockWithGate(
                  GATE_CODES.PROTECTED_PATH,
                  `Mutation of protected path '${pArg}' is locked without an active human operator lease.`,
                  { targetPath: pArg },
                );
              }
            }
          } else if (target.kind === "shell" && target.command) {
            if (isProtectedShellCommand(target.command, protectedDirs)) {
              blockWithGate(
                GATE_CODES.PROTECTED_PATH,
                "Shell access to protected Ai-Sanity ledger or host hook configuration is locked without an active human operator lease.",
                { command: target.command },
              );
            }
          }
        }

        // Guard 1 — Identical Repeat-Call Loop Block
        const sessionEvents = ledger.listSessionEvents(workspaceId, sessionId, agentId);
        const recentToolCalls = [];
        for (const ev of sessionEvents) {
          if (ev.kind === "heal_sync") {
            recentToolCalls.length = 0;
            continue;
          }
          if (
            ev.kind === "read_obs" ||
            ev.kind === "write_obs" ||
            ev.kind === "tool_ok" ||
            ev.kind === "tool_error" ||
            ev.kind === "verify_pass" ||
            ev.kind === "verify_fail"
          ) {
            recentToolCalls.push(ev);
          }
        }

        if (recentToolCalls.length >= 2) {
          const last1 = recentToolCalls[recentToolCalls.length - 1];
          const last2 = recentToolCalls[recentToolCalls.length - 2];
          let p1 = {};
          let p2 = {};
          try {
            p1 = JSON.parse(last1.payload_json || "{}");
          } catch {
            p1 = {};
          }
          try {
            p2 = JSON.parse(last2.payload_json || "{}");
          } catch {
            p2 = {};
          }

          const progressed = (ev, p) =>
            ev.kind === "verify_pass" ||
            (ev.kind === "write_obs" && p.digestChanged === true) ||
            (ev.kind === "read_obs" && p.obsChanged === true);

          let isRefreshingStaleRead = false;
          if (target.kind === "read" && target.pathArg) {
            const absRead = resolveTargetAbsPath(workspaceCanon, target.pathArg);
            const relRead = toWorkspaceRelPath(workspaceCanon, absRead);
            if (relRead) {
              const obs = ledger.getObservation(workspaceId, sessionId, agentId, relRead);
              if (obs) {
                const live = computeFileDigest(absRead);
                if (live.digest !== obs.obs_digest) {
                  isRefreshingStaleRead = true;
                }
              }
            }
          }

          if (
            !isRefreshingStaleRead &&
            p1.callSig === target.callSig &&
            p2.callSig === target.callSig &&
            !progressed(last1, p1) &&
            !progressed(last2, p2)
          ) {
            blockWithGate(
              GATE_CODES.REPEAT_CALL_BLOCK,
              `Identical non-progressing tool call repeated 3 times (${ctx?.toolName}, sig=${target.callSig.slice(0, 12)}). Change inputs or inspect state first.`,
              { callSig: target.callSig },
            );
          }
        }

        // Guard 2 — Call-Level File Observation Discipline
        if ((target.kind === "write" || target.kind === "edit") && target.pathArg) {
          const absPath = resolveTargetAbsPath(workspaceCanon, target.pathArg);
          const relPath = toWorkspaceRelPath(workspaceCanon, absPath);
          if (relPath !== null && relPath !== "") {
            const exists = fs.existsSync(absPath);
            if (!exists) {
              if (target.kind === "edit") {
                blockWithGate(
                  GATE_CODES.FILE_MISSING,
                  `Target file '${relPath}' does not exist on disk. Check directory paths or use write to create a new file.`,
                  { relPath },
                );
              }
            } else {
              const obs = ledger.getObservation(workspaceId, sessionId, agentId, relPath);
              if (!obs) {
                blockWithGate(
                  GATE_CODES.UNREAD_WRITE,
                  `Target file '${relPath}' exists on disk and has not been read by this agent in this session. Read it first.`,
                  { relPath },
                );
              }
              const disk = computeFileDigest(absPath);
              ledger.upsertCachedFile(workspaceId, relPath, disk);
              if (disk.digest !== obs.obs_digest) {
                blockWithGate(
                  GATE_CODES.STALE_READ,
                  `Target file '${relPath}' changed on disk since your last read (obs=${obs.obs_digest.slice(0, 15)}, now=${disk.digest.slice(0, 15)}). Read current file contents before editing.`,
                  { relPath, obsDigest: obs.obs_digest, diskDigest: disk.digest },
                );
              }
            }
          }
        }

        // Guard 3 — Compounding Sanity Circuit-Breaker (S < 70)
        const vitals = deriveAgentVitals(ledger, {
          workspaceId,
          workspaceCanon,
          sessionId,
          agentId,
        });

        if (vitals.score < 70) {
          const allowedInBreaker =
            target.kind === "read" ||
            (target.kind === "shell" &&
              Boolean(target.command) &&
              isRecoveryShellCommand(target.command)) ||
            (target.kind === "other" && isPermittedBreakerOtherTool(ctx?.toolName));

          if (!allowedInBreaker) {
            const steps = [];
            if (vitals.x > 0) {
              steps.push(`run 'aisanity heal' or re-read stale files (${vitals.staleFiles.slice(0, 3).join(", ")})`);
            }
            if (vitals.c > 0 || vitals.u > 0) {
              steps.push("run a passing verification test command (e.g. 'aisanity verify -- <test-cmd>')");
            }
            const recoveryMsg =
              steps.length > 0 ? steps.join(" and ") : "inspect workspace state with read/aisanity status";
            blockWithGate(
              GATE_CODES.SANITY_BREAKER,
              `Sanity circuit-breaker active (S=${vitals.score}, x=${vitals.x}, c=${vitals.c}, u=${vitals.u}). Mutation refused; ${recoveryMsg} to restore S >= 70.`,
              { score: vitals.score, x: vitals.x, c: vitals.c, u: vitals.u },
            );
          }
        }

        return { allowed: true, target };
      } catch (err) {
        if (err instanceof SanityGateError) {
          throw err;
        }
        try {
          if (resolved) {
            ledger.appendEvent({
              workspaceId: resolved.workspaceId,
              sessionId: resolved.sessionId,
              agentId: resolved.agentId,
              kind: "internal_fault",
              toolName: String(ctx?.toolName ?? ""),
              payload: { phase: "beforeTool", message: String(err?.message ?? err) },
            });
          }
        } catch {
          // Swallow secondary fault to stay fail-open on unexpected OS/runtime errors.
        }
        return { allowed: true, failOpen: true, fault: String(err?.message ?? err) };
      }
    },

    afterTool(ctx = {}) {
      let resolved = null;
      const rawInput = ctx?.input ?? ctx?.args ?? ctx?.output?.args ?? ctx?.tool_input ?? {};
      const target = normalizeToolTarget(ctx?.toolName, rawInput);

      try {
        resolved = resolveCtx(ledger, ctx);
        const { workspaceId, workspaceCanon, sessionId, agentId, parentSessionId, parentAgentId, host } =
          resolved;

        ledger.ensureAgentSession({
          workspaceId,
          sessionId,
          agentId,
          parentSessionId,
          parentAgentId,
          host,
        });

        const hasNonZeroExit =
          ctx?.exitCode !== undefined && ctx?.exitCode !== null && Number(ctx.exitCode) !== 0;
        const failed =
          ctx?.status === "error" ||
          ctx?.status === "failed" ||
          ctx?.isError === true ||
          ctx?.ok === false ||
          Boolean(ctx?.error) ||
          (typeof ctx?.errorText === "string" && ctx.errorText.length > 0) ||
          hasNonZeroExit;

        let byteEstimate = target.byteEstimate;
        if (ctx?.byteEstimate !== undefined && ctx?.byteEstimate !== null) {
          byteEstimate = Math.max(0, Math.trunc(Number(ctx.byteEstimate) || 0));
        } else if (typeof ctx?.output === "string" || Buffer.isBuffer(ctx?.output)) {
          byteEstimate += Buffer.byteLength(ctx.output);
        } else if (ctx?.output && typeof ctx?.output === "object") {
          try {
            byteEstimate += Buffer.byteLength(JSON.stringify(ctx.output));
          } catch {
            // Ignore non-serializable output metadata.
          }
        }

        let relPath = null;
        let absPath = null;
        if (target.pathArg) {
          absPath = resolveTargetAbsPath(workspaceCanon, target.pathArg);
          const candidateRel = toWorkspaceRelPath(workspaceCanon, absPath);
          if (candidateRel !== null && candidateRel !== "") {
            relPath = candidateRel;
          }
        }

        if (failed) {
          if (target.kind === "shell" && target.command && isVerificationCommand(target.command)) {
            const ev = ledger.appendEvent({
              workspaceId,
              sessionId,
              agentId,
              kind: "verify_fail",
              toolName: String(ctx?.toolName ?? ""),
              byteEstimate,
              payload: {
                callSig: target.callSig,
                command: target.command,
                exitCode: ctx?.exitCode ?? null,
                errorText: ctx?.errorText ?? (ctx?.error ? String(ctx.error) : null),
              },
            });
            return { ok: true, kind: "verify_fail", seq: ev.seq };
          }

          const ev = ledger.appendEvent({
            workspaceId,
            sessionId,
            agentId,
            kind: "tool_error",
            toolName: String(ctx?.toolName ?? ""),
            relPath,
            byteEstimate,
            payload: {
              callSig: target.callSig,
              errorText: ctx?.errorText ?? (ctx?.error ? String(ctx.error) : null),
              exitCode: ctx?.exitCode ?? null,
            },
          });
          return { ok: true, kind: "tool_error", seq: ev.seq };
        }

        if (target.kind === "read" && absPath && relPath) {
          const disk = computeFileDigest(absPath);
          if (disk.exists) {
            if (ctx?.byteEstimate === undefined && ctx?.output === undefined) {
              byteEstimate += Math.min(disk.size, 1024 * 1024);
            }
            const prevObs = ledger.getObservation(workspaceId, sessionId, agentId, relPath);
            const obsChanged = !prevObs || prevObs.obs_digest !== disk.digest;
            ledger.upsertCachedFile(workspaceId, relPath, disk);
            const ev = ledger.appendEvent({
              workspaceId,
              sessionId,
              agentId,
              kind: "read_obs",
              toolName: String(ctx?.toolName ?? ""),
              relPath,
              byteEstimate,
              payload: {
                callSig: target.callSig,
                digest: disk.digest,
                obsChanged,
              },
            });
            ledger.upsertObservation({
              workspaceId,
              sessionId,
              agentId,
              relPath,
              digestInfo: disk,
              seq: ev.seq,
            });
            return { ok: true, kind: "read_obs", seq: ev.seq };
          }
        }

        if ((target.kind === "write" || target.kind === "edit") && absPath && relPath) {
          const prevObs = ledger.getObservation(workspaceId, sessionId, agentId, relPath);
          const prevCached = ledger.getCachedFile(workspaceId, relPath);
          const prevDigest = prevObs?.obs_digest ?? prevCached?.digest ?? "missing";
          const disk = computeFileDigest(absPath);
          ledger.upsertCachedFile(workspaceId, relPath, disk);
          const digestChanged = disk.digest !== prevDigest;

          const ev = ledger.appendEvent({
            workspaceId,
            sessionId,
            agentId,
            kind: "write_obs",
            toolName: String(ctx?.toolName ?? ""),
            relPath,
            byteEstimate,
            payload: {
              callSig: target.callSig,
              prevDigest,
              digest: disk.digest,
              digestChanged,
            },
          });

          if (disk.exists) {
            ledger.upsertObservation({
              workspaceId,
              sessionId,
              agentId,
              relPath,
              digestInfo: disk,
              seq: ev.seq,
            });
          } else {
            ledger.deleteObservation(workspaceId, sessionId, agentId, relPath);
          }
          return { ok: true, kind: "write_obs", seq: ev.seq };
        }

        if (target.kind === "shell" && target.command && isVerificationCommand(target.command)) {
          const ev = ledger.appendEvent({
            workspaceId,
            sessionId,
            agentId,
            kind: "verify_pass",
            toolName: String(ctx?.toolName ?? ""),
            byteEstimate,
            payload: {
              callSig: target.callSig,
              command: target.command,
              exitCode: 0,
            },
          });
          return { ok: true, kind: "verify_pass", seq: ev.seq };
        }

        const ev = ledger.appendEvent({
          workspaceId,
          sessionId,
          agentId,
          kind: "tool_ok",
          toolName: String(ctx?.toolName ?? ""),
          relPath,
          byteEstimate,
          payload: {
            callSig: target.callSig,
          },
        });
        return { ok: true, kind: "tool_ok", seq: ev.seq };
      } catch (err) {
        try {
          if (resolved) {
            ledger.appendEvent({
              workspaceId: resolved.workspaceId,
              sessionId: resolved.sessionId,
              agentId: resolved.agentId,
              kind: "internal_fault",
              toolName: String(ctx?.toolName ?? ""),
              payload: { phase: "afterTool", message: String(err?.message ?? err) },
            });
          }
        } catch {
          // Swallow secondary fault.
        }
        return { ok: false, failOpen: true, fault: String(err?.message ?? err) };
      }
    },

    buildContextNudge(ctx = {}) {
      const { workspaceId, workspaceCanon, sessionId, agentId } = resolveCtx(ledger, ctx);
      const vitals = deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId });
      if (vitals.score >= 85) {
        return null;
      }

      let stalePart = "0";
      if (vitals.x > 0) {
        const sample = vitals.staleFiles
          .slice(0, 2)
          .map((p) => (p.length > 26 ? `...${p.slice(-23)}` : p))
          .join(",");
        stalePart = vitals.x > 2 ? `${vitals.x}[${sample},+${vitals.x - 2}]` : `${vitals.x}[${sample}]`;
      }

      let nextStep = "inspect state";
      if (vitals.x > 0 && (vitals.c > 0 || vitals.u > 0)) {
        nextStep = "run aisanity heal then test suite";
      } else if (vitals.x > 0) {
        nextStep = "re-read stale files or run aisanity heal";
      } else if (vitals.u > 0) {
        nextStep = "run verification tests";
      } else if (vitals.c > 0) {
        nextStep = "inspect errors & read target before retry";
      }

      const openTag = "<aisanity-nudge>";
      const closeTag = "</aisanity-nudge>";
      let inner = `S=${vitals.score} (${vitals.band}) x=${stalePart} c=${vitals.c} u=${vitals.u} | next: ${nextStep}`;
      const maxInner = MAX_NUDGE_CHARS - openTag.length - closeTag.length;
      if (inner.length > maxInner) {
        inner = `${inner.slice(0, maxInner - 3)}...`;
      }
      return `${openTag}${inner}${closeTag}`;
    },

    buildCompactionInjection(ctx = {}) {
      const { workspaceId, sessionId, agentId } = resolveCtx(ledger, ctx);
      const pins = ledger.listPins(workspaceId);
      const handoff = checkWorkspaceHandoff(ledger, workspaceId);
      const unverifiedPaths = Array.from(new Set(handoff.unverifiedMutations.map((m) => m.relPath)));

      ledger.appendEvent({
        workspaceId,
        sessionId,
        agentId,
        kind: "compaction_inject",
        byteEstimate: 0,
        payload: {
          pinsCount: pins.length,
          unverifiedCount: unverifiedPaths.length,
        },
      });

      const lines = ["<aisanity-anchors>"];
      for (const kind of ["url", "rule", "fact"]) {
        for (const pin of pins) {
          if (pin.kind !== kind) continue;
          const scope = pin.workspace_id ? "ws" : "global";
          lines.push(`[${kind}:${scope}] ${pin.content}`);
        }
      }
      if (unverifiedPaths.length > 0) {
        lines.push(`[unverified] ${unverifiedPaths.join(", ")}`);
      } else {
        lines.push("[unverified] none");
      }
      lines.push("</aisanity-anchors>");
      return lines.join("\n");
    },

    healAgent(ctx = {}) {
      const { workspaceId, workspaceCanon, sessionId, agentId } = resolveCtx(ledger, ctx);
      const obsRows = ledger.listObservations(workspaceId, sessionId, agentId);
      const pendingUpdates = [];
      const syncedFiles = [];

      for (const row of obsRows) {
        const relPath = String(row.rel_path);
        const absPath = path.join(workspaceCanon, relPath);
        const disk = computeFileDigest(absPath);

        if (!disk.exists) {
          ledger.upsertCachedFile(workspaceId, relPath, disk);
          ledger.deleteObservation(workspaceId, sessionId, agentId, relPath);
          syncedFiles.push({
            relPath,
            status: "deleted",
            prevDigest: String(row.obs_digest),
            nextDigest: "missing",
          });
        } else if (disk.digest !== row.obs_digest) {
          ledger.upsertCachedFile(workspaceId, relPath, disk);
          pendingUpdates.push({ relPath, disk });
          syncedFiles.push({
            relPath,
            status: "updated",
            prevDigest: String(row.obs_digest),
            nextDigest: disk.digest,
          });
        }
      }

      const ev = ledger.appendEvent({
        workspaceId,
        sessionId,
        agentId,
        kind: "heal_sync",
        byteEstimate: 0,
        payload: {
          syncedCount: syncedFiles.length,
          files: syncedFiles.map((f) => ({ relPath: f.relPath, status: f.status })),
        },
      });

      for (const item of pendingUpdates) {
        ledger.upsertObservation({
          workspaceId,
          sessionId,
          agentId,
          relPath: item.relPath,
          digestInfo: item.disk,
          seq: ev.seq,
        });
      }

      const vitals = deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId });
      return {
        syncedFiles,
        vitals,
      };
    },

    getStatus(ctx = {}) {
      const { workspaceId, workspaceCanon, sessionId, agentId } = resolveCtx(ledger, ctx);
      const vitals = deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId });
      const pinsCount = ledger.listPins(workspaceId).length;
      const agents = ledger.listAgentSessions(workspaceId).map((row) => ({
        sessionId: String(row.session_id),
        agentId: String(row.agent_id),
        parentSessionId: row.parent_session_id ?? null,
        parentAgentId: row.parent_agent_id ?? null,
        host: String(row.host),
      }));

      return {
        workspaceId,
        sessionId,
        agentId,
        ...vitals,
        pinsCount,
        agents,
      };
    },

    handoffCheck(cwd) {
      const { workspaceId } = ledger.resolveWorkspace(cwd ?? process.cwd());
      return {
        workspaceId,
        ...checkWorkspaceHandoff(ledger, workspaceId),
      };
    },

    close() {
      ledger.close();
    },
  };
}
