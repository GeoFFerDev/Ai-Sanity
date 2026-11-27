import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "./errors.mjs";
import { canonicalizePath, computeFileDigest, toWorkspaceRelPath } from "./digest.mjs";
import { openLedger } from "./ledger.mjs";
import { checkWorkspaceHandoff, deriveAgentVitals } from "./vitals.mjs";
import {
  checkGateSpikeAndRecord,
  computeWatchSnapshot,
  formatObserverAlertBlock,
} from "./observer.mjs";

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
  "brief",
  "recall",
  "watch",
  "incidents",
]);

const MAX_NUDGE_CHARS = 280;
const MAX_KNOWLEDGE_CHARS = 1200;
const MAX_WORKING_MEMORY_CHARS = 420;
const SECRET_QUERY_PARAM_RE =
  /^((?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|sig|signature|key|x-api-key))$/i;
const IGNORED_URL_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "[::1]",
  "json-schema.org",
  "www.w3.org",
  "schemas.microsoft.com",
]);

export function extractPromptUrls(text, maxUrls = 10) {
  if (typeof text !== "string" || !text.includes("http")) return [];
  const matches = text.match(/https?:\/\/[^\s<>"'`)\]]+/gi) ?? [];
  const out = [];
  const seen = new Set();

  for (const raw of matches) {
    if (out.length >= maxUrls) break;
    const trimmed = raw.replace(/[.,;:!?]+$/, "");
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    if (!host || IGNORED_URL_HOSTS.has(host) || host.endsWith(".localhost")) continue;
    if (host === "opencode.ai" && parsed.pathname === "/config.json") continue;
    if (/\.schema\.json$/i.test(parsed.pathname)) continue;
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
    }

    let sanitizedHref = trimmed;
    if (parsed.search) {
      const pairs = [];
      let redactedAny = false;
      for (const [k, v] of parsed.searchParams.entries()) {
        if (SECRET_QUERY_PARAM_RE.test(k)) {
          pairs.push(`${encodeURIComponent(k)}=<redacted>`);
          redactedAny = true;
        } else {
          pairs.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
        }
      }
      if (redactedAny) {
        const hashPart = parsed.hash || "";
        sanitizedHref = `${parsed.origin}${parsed.pathname}?${pairs.join("&")}${hashPart}`;
      }
    }

    if (!seen.has(sanitizedHref)) {
      seen.add(sanitizedHref);
      out.push(sanitizedHref);
    }
  }

  return out;
}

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

function cleanUnifiedDiffPath(raw) {
  let s = String(raw ?? "").replace(/\t.*$/, "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  if (!s) return null;
  if (s === "/dev/null" || s === "dev/null") return "/dev/null";
  const abMatch = s.match(/^[ab]\/(.+)$/);
  return abMatch ? abMatch[1] : s;
}

function extractPatchTargets(patchText) {
  if (typeof patchText !== "string" || !patchText) return [];
  const lines = patchText.split(/\r?\n/);
  const targets = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    const v4a = line.match(/^\*\*\*\s+(Update|Add|Delete)\s+File:\s*(.+)$/);
    if (v4a) {
      const action = v4a[1];
      const filePath = v4a[2].trim();
      if (filePath) {
        targets.push({ pathArg: filePath, op: action === "Add" ? "write" : "edit" });
      }
      continue;
    }

    const moveTo = line.match(/^\*\*\*\s+Move\s+to:\s*(.+)$/);
    if (moveTo) {
      const destPath = moveTo[1].trim();
      if (destPath) {
        targets.push({ pathArg: destPath, op: "write" });
      }
      continue;
    }

    const minusMatch = line.match(/^---\s+(.+)$/);
    const nextLine = lines[i + 1] ?? "";
    const plusMatch = minusMatch ? nextLine.match(/^\+\+\+\s+(.+)$/) : null;
    if (minusMatch && plusMatch) {
      const oldPath = cleanUnifiedDiffPath(minusMatch[1]);
      const newPath = cleanUnifiedDiffPath(plusMatch[1]);
      if (oldPath === "/dev/null" && newPath && newPath !== "/dev/null") {
        targets.push({ pathArg: newPath, op: "write" });
      } else if (newPath === "/dev/null" && oldPath && oldPath !== "/dev/null") {
        targets.push({ pathArg: oldPath, op: "edit" });
      } else if (oldPath && newPath && oldPath !== "/dev/null" && newPath !== "/dev/null") {
        if (oldPath === newPath) {
          targets.push({ pathArg: newPath, op: "edit" });
        } else {
          targets.push({ pathArg: oldPath, op: "edit" });
          targets.push({ pathArg: newPath, op: "write" });
        }
      }
      i += 1;
    }
  }

  return targets;
}

function extractMutationTargets(kind, rawInput) {
  if (kind !== "write" && kind !== "edit") return [];
  const unwrapped = unwrapInputEnvelope(rawInput);
  const byKey = new Map();

  const addTarget = (rawP, op) => {
    if (rawP === null || rawP === undefined) return;
    const trimmed = String(rawP).trim();
    if (!trimmed) return;
    const key = trimmed.replace(/\\/g, "/");
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { pathArg: trimmed, op });
    } else if (op === "edit" && existing.op !== "edit") {
      byKey.set(key, { pathArg: existing.pathArg, op: "edit" });
    }
  };

  const explicitPath =
    unwrapped.path ??
    unwrapped.filePath ??
    unwrapped.file_path ??
    unwrapped.target_file ??
    unwrapped.notebook_path ??
    null;
  if (explicitPath !== null && explicitPath !== undefined) {
    addTarget(explicitPath, kind);
  }

  if (Array.isArray(unwrapped.edits)) {
    for (const item of unwrapped.edits) {
      if (!item || typeof item !== "object") continue;
      const itemPath = item.path ?? item.filePath ?? item.file_path ?? item.target_file ?? null;
      const itemOp = item.op === "create" || item.op === "write" ? "write" : kind;
      addTarget(itemPath, itemOp);
    }
  }

  const patchSource =
    unwrapped.patchText ??
    unwrapped.patch ??
    (typeof unwrapped.diff === "string" ? unwrapped.diff : null);
  for (const pt of extractPatchTargets(patchSource)) {
    addTarget(pt.pathArg, pt.op);
  }

  return Array.from(byKey.values());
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

  if (rawPath == null && (kind === "edit" || kind === "write")) {
    const extracted = extractMutationTargets(kind, unwrapped);
    rawPath = extracted[0]?.pathArg ?? null;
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

function stripSafeFdRedirects(cmd) {
  return cmd
    .replace(/\b[12]?>&[12]\b/g, " ")
    .replace(/(?:&|[12])?>\s*(?:\/dev\/null|\$null)\b/gi, " ");
}

function hasUnsafeShellRedirectsOrSubshells(cmd) {
  let inSingle = false;
  let inDouble = false;
  const stripped = stripSafeFdRedirects(cmd);

  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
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
      if (ch === "$" && stripped[i + 1] === "(") return true;
    }
    if (!inSingle && !inDouble) {
      if (ch === "(" || ch === ")") return true;
      if (ch === ">") return true;
    }
  }
  return false;
}

function splitShellSegments(cmd) {
  const segments = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  const stripped = stripSafeFdRedirects(cmd);

  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === "\\" && !inSingle) {
      cur += ch + (stripped[i + 1] ?? "");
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
      if ((ch === "&" && stripped[i + 1] === "&") || (ch === "|" && stripped[i + 1] === "|")) {
        if (cur.trim()) segments.push(cur.trim());
        cur = "";
        i += 1;
        continue;
      }
      if (ch === "&" || ch === "|") {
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
  // Reject shell command wrappers (`env`, `command`, `nohup`, `eval`, `exec`, `sudo`, `xargs`, etc.)
  if (
    /^(?:env|command|nohup|builtin|eval|exec|sudo|xargs|nice|setsid|timeout|watch)(?:\.exe|\.cmd)?(?:\s|$)/i.test(
      s,
    )
  ) {
    return "";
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
  const original = rawSeg.trim();
  if (!original) return false;

  // The eval/loader blacklist must run against the ORIGINAL segment, not only
  // the env-stripped head. Otherwise `NODE_OPTIONS="--require ./pwn.js" node
  // --test` hides its injection flag inside a quoted assignment and the
  // stripped head looks like a clean verification.
  if (/(?:^|[\s"'=])(?:-e|--eval|-p|--print|-r|--require|--import|--loader)(?=[\s"'=]|$)/.test(original)) {
    return false;
  }

  const s = normalizeSegmentHead(rawSeg);
  if (!s) return false;

  // Reject mutating autofix flags on linters/formatters
  if (/(?:^|\s)(?:--fix|--write|--apply|--update|-u)(?:\s|$)/.test(s)) {
    return false;
  }

  if (/^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+(?:verify|handoff-check|selftest)\b/i.test(s)) {
    return true;
  }
  if (
    /^node(?:\.exe)?\s+--test(?:\s|$)/i.test(s) &&
    !/(?:^|\s)(?:-e|--eval|-p|--print|-r|--require|--import|--loader)(?:\s|$|=)/i.test(s)
  ) {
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

function isSingleReadOnlySegment(rawSeg) {
  const s = normalizeSegmentHead(rawSeg);
  if (!s) return false;

  if (
    /^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+(?:status|pins|pin|heal|verify|handoff-check|doctor|selftest|brief|recall|watch|incidents)(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }
  if (
    /^(?:ls|dir|pwd|cat|head|tail|wc|stat|file|which|where|Get-Location|Get-ChildItem|Get-Content|Select-String)(?:\.exe)?(?:\s|$)/i.test(
      s,
    )
  ) {
    return true;
  }
  if (/^(?:rg|grep)(?:\.exe)?(?:\s|$)/i.test(s)) {
    return true;
  }
  if (/^find(?:\.exe)?(?:\s|$)/i.test(s)) {
    if (/(?:^|\s)-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)\b/i.test(s)) {
      return false;
    }
    return true;
  }
  if (
    /^git(?:\.exe)?\s+(?:status|diff|log|show|rev-parse)(?:\s|$)/i.test(s) ||
    /^git(?:\.exe)?\s+branch(?:\s+(?:--show-current|-a|--all|-r|--remotes|--list|-v|-vv))?$/i.test(s)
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
  const allValid = segments.every((seg) => {
    if (isPureEnvOrCdSegment(seg)) return true;
    if (isSingleVerificationSegment(seg)) {
      verifyCount += 1;
      return true;
    }
    return false;
  });
  return allValid && verifyCount > 0;
}

export function isRecoveryShellCommand(cmd) {
  if (typeof cmd !== "string") return false;
  const trimmed = cmd.trim();
  if (!trimmed) return false;
  if (hasUnsafeShellRedirectsOrSubshells(trimmed)) return false;

  const segments = splitShellSegments(trimmed);
  if (segments.length === 0) return false;

  let actionCount = 0;
  const allValid = segments.every((seg) => {
    if (isPureEnvOrCdSegment(seg)) return true;
    if (isSingleVerificationSegment(seg) || isSingleReadOnlySegment(seg)) {
      actionCount += 1;
      return true;
    }
    return false;
  });
  return allValid && actionCount > 0;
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

/** True for the ledger home and the config that can disable this guard. */
function isLedgerTarget(absPath, protectedDirs) {
  const candidates = [path.resolve(absPath).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase()];
  try {
    candidates.push(canonicalizePath(absPath).toLowerCase());
  } catch {
    // Use the resolved candidate only.
  }
  for (const norm of candidates) {
    for (const dir of protectedDirs) {
      if (norm === dir || norm.startsWith(`${dir}/`)) return true;
    }
    if (norm.endsWith("/.ai-sanity") || norm.includes("/.ai-sanity/")) return true;
    // Rewriting these is how an agent would switch its own guard off.
    if (norm.endsWith("/opencode.json") || norm.endsWith("/opencode.jsonc")) return true;
    if (/\/(?:\.config\/opencode|\.opencode|opencode)\/plugins\/ai-sanity[^/]*(?:\/|$)/.test(norm)) return true;
  }
  return false;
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
    if (/\/(?:\.config\/opencode|\.opencode|opencode)\/plugins\/ai-sanity[^/]*(?:\/|$)/.test(norm)) {
      return true;
    }
    if (norm.endsWith("/opencode.json") || norm.endsWith("/opencode.jsonc")) {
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

const DESTRUCTIVE_VERB_RE =
  /(?:^|[\s"'`|;&()])(?:rm|rmdir|rd|del|erase|remove-item|ri|shred|truncate|unlink|move-item|mv|copy-item|cp)\b/i;

// Verbs that destroy working-tree files without naming them: `git clean -xdf`
// removes untracked files (including the ledger) from wherever it runs.
const GIT_DESTRUCTIVE_RE = /\bgit(?:\.exe)?\b[^\n|;&]*\b(?:clean\b[^\n|;&]*-[a-z]*[dfx]|reset\b[^\n|;&]*--hard|checkout\b[^\n|;&]*--\s)/i;

// Anything that writes to a path: a redirect, an in-place editor, or a delete.
const MUTATION_TOUCH_RE =
  /(?:>>?|\b(?:set-content|add-content|out-file|remove-item|new-item|copy-item|move-item|rename-item|ri|rm|del|erase|rd|rmdir|tee-object|sed\s+-i|perl\s+-i|truncate|shred)\b)/i;

// Anything the shell would resolve before the path is final. If a destructive
// verb is present and one of these appears, the real target cannot be proven
// by static inspection, so it is refused instead of guessed at.
const DYNAMIC_EXPANSION_RE = /\$\(|`|\$\{|\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|\$env:|~|\?/i;

function expandKnownHome(value) {
  const home = os.homedir().toLowerCase().replace(/\\/g, "/");
  return value
    .replace(/%userprofile%/gi, home)
    .replace(/\$env:userprofile/gi, home)
    .replace(/\$\{?home\}?/gi, home)
    .replace(/(^|[\s"'=:(])~(?:[\\/]|(?=$))/g, `$1${home}`);
}

/**
 * Rewrite `$var` / `"$var"` occurrences with the literal value of a simple
 * `NAME="literal"` assignment made earlier in the same command, so the token
 * scan can see the real target. Anything it cannot resolve is left verbatim.
 */
function resolveSimpleAssignments(cmd) {
  const values = new Map()
  const assignRe = /(?:^|[\s;&|(])\$?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s;&|)]+))/g
  let m
  while ((m = assignRe.exec(cmd)) !== null) {
    values.set(m[1].toLowerCase(), m[2] ?? m[3] ?? m[4] ?? "")
  }
  if (values.size === 0) return cmd

  return cmd.replace(/\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}?/gi, (whole, name) => {
    const hit = values.get(String(name).toLowerCase())
    return hit === undefined ? whole : hit
  })
}

/** `candidate` is `dir` itself, or contains it as a strict subdirectory. */
function isAncestorOrEqual(candidate, dir) {
  if (!candidate || !dir) return false;
  if (candidate === dir) return true;
  const c = candidate.endsWith("/") ? candidate.slice(0, -1) : candidate;
  return dir === c || dir.startsWith(`${c}/`);
}

function referencesProtectedTokens(cmd, protectedDirs, workspaceCanon) {
  // Collapse backslash→slash, duplicate slashes, quotes and dot segments, and
  // expand home forms. A quote splits the path so a contiguous match never
  // fires (`"D:/tmp"/ledger`); `~`, `$HOME` and `%USERPROFILE%` do the same.
  // Resolving them can only make this guard stricter, which is the safe way.
  const normalize = (value) => {
    const expanded = expandKnownHome(
      String(value)
        .toLowerCase()
        .replace(/\\/g, "/")
        .replace(/["']/g, ""),
    );
    // path.posix.normalize collapses //, /./ and /../ without touching case.
    return path.posix.normalize(expanded.replace(/\/{2,}/g, "/"));
  };

  const rawLower = cmd.toLowerCase();
  const hasDestroyer = DESTRUCTIVE_VERB_RE.test(cmd) || GIT_DESTRUCTIVE_RE.test(cmd);

  // `git clean`/`reset --hard`/`checkout --` destroy untracked files across the
  // whole working tree. Refuse only when that tree actually contains a
  // protected directory — blocking it everywhere would break normal work.
  if (GIT_DESTRUCTIVE_RE.test(cmd)) {
    const tree = normalize(workspaceCanon || "");
    if (tree) {
      for (const dir of protectedDirs) {
        if (!dir) continue;
        const d = normalize(dir).replace(/\/+$/, "");
        if (isAncestorOrEqual(tree, d) || d.startsWith(`${tree}/`)) return true;
        // The ledger normally lives in the home dir, not the repo, but a
        // repo-adjacent AISANITY_HOME must also be caught.
        if (isAncestorOrEqual(d, `${tree}/.ai-sanity`)) return true;
      }
    }
    // An explicit `git -C <dir>` over a protected ancestor is always refused.
    const cFlag = norm.match(/\bgit\b[^\n|;&]*\s-c\s+([^\s]+)/);
    if (cFlag) {
      const target = normalize(cFlag[1]).replace(/\/+$/, "");
      for (const dir of protectedDirs) {
        if (dir && isAncestorOrEqual(target, normalize(dir))) return true;
      }
    }
  }

  // Fail closed only on expansions that cannot be resolved from the command
  // itself. A plain `$var` whose literal assignment appears in the same command
  // IS resolvable; refusing every variable-targeted delete would block ordinary
  // work like `$t="...temp..."; Remove-Item $t`.
  //
  // This must be judged PER SEGMENT: `$env:PATH=...; Remove-Item $t` is a
  // resolvable temp delete, while `Remove-Item $env:TARGET` is not. Scanning
  // the whole command made unrelated env assignments condemn every later verb.
  const unresolvableExpansion = /\$\(|`|\$\{|\$env:|%[A-Za-z_][A-Za-z0-9_]*%|~|\?/i;
  if (hasDestroyer) {
    let segments = []
    try {
      segments = splitShellSegments(cmd)
    } catch {
      return true; // unparseable shells are refused, not trusted
    }
    for (const seg of segments) {
      if (!DESTRUCTIVE_VERB_RE.test(seg) && !GIT_DESTRUCTIVE_RE.test(seg)) continue;
      // The segment's own assignment is fine; a bare expansion as a target is not.
      const target = seg.replace(/^\s*\$?(?:env:)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:"[^"]*"|'[^']*'|[^\s;&|]+)\s*/, "")
      if (unresolvableExpansion.test(target)) return true
    }
  }

  // Resolve simple `NAME="literal"` assignments from the same command, so a
  // variable that genuinely points at the ledger is still caught.
  const resolvedCmd = resolveSimpleAssignments(cmd);

  const norm = normalize(resolvedCmd);

  if (/\baisanity(?:\.[a-z0-9]+)?\s+operator\b/.test(norm)) return true;
  // Minting a lease programmatically is the same privilege as `operator
  // unlock`. Refuse only when it is being EXECUTED, so that reading or grep-ing
  // the source (which names these symbols) is not itself blocked.
  if (/\b(?:setoperatorlease|clearoperatorlease)\s*\(/.test(norm)) return true;
  if (
    /\b(?:node|bun|deno|python\d?|pwsh|powershell|cmd)(?:\.exe)?\b[\s\S]*\b(?:setoperatorlease|clearoperatorlease|openledger)\b/.test(
      norm,
    ) &&
    /['"`]/.test(norm)
  ) {
    return true;
  }
  if (/\baisanity_home\b/.test(norm)) return true;
  if (/(?:^|[\s"'=/~$])\.ai-sanity(?:$|[\s"'/])/.test(norm)) return true;

  // Host hook config and this tool's loader are protected only as a MUTATION
  // TARGET. Read-only inspection (`cat <loader>`, `ls <plugins>`) must stay
  // allowed, otherwise the guard blocks diagnosis of its own installation.
  const touchesProtectedConfig =
    /(?:\.config[\\/])?\.?opencode[\\/]plugins[\\/]ai-sanity/.test(rawLower) ||
    /(?:^|[\s"'=/\\])opencode\.jsonc?\b/.test(rawLower) ||
    norm.includes(".claude/settings.json") ||
    norm.includes(".claude/settings.local.json") ||
    norm.includes(".cursor/hooks.json");

  if (touchesProtectedConfig) {
    const mutating = MUTATION_TOUCH_RE.test(norm) || DESTRUCTIVE_VERB_RE.test(norm);
    if (mutating) return true;
  }

  // Absolute path-like tokens in the command, after home/slash/dot resolution.
  const pathTokens = norm.split(/[\s"'|;&()<>]+/).filter((t) => /^[a-z]:\//.test(t) || t.startsWith("/"));

  for (const dir of protectedDirs) {
    if (!dir) continue;
    const d = normalize(dir).replace(/\/+$/, "");
    if (!d) continue;

    if (norm.includes(d)) return true;

    // Any completion of the protected directory — glob wildcard, `*`, `?`,
    // `[…]` — resolves to the same real path. Only a literal prefix that the
    // protected basename ACTUALLY starts with counts, or `ais-*` would also
    // condemn an unrelated `ais-ws-foo` directory.
    const ancestor = d.slice(0, d.lastIndexOf("/"));
    const base = d.slice(d.lastIndexOf("/") + 1);
    if (ancestor && base) {
      const marker = `${ancestor}/`;
      let from = 0;
      while (true) {
        const at = norm.indexOf(marker, from);
        if (at < 0) break;
        from = at + marker.length;
        const literal = norm.slice(from).split(/[*?[]/)[0];
        if (literal && base.startsWith(literal)) return true;
      }
    }

    // Deleting a parent deletes the ledger inside it. `rm -rf ~` or
    // `rm -rf <workspace-parent>` destroys the protected child without ever
    // naming it, so an ancestor target is refused when the verb destroys.
    if (hasDestroyer) {
      for (const token of pathTokens) {
        const t = token.replace(/\/+$/, "");
        if (isAncestorOrEqual(t, d)) return true;
      }
    }
  }
  return false;
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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
    /^aisanity(?:\.mjs|\.js|\.cmd|\.exe)?\s+(status|pins|pin|heal|handoff-check|doctor|selftest|brief|recall|watch|incidents)(?:\s+(.*))?$/i,
  );
  if (!safeMatch) return false;

  const subcmd = safeMatch[1].toLowerCase();
  const rest = safeMatch[2] ?? "";
  if (subcmd !== "pin" && subcmd !== "recall" && referencesProtectedTokens(rest, protectedDirs)) {
    return false;
  }
  return true;
}

function isProtectedShellCommand(cmd, protectedDirs, workspaceCanon) {
  if (typeof cmd !== "string" || !cmd.trim()) return false;
  if (isSafeAisanityCliInvocation(cmd, protectedDirs)) return false;

  // Piping a listing into a removing verb can reach anything, including the
  // ledger, without ever naming it. Static inspection cannot prove the target,
  // so it is refused — unless a human operator has explicitly unlocked.
  if (refusesUnprovableIndirection(cmd)) return true;

  if (referencesProtectedTokens(cmd, protectedDirs, workspaceCanon)) return true;
  return resolvesIntoProtectedDir(cmd, protectedDirs);
}

function refusesUnprovableIndirection(cmd) {
  const norm = String(cmd).toLowerCase().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  // A listing piped into any removing verb — xargs, parallel, Remove-Item,
  // del, erase, ri — can reach anything without naming it.
  const destroyer = "(?:rm|del|erase|rd|rmdir|remove-item|ri|unlink|shred)";
  if (new RegExp(`\\|\\s*(?:xargs?|parallel)\\b[^\\n|]*\\b${destroyer}\\b`).test(norm)) return true;
  if (new RegExp(`\\|\\s*${destroyer}\\b`).test(norm)) return true;
  if (/\bfind(?:\.exe)?\b[^\n|]*-delete\b/.test(norm)) return true;
  if (/\bfind(?:\.exe)?\b[^\n|]*-exec\s+(?:rm|del)\b/.test(norm)) return true;
  return false;
}

/**
 * A relative path carries no protected token, so `cd <parent> && rm -rf
 * <basename>` reads as innocent. Replay the `cd`s and resolve every bare
 * relative token against the resulting directory before judging it.
 */
function resolvesIntoProtectedDir(cmd, protectedDirs) {
  if (!protectedDirs || protectedDirs.length === 0) return false;
  // A path that is only relative can still reach a protected dir, but only if
  // the shell first walks into an ancestor. Do not try to evaluate globs.
  let segments;
  try {
    segments = splitShellSegments(cmd);
  } catch {
    return true; // unparseable shells are refused, not trusted
  }

  for (const dir of protectedDirs) {
    if (!dir) continue;
    const d = String(dir).toLowerCase().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
    const parent = d.slice(0, d.lastIndexOf("/"));
    const base = d.slice(d.lastIndexOf("/") + 1);
    if (!base || !parent) continue;

    for (let i = 0; i < segments.length; i++) {
      const s = segments[i].trim();
      if (!s) continue;

      const cd = s.match(/^(?:cd|pushd|set-location)\s+(?:"([^"]+)"|'([^']+)'|(\S+))/i);
      if (!cd) continue;

      const target = String(cd[1] ?? cd[2] ?? cd[3] ?? "")
        .toLowerCase()
        .replace(/\\/g, "/")
        .replace(/\/{2,}/g, "")
        .replace(/\/+$/, "");
      // Only an exact parent match matters: that is the one directory from
      // which a bare `<basename>` names a protected path.
      if (target !== parent) continue;

      for (let j = i + 1; j < segments.length; j++) {
        const later = segments[j]
          .toLowerCase()
          .replace(/\\/g, "/")
          .replace(/\/{2,}/g, "/");
        // Bare relative reference to the protected basename, with or without
        // a glob or trailing path.
        if (new RegExp(`(?:^|[\\s"'\`|;&(])${escapeRegExp(base)}`).test(later)) return true;
        // Any wildcard after the cd could match it.
        if (/(?:^|[\s"'|;&(])[*?[]/.test(later) && later.includes("*")) return true;
      }
    }
  }
  return false;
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
      const mutationTargets = extractMutationTargets(target.kind, rawInput);

      try {
        // Guard 0a — Tamper Self-Defense (check chain before mutating/shell calls)
        //
        // A genuine tamper (bad hmac, gap, truncation, erasure) must refuse
        // mutations. A FAULT INSIDE THE GUARD ITSELF must not: that is what
        // turned one missing function into "no agent can edit any file, even
        // to fix it". Faults therefore degrade to unverified, and the recovery
        // CLI path stays reachable.
        let chain;
        let chainFault = null;
        try {
          chain = ledger.verifyChain();
        } catch (err) {
          chain = { ok: true, faulted: true };
          chainFault = String(err?.message ?? err);
        }
        if (!chain.ok && (target.kind === "write" || target.kind === "edit" || target.kind === "shell")) {
          try {
            const ws = ledger.resolveWorkspace(ctx?.workspaceCwd ?? ctx?.cwd ?? process.cwd());
            const host = String(ctx?.host ?? "cli");
            const sessionId = String(ctx?.sessionId ?? "default");
            const agentId = String(ctx?.agentId ?? "main");
            ledger.recordHeartbeat({
              workspaceId: ws.workspaceId,
              host,
              blocksDelta: 1,
              toolName: String(ctx?.toolName ?? ""),
              sessionId,
              agentId,
            });
            checkGateSpikeAndRecord(ledger, {
              workspaceId: ws.workspaceId,
              sessionId,
              agentId,
              host,
              code: GATE_CODES.TAMPERED,
              toolName: String(ctx?.toolName ?? ""),
              detail: chain.reason ?? "tampered chain",
            });
          } catch {
            // Preserve fail-closed throw.
          }
          throw new SanityGateError(
            GATE_CODES.TAMPERED,
            `Ledger integrity verification failed (${chain.reason ?? "tampered chain"}). Operator action required.`,
            { brokenSeq: chain.brokenSeq ?? null },
          );
        }
        if (chainFault && ledger.appendEvent) {
          // Record the fault for the operator without blocking the work.
          try {
            const ws = ledger.resolveWorkspace(ctx?.workspaceCwd ?? ctx?.cwd ?? process.cwd());
            const host = String(ctx?.host ?? "cli");
            const sessionId = String(ctx?.sessionId ?? "default");
            const agentId = String(ctx?.agentId ?? "main");
            ledger.appendEvent({
              workspaceId: ws.workspaceId,
              sessionId,
              agentId,
              kind: "internal_fault",
              payload: { phase: "verifyChain", message: chainFault },
            });
            ledger.recordHeartbeat({
              workspaceId: ws.workspaceId,
              host,
              faultsDelta: 1,
              toolName: String(ctx?.toolName ?? ""),
              sessionId,
              agentId,
            });
            ledger.recordIncident({
              workspaceId: ws.workspaceId,
              sessionId,
              agentId,
              host,
              severity: "critical",
              code: "INTERNAL_FAULT",
              summary: `Guard verifyChain caught internal error and failed open: ${chainFault}`,
              action: "Run 'aisanity doctor --json' and 'aisanity selftest' to inspect guard health.",
              detail: { phase: "verifyChain", message: chainFault },
            });
          } catch {
            // Never let fault reporting become the fault.
          }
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
        ledger.recordHeartbeat({
          workspaceId,
          host,
          callsDelta: 1,
          toolName: String(ctx?.toolName ?? ""),
          sessionId,
          agentId,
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
            ledger.recordHeartbeat({
              workspaceId,
              host,
              blocksDelta: 1,
              toolName: String(ctx?.toolName ?? ""),
              sessionId,
              agentId,
            });
            checkGateSpikeAndRecord(ledger, {
              workspaceId,
              sessionId,
              agentId,
              host,
              code,
              toolName: String(ctx?.toolName ?? ""),
              relPath: meta.relPath ?? null,
              detail,
              meta,
            });
          } catch {
            // Preserve fail-closed throw even if ledger append fails.
          }
          throw new SanityGateError(code, detail, meta);
        };

        // Guard 0b — Protected-Path Self-Defense
        // The LEDGER is never writable, lease or no lease: making this absolute
        // contains the damage of a forged lease. Host hook configuration still
        // honours the lease, because `aisanity init --claude/--cursor` is a
        // legitimate human-invoked write to exactly those files.
        if (target.kind === "write" || target.kind === "edit") {
          for (const mt of mutationTargets) {
            const absPath = resolveTargetAbsPath(workspaceCanon, mt.pathArg);
            if (!isProtectedFileTarget(absPath, protectedDirs)) continue;
            const isLedger = isLedgerTarget(absPath, protectedDirs);
            if (isLedger || !ledger.hasActiveOperatorLease()) {
              blockWithGate(
                GATE_CODES.PROTECTED_PATH,
                isLedger
                  ? `Mutation of the Ai-Sanity ledger '${mt.pathArg}' is locked. Operator unlock never applies to the ledger.`
                  : `Mutation of protected path '${mt.pathArg}' is locked without an active human operator lease.`,
                { targetPath: mt.pathArg },
              );
            }
          }
        }

        // Shell protection is checked INDEPENDENTLY of the lease and of the
        // file-mutation branch above. The indirection refusal is deliberately
        // blunt (a piped listing can reach anything), so a human who unlocked
        // may still run it; every path-token rule stays in force regardless.
        if (target.kind === "shell" && target.command) {
          if (isProtectedShellCommand(target.command, protectedDirs, workspaceCanon)) {
            const indirectionOnly =
              refusesUnprovableIndirection(target.command) &&
              !referencesProtectedTokens(target.command, protectedDirs, workspaceCanon) &&
              !resolvesIntoProtectedDir(target.command, protectedDirs);
            if (!(indirectionOnly && ledger.hasActiveOperatorLease())) {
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
        const recentInvocations = [];
        for (const ev of sessionEvents) {
          if (ev.kind === "heal_sync") {
            recentInvocations.length = 0;
            continue;
          }
          if (
            ev.kind !== "read_obs" &&
            ev.kind !== "write_obs" &&
            ev.kind !== "tool_ok" &&
            ev.kind !== "tool_error" &&
            ev.kind !== "verify_pass" &&
            ev.kind !== "verify_fail"
          ) {
            continue;
          }

          let p = {};
          try {
            p = JSON.parse(ev.payload_json || "{}");
          } catch {
            p = {};
          }

          const evProgressed =
            ev.kind === "verify_pass" ||
            (ev.kind === "write_obs" && p.digestChanged === true) ||
            (ev.kind === "read_obs" && p.obsChanged === true);

          const prevInv = recentInvocations[recentInvocations.length - 1];
          if (prevInv && p.invocationId && prevInv.invocationId === p.invocationId) {
            prevInv.progressed = prevInv.progressed || evProgressed;
          } else {
            recentInvocations.push({
              callSig: p.callSig ?? null,
              invocationId: p.invocationId ?? null,
              progressed: evProgressed,
            });
          }
        }

        if (recentInvocations.length >= 2) {
          const last1 = recentInvocations[recentInvocations.length - 1];
          const last2 = recentInvocations[recentInvocations.length - 2];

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
            last1.callSig === target.callSig &&
            last2.callSig === target.callSig &&
            !last1.progressed &&
            !last2.progressed
          ) {
            blockWithGate(
              GATE_CODES.REPEAT_CALL_BLOCK,
              `Identical non-progressing tool call repeated 3 times (${ctx?.toolName}, sig=${target.callSig.slice(0, 12)}). Change inputs or inspect state first.`,
              { callSig: target.callSig },
            );
          }
        }

        // Guard 2 — Call-Level File Observation Discipline (across all target files)
        if ((target.kind === "write" || target.kind === "edit") && mutationTargets.length > 0) {
          for (const mt of mutationTargets) {
            const absPath = resolveTargetAbsPath(workspaceCanon, mt.pathArg);
            const relPath = toWorkspaceRelPath(workspaceCanon, absPath);
            if (relPath !== null && relPath !== "") {
              const exists = fs.existsSync(absPath);
              if (!exists) {
                if (mt.op === "edit") {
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
            const msg = String(err?.message ?? err);
            ledger.appendEvent({
              workspaceId: resolved.workspaceId,
              sessionId: resolved.sessionId,
              agentId: resolved.agentId,
              kind: "internal_fault",
              toolName: String(ctx?.toolName ?? ""),
              payload: { phase: "beforeTool", message: msg },
            });
            ledger.recordHeartbeat({
              workspaceId: resolved.workspaceId,
              host: resolved.host,
              faultsDelta: 1,
              toolName: String(ctx?.toolName ?? ""),
              sessionId: resolved.sessionId,
              agentId: resolved.agentId,
            });
            ledger.recordIncident({
              workspaceId: resolved.workspaceId,
              sessionId: resolved.sessionId,
              agentId: resolved.agentId,
              host: resolved.host,
              severity: "critical",
              code: "INTERNAL_FAULT",
              summary: `Guard beforeTool caught internal error and failed open: ${msg}`,
              action: "Run 'aisanity doctor --json' and 'aisanity selftest' to inspect guard health.",
              detail: { phase: "beforeTool", message: msg },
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
        ledger.recordHeartbeat({
          workspaceId,
          host,
          callsDelta: 0,
          toolName: String(ctx?.toolName ?? ""),
          sessionId,
          agentId,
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

        if (target.kind === "write" || target.kind === "edit") {
          const mutationTargets = extractMutationTargets(target.kind, rawInput);
          const wsTargets = [];
          for (const mt of mutationTargets) {
            const mAbs = resolveTargetAbsPath(workspaceCanon, mt.pathArg);
            const mRel = toWorkspaceRelPath(workspaceCanon, mAbs);
            if (mRel !== null && mRel !== "") {
              wsTargets.push({ absPath: mAbs, relPath: mRel });
            }
          }

          if (wsTargets.length > 0) {
            const invocationId = crypto.randomBytes(6).toString("hex");
            let lastSeq = 0;
            for (let idx = 0; idx < wsTargets.length; idx++) {
              const item = wsTargets[idx];
              const prevObs = ledger.getObservation(workspaceId, sessionId, agentId, item.relPath);
              const prevCached = ledger.getCachedFile(workspaceId, item.relPath);
              const prevDigest = prevObs?.obs_digest ?? prevCached?.digest ?? "missing";
              const disk = computeFileDigest(item.absPath);
              ledger.upsertCachedFile(workspaceId, item.relPath, disk);
              const digestChanged = disk.digest !== prevDigest;

              const ev = ledger.appendEvent({
                workspaceId,
                sessionId,
                agentId,
                kind: "write_obs",
                toolName: String(ctx?.toolName ?? ""),
                relPath: item.relPath,
                byteEstimate: idx === 0 ? byteEstimate : 0,
                payload: {
                  callSig: target.callSig,
                  invocationId,
                  prevDigest,
                  digest: disk.digest,
                  digestChanged,
                },
              });
              lastSeq = ev.seq;

              if (disk.exists) {
                ledger.upsertObservation({
                  workspaceId,
                  sessionId,
                  agentId,
                  relPath: item.relPath,
                  digestInfo: disk,
                  seq: ev.seq,
                });
              } else {
                ledger.deleteObservation(workspaceId, sessionId, agentId, item.relPath);
              }
            }
            return { ok: true, kind: "write_obs", seq: lastSeq };
          }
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

    harvestPromptKnowledge(ctx = {}) {
      try {
        const text = String(ctx?.text ?? ctx?.prompt ?? "");
        const urls = extractPromptUrls(text);
        if (urls.length === 0) return { pinnedUrls: [] };
        const { workspaceId } = ledger.resolveWorkspace(ctx?.workspaceCwd ?? ctx?.cwd ?? process.cwd());
        const createdBy = String(ctx?.createdBy ?? "auto:prompt");
        const pinnedUrls = [];
        for (const url of urls) {
          ledger.addPin({ workspaceId, kind: "url", content: url, createdBy });
          pinnedUrls.push(url);
        }
        return { pinnedUrls };
      } catch {
        return { pinnedUrls: [] };
      }
    },

    buildKnowledgeCapsule(ctx = {}) {
      try {
        const { workspaceId } = resolveCtx(ledger, ctx);
        const pins = ledger.listPins(workspaceId);
        const hotspots = ledger.listVerifiedWorkspaceHotspots(workspaceId, 8);
        if (pins.length === 0 && hotspots.length === 0) {
          return null;
        }

        const openTag = "<aisanity-knowledge>\n";
        const closeTag = "\n</aisanity-knowledge>";
        const maxBody = MAX_KNOWLEDGE_CHARS - openTag.length - closeTag.length;
        const lines = [];
        let used = 0;

        const tryPush = (line) => {
          const addLen = (lines.length > 0 ? 1 : 0) + line.length;
          if (used + addLen > maxBody) return false;
          lines.push(line);
          used += addLen;
          return true;
        };

        for (const kind of ["url", "rule", "fact"]) {
          for (const pin of pins) {
            if (pin.kind !== kind) continue;
            const scope = pin.workspace_id ? "ws" : "global";
            const cleanContent = String(pin.content).replace(/\s+/g, " ").trim();
            tryPush(`[${kind}:${scope}] ${cleanContent}`);
          }
        }

        if (hotspots.length > 0) {
          tryPush(`[verified-files] ${hotspots.join(", ")}`);
        }

        if (lines.length === 0) return null;
        return `${openTag}${lines.join("\n")}${closeTag}`;
      } catch {
        return null;
      }
    },

    buildWorkingMemoryBlock(ctx = {}) {
      try {
        const { workspaceId, workspaceCanon, sessionId, agentId } = resolveCtx(ledger, ctx);
        const vitals = deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId });
        if (vitals.loadBand !== "mod" && vitals.loadBand !== "high") {
          return null;
        }

        const sessionEvents = ledger.listSessionEvents(workspaceId, sessionId, agentId);
        let startIdx = 0;
        for (let i = sessionEvents.length - 1; i >= 0; i--) {
          if (sessionEvents[i].kind === "compaction_inject") {
            startIdx = i + 1;
            break;
          }
        }
        const editedSet = new Set();
        for (let i = startIdx; i < sessionEvents.length; i++) {
          const ev = sessionEvents[i];
          if (ev.kind === "write_obs" && ev.rel_path) {
            editedSet.add(String(ev.rel_path));
          }
        }
        const editedList = Array.from(editedSet).sort().slice(0, 6);
        const unverifiedList = [...vitals.unverifiedFiles].sort().slice(0, 6);

        const parts = [`load=${vitals.loadBand}`];
        parts.push(`session-edits: ${editedList.length > 0 ? editedList.join(", ") : "none"}`);
        parts.push(`unverified: ${unverifiedList.length > 0 ? unverifiedList.join(", ") : "none"}`);
        if (vitals.loadBand === "high") {
          parts.push("tip: context load is high; delegate subtasks or run aisanity brief");
        }

        const openTag = "<aisanity-working-memory>";
        const closeTag = "</aisanity-working-memory>";
        let inner = parts.join(" | ");
        const maxInner = MAX_WORKING_MEMORY_CHARS - openTag.length - closeTag.length;
        if (inner.length > maxInner) {
          inner = `${inner.slice(0, maxInner - 3)}...`;
        }
        return `${openTag}${inner}${closeTag}`;
      } catch {
        return null;
      }
    },

    buildContextNudge(ctx = {}) {
      try {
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
      } catch {
        return null;
      }
    },

    buildCompactionInjection(ctx = {}) {
      const { workspaceId, sessionId, agentId } = resolveCtx(ledger, ctx);
      const pins = ledger.listPins(workspaceId);
      const hotspots = ledger.listVerifiedWorkspaceHotspots(workspaceId, 8);
      const obsFiles = ledger
        .listObservations(workspaceId, sessionId, agentId)
        .map((r) => String(r.rel_path))
        .slice(0, 10);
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
          hotspotsCount: hotspots.length,
          sessionFilesCount: obsFiles.length,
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
      if (hotspots.length > 0) {
        lines.push(`[verified-files] ${hotspots.join(", ")}`);
      }
      if (obsFiles.length > 0) {
        lines.push(`[session-files] ${obsFiles.join(", ")}`);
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
      const verifiedHotspots = ledger.listVerifiedWorkspaceHotspots(workspaceId, 8);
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
        verifiedHotspots,
        agents,
      };
    },

    getBrief(ctx = {}) {
      const status = this.getStatus(ctx);
      const pins = ledger.listPins(status.workspaceId).map((r) => ({
        pinId: Number(r.pin_id),
        kind: String(r.kind),
        scope: r.workspace_id ? "workspace" : "global",
        content: String(r.content),
      }));
      const sessionFiles = ledger
        .listObservations(status.workspaceId, status.sessionId, status.agentId)
        .map((r) => String(r.rel_path));
      const capsule = this.buildKnowledgeCapsule(ctx);
      const workingMemory = this.buildWorkingMemoryBlock(ctx);
      return {
        ...status,
        pins,
        sessionFiles,
        capsule,
        workingMemory,
      };
    },

    recall({ workspaceCwd, cwd, query = "", limit = 12 } = {}) {
      const { workspaceId } = ledger.resolveWorkspace(workspaceCwd ?? cwd ?? process.cwd());
      return ledger.recallKnowledge({ workspaceId, query, limit });
    },

    getWatchSnapshot(ctx = {}) {
      return computeWatchSnapshot(ledger, ctx);
    },

    listIncidents({ workspaceCwd, cwd, sessionId = null, limit = 20 } = {}) {
      const { workspaceId } = ledger.resolveWorkspace(workspaceCwd ?? cwd ?? process.cwd());
      return ledger.listIncidents({ workspaceId, sessionId, limit });
    },

    consumeObserverAlert(ctx = {}) {
      try {
        const { workspaceId, sessionId } = resolveCtx(ledger, ctx);
        const inc = ledger.consumeUnsurfacedIncident({ workspaceId, sessionId });
        return formatObserverAlertBlock(inc);
      } catch {
        return null;
      }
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
