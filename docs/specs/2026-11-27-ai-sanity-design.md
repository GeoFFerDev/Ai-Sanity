# Ai-Sanity (`aisanity`) — Architectural Design Specification

- **Date:** 2026-11-27
- **Repository:** https://github.com/GeoFFerDev/Ai-Sanity
- **Package / Binary:** `ai-sanity` (npm) / `aisanity` (single CLI binary)
- **Target Runtimes:** Node.js >= 22.5 (verified on Node v24.22.3 / SQLite 3.54.1) and Bun >= 1.4 (verified on OpenCode Desktop 2.4.1 embedded Bun 1.4.4)
- **External Runtime Dependencies:** Zero (built strictly on `node:sqlite`, `node:crypto`, `node:fs`, `node:path`, `node:child_process`, `node:os`)

---

## 1. Problem Statement & Design Principles

Long-running paid-API coding agents and multi-agent swarms suffer from two distinct failure modes when operating without aggressive chat compaction:

1. **Immediate Tool-Call Indiscipline (Calls #1–3):** Overwriting or editing files without reading current disk bytes, colliding with user edits or sibling subagents, and repeating identical failing tool invocations (`trash_loop`).
2. **Compounding Session Degradation:** Accumulating stale file observations, consecutive command failures, and unverified file mutations across long trajectories while critical user-provided URLs and architectural invariants risk disappearing if host auto-compaction fires.

### Non-Negotiable Engineering Invariants
1. **Call-Level Guards First, Score Second:** Individual unsafe mutations (`UNREAD_WRITE`, `STALE_READ`, `REPEAT_CALL_BLOCK`, `PROTECTED_PATH`) are blocked deterministically at the pre-tool boundary regardless of numeric score. The Sanity Score $S \in [0, 100]$ governs compounding multi-signal degradation (`< 70` Circuit-Breaker) and operator/agent observability.
2. **Real Host Enforcement, Not Advisory Stdout:** Primary enforcement runs inside host pre-tool hooks (OpenCode `ctx.tool.hook("execute.before")`, Claude Code / Cursor / Codex `PreToolUse` exit-2 hooks). `aisanity exec` is documented strictly as a Tier-3 cooperative wrapper for raw terminals lacking hook APIs.
3. **Zero Prompt-Prefix Cache Destruction:** Tool stdout is never mutated at any score, and system prompts are untouched while healthy ($S \ge 85$), preserving provider KV prefix caching and saving paid-API input tokens. Pinned URLs, rules, and verified facts are injected on compaction (`session.hook("compaction")` / `PreCompact`) or explicit query; a bounded `<aisanity-nudge>` appears only when $S < 85$.
4. **Zero Self-Report & Frozen Weights:** Every input to $S$ is passively machine-observed from filesystem stats and tool execution outcomes. Weight vectors and band thresholds (`85` / `70`) are frozen across all agents and modes so no agent can game its mode to evade the circuit-breaker.
5. **Append-Only Tamper-Evident Ledger:** Sanity state is derived from an HMAC-chained append-only `events` log in `~/.ai-sanity/ledger.sqlite` (`WAL` mode), protected by pre-tool path guards so a degraded agent cannot delete or rewrite its own score.

---

## 2. Storage Architecture & Relational Grain

All persistent state lives under `~/.ai-sanity/` (overridable via `AISANITY_HOME` only in isolated test harnesses; locked against agent mutation in production). Client repositories never receive dotfile clutter unless explicitly requested.

### 2.1 Filesystem Layout
- `~/.ai-sanity/ledger.sqlite` (+ `-wal`, `-shm`) — Single global SQLite database (`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;`).
- `~/.ai-sanity/secret.key` — 32-byte random HMAC key generated on first initialize (`0o600` POSIX mode; Windows user-only ACL via `icacls` where available).

### 2.2 Canonical Workspace Identity (Rename- & 8.3-Safe)
On every entry point, `resolveWorkspace(cwd)`:
1. Resolves `canon = fs.realpathSync.native(cwd)` with normalized drive-letter uppercase on Windows (`D:/Ai-Sanity/Ai-Sanity`) and strips trailing slashes.
2. Reads `st = fs.statSync(canon, { bigint: true })` to capture `(volume_dev = String(st.dev), root_ino = String(st.ino))`.
3. Optionally reads `.git/HEAD` -> root commit hash if a `.git` directory exists (pure file read, never spawning `git` subprocesses).
4. Matches `workspaces` table in priority order:
   - Exact `canonical_realpath` match;
   - Non-zero `(volume_dev, root_ino)` match (detects folder rename/move on the same filesystem and updates `canonical_realpath` in place without forking workspace history);
   - Matching `git_root_commit` when previous `canonical_realpath` no longer exists on disk.

### 2.3 SQLite Schema
```sql
CREATE TABLE IF NOT EXISTS workspaces (
  workspace_id TEXT PRIMARY KEY,
  canonical_realpath TEXT NOT NULL UNIQUE,
  volume_dev TEXT NOT NULL,
  root_ino TEXT NOT NULL,
  git_root_commit TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_files (
  workspace_id TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime_ns TEXT NOT NULL,
  digest TEXT NOT NULL,
  line_count INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, rel_path)
);

CREATE TABLE IF NOT EXISTS agent_sessions (
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  parent_session_id TEXT,
  parent_agent_id TEXT,
  host TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id, agent_id)
);

CREATE TABLE IF NOT EXISTS agent_observations (
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  obs_size INTEGER NOT NULL,
  obs_mtime_ns TEXT NOT NULL,
  obs_digest TEXT NOT NULL,
  obs_lines INTEGER NOT NULL,
  obs_seq INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id, agent_id, rel_path)
);

CREATE TABLE IF NOT EXISTS pins (
  pin_id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT, -- NULL means global across all workspaces
  kind TEXT NOT NULL CHECK (kind IN ('url', 'rule', 'fact')),
  content TEXT NOT NULL,
  created_by TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE (workspace_id, kind, content)
);

CREATE TABLE IF NOT EXISTS operator_leases (
  lease_id INTEGER PRIMARY KEY CHECK (lease_id = 1),
  unlocked_until_ms INTEGER NOT NULL,
  reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN (
    'session_start',
    'read_obs',
    'write_obs',
    'tool_ok',
    'tool_error',
    'verify_pass',
    'verify_fail',
    'gate_block',
    'heal_sync',
    'compaction_inject',
    'internal_fault'
  )),
  tool_name TEXT,
  rel_path TEXT,
  byte_estimate INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  prev_hmac TEXT NOT NULL,
  hmac TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session_agent
  ON events (workspace_id, session_id, agent_id, seq);
```

### 2.4 Fast Byte-Safe Digest (`computeFileDigest`)
- **Ignore Rules:** Paths matching `.git/**`, `node_modules/**`, `dist/**`, `build/**`, `.next/**`, `__pycache__/**`, OneDrive temp locks (`~$*`, `*.tmp`), and top-level `.gitignore` globs are excluded from passive workspace drift scans unless explicitly targeted by a read/write tool call.
- **Stat-First Cache (`~0.07 ms`):** Reads `statSync(absPath, { bigint: true })`. If `(size, String(mtimeNs))` equals `workspace_files.(size, mtime_ns)`, returns cached `digest` without reading file bytes.
- **Full Raw Buffer Digest (`size <= 8,388,608` bytes):** Reads raw `Buffer` (never decoding UTF-8, preventing crashes on non-UTF8 or corrupted files), counts `0x0A` bytes for `line_count`, computes `"sha256:" + sha256(buf)`.
- **Large-File Boundary Digest (`size > 8,388,608` bytes):** Reads first `65,536` bytes and last `65,536` bytes via file descriptor, computes `"bound64k:" + size + ":" + sha256(sizeBuf || head64k || tail64k)`, sets `line_count = -1`, and closes the descriptor in `finally`.

---

## 3. Deterministic Pre-Tool Guards & State Transitions

Every pre-tool interception (`beforeTool`) runs in strict order:

### 3.1 Guard 0 — Tamper & Protected-Path Self-Defense (`PROTECTED_PATH` / `TAMPERED`)
1. Verify tail HMAC chain continuity. If `events` has gaps or an invalid `hmac`, refuse all mutating and shell calls (`[AISANITY_GATE:TAMPERED]`).
2. Check if an interactive human operator lease is currently active (`unlocked_until_ms > Date.now()`). If **not** unlocked:
   - Deny any `write`, `edit`, `patch`, `multiedit`, or file-deletion tool targeting `~/.ai-sanity/**`, `~/.config/opencode/plugins/ai-sanity*`, `~/.config/opencode/opencode.json`, `~/.claude/settings.json`, or `~/.cursor/hooks.json`.
   - Deny any `bash` / shell command string whose normalized tokens access `.ai-sanity` or host plugin config files, except read-only/healing CLI invocations (`aisanity status|pins|pin|heal|verify|handoff-check|doctor|selftest`).

### 3.2 Guard 1 — Identical Repeat-Call Loop Block (`REPEAT_CALL_BLOCK`)
Normalize `(tool_name, canonical_input_json)` to `call_sig = sha256(...)`. Inspect the trailing events for `(workspace_id, session_id, agent_id)`: if the last two tool invocations had the exact same `call_sig` and neither mutated a file digest nor passed verification, refuse invocation #3 with `[AISANITY_GATE:REPEAT_CALL_BLOCK]` and log `kind = 'gate_block'`.

### 3.3 Guard 2 — Call-Level File Observation Discipline (`UNREAD_WRITE` / `STALE_READ`)
For any file-mutating tool (`write`, `edit`, `patch`, `multiedit`) targeting `absPath` inside the workspace:
1. **New File Case (`!fs.existsSync(absPath)`):**
   - `write` is **allowed** without prior `read`. On `afterTool` completion, `obs_digest` is recorded in `agent_observations` and `write_obs` is appended to `events`.
   - `edit` / `patch` on a non-existent file is refused with `[AISANITY_GATE:FILE_MISSING]` so the agent checks directory paths instead of hallucinating paths.
2. **Existing File Case (`fs.existsSync(absPath)`):**
   - Look up `agent_observations` for `(workspace_id, session_id, agent_id, rel_path)`.
   - If absent -> **Refuse once** with `[AISANITY_GATE:UNREAD_WRITE]` ("Target file exists on disk and has not been read by this agent in this session. Read it first.").
   - If present -> Compute live `disk = computeFileDigest(absPath)`. If `disk.digest !== row.obs_digest` -> **Refuse once** with `[AISANITY_GATE:STALE_READ]` ("Target file changed on disk since your last read (`obs=${row.obs_digest.slice(0,15)}`, `now=${disk.digest.slice(0,15)}`). Read current file contents before editing.").
3. **Post-Read & Post-Write Observation Sync (`afterTool`):**
   - Successful `read` of `absPath` -> upserts `agent_observations` with current `computeFileDigest(absPath)` and appends `read_obs`.
   - Successful `write` / `edit` / `patch` of `absPath` -> upserts `agent_observations` for **only the acting `(session_id, agent_id)`** with the new post-write `computeFileDigest(absPath)` and appends `write_obs`. Sibling agents' `agent_observations` retain their older `obs_digest`, automatically catching cross-agent stale edits!

### 3.4 Guard 3 — Compounding Sanity Circuit-Breaker (`SANITY_BREAKER` at $S < 70$)
Compute current $S$ for `(workspace_id, session_id, agent_id)`. If $S < 70$:
- **Permitted Recovery Actions:** `read`, `list`, `glob`, `grep`, `aisanity_*` tools, `aisanity heal`, `aisanity verify`, and recognized test/typecheck/lint/read-only shell commands (`isRecoveryShellCommand(cmd)`).
- **Blocked Actions:** All file mutations (`write`, `edit`, `patch`, `multiedit`) and arbitrary shell mutations are refused with `[AISANITY_GATE:SANITY_BREAKER]` listing exact $(S, x, c, u)$ values and the concrete command(s) needed to restore $S \ge 70$.
- Every refusal under Guards 0–3 logs `kind = 'gate_block'`, **never** `kind = 'tool_error'`, ensuring gate blocks never inflate error thrash $c$.

---

## 4. Frozen Mathematical Sanity & Load Model

### 4.1 Derived Inputs per `(workspace_id, session_id, agent_id)`
1. **Stale Observed Files ($x \in \mathbb{Z}_{\ge 0}$):** Count of non-ignored rows in `agent_observations` for `(workspace_id, session_id, agent_id)` where either the file was deleted externally or `computeFileDigest(absPath).digest !== obs_digest`.
2. **Consecutive Real Errors ($c \in \mathbb{Z}_{\ge 0}$):** Derived by scanning `events` for `(workspace_id, session_id, agent_id)` in order:
   - `tool_error` or `verify_fail` -> $c \leftarrow c + 1$
   - `write_obs` or `verify_pass` -> $c \leftarrow 0$
   - `read_obs` or `tool_ok` (on a distinct input signature from the previous call) -> $c \leftarrow \max(0, c - 1)$
   - `gate_block` -> $c$ unchanged
3. **Unverified Mutated Files ($u \in \mathbb{Z}_{\ge 0}$):** Count of distinct `rel_path` entries with `kind = 'write_obs'` by `(workspace_id, session_id, agent_id)` whose `seq` is greater than the latest `kind = 'verify_pass'` event `seq` in `workspace_id`.

### 4.2 Closed-Form Equations & Frozen Weights `(40, 40, 20)`
$$D_{\text{reality}}(x) = 40 \cdot \left(1 - e^{-x / 3}\right)$$

$$D_{\text{thrash}}(c) = \frac{40c}{1 + c}$$

$$D_{\text{unverified}}(u) = 20 \cdot \left(1 - e^{-u / 4}\right)$$

$$S = \operatorname{clamp}_{0, 100}\!\left(\operatorname{round}\!\Big(100 - \big(D_{\text{reality}}(x) + D_{\text{thrash}}(c) + D_{\text{unverified}}(u)\big)\Big)\right)$$

### 4.3 Operating Bands (Identical Across All Agents & Modes)
- **`85–100` (`HEALTHY`):** Zero prompt injection, zero stdout mutation. Full tool access (subject to Guards 0–2).
- **`70–84` (`STRAINED`):** Pre-drop self-correction band. In OpenCode, `session.hook("context")` appends a single bounded `<aisanity-nudge>` system block (`<= 280 chars`) naming the exact stale file(s) or unverified count; disappears automatically once $S \ge 85$.
- **`0–69` (`CRITICAL` / Breaker Lock):** Guard 3 activates (`SANITY_BREAKER`). Running `aisanity heal` re-syncs acknowledged stale observations ($x \to 0$) and running a passing test/check (`verify_pass`) clears $u \to 0$ and $c \to 0$, restoring $S \to 100$.

### 4.4 Context Load Indicator (`load`)
Computed from cumulative `byte_estimate` in `events` for `(workspace_id, session_id)` since session start or last `compaction_inject`:
- `low`: $< 204,800$ bytes ($< 200\text{ KB}$, $\approx 50\text{k}$ tokens)
- `mod`: $204,800 \text{ – } 614,400$ bytes ($200\text{–}600\text{ KB}$, $\approx 50\text{k–}150\text{k}$ tokens)
- `high`: $> 614,400$ bytes ($> 600\text{ KB}$, $> 150\text{k}$ tokens — signals subagent delegation recommended)

---

## 5. Subagent Lineage & Handoff Quarantine

1. **Isolated Subagent Vitals:** Each `(session_id, agent_id)` maintains independent `(x, c, u, S)` rows and `agent_observations`.
2. **Workspace Handoff Quarantine (`aisanity handoff-check`):**
   - Queries all `write_obs` events across **every** agent/subagent in `workspace_id` occurring after the workspace's latest `verify_pass` event.
   - If any unverified mutations exist (e.g., Subagent `maker` edited 2 files and returned without running tests), `handoff-check` lists the exact `(rel_path, session_id, agent_id)` tuples and exits with code `78` (`EX_UNVERIFIED_HANDOFF`). Once the parent or checker runs a passing verification command (`verify_pass`), `handoff-check` exits `0`.

---

## 6. Universal Host Surfaces

### 6.1 OpenCode Plugin (`src/adapters/opencode-plugin.mjs`)
- Installed globally by `aisanity init --global` to `~/.config/opencode/plugins/ai-sanity.js` (auto-discovered by OpenCode 2.4.1 without modifying `opencode.json`).
- Exports dual V2 (`{ id: "ai-sanity", async setup(ctx) }`) + V1 (`async server(input)`) module; `setup(ctx)` returns `() => engine.close()` so embedded Bun 1.4.4 closes SQLite handles cleanly on shutdown.
- Hooks:
  - `ctx.tool.hook("execute.before")` — normalizes `input.path ?? input.filePath ?? input.file_path`, enforces Guards 0–3 by throwing `[AISANITY_GATE:<CODE>] ...` (verified on OpenCode 2.4.1 not to trigger `execute.after` error pollution).
  - `ctx.tool.hook("execute.after")` — records `read_obs`, `write_obs`, `tool_error`, `verify_pass`/`verify_fail` (detecting standard test/typecheck commands automatically when `bash` exits `0`), and `tool_ok`.
  - `ctx.session.hook("context")` — silent when $S \ge 85$; emits bounded `<aisanity-nudge>` only when $S < 85$.
  - `ctx.session.hook("compaction")` (+ V1 `experimental.session.compacting`) — injects active global + workspace `pins` (`url`, `rule`, `fact`) and current unverified file list so host compaction never loses user links or constraints.
  - `ctx.tool.transform` — registers `aisanity` namespace tools: `vitals`, `pin`, `heal`, `handoff_check`.

### 6.2 Native JSON Hook Adapter (`aisanity hook <claude|cursor|codex>`)
- Reads tool/compaction JSON payload from `stdin`, maps `PreToolUse` -> `beforeTool` (exiting `2` with gate message on `stderr` when blocked, `0` when allowed), `PostToolUse` -> `afterTool`, and `PreCompact` -> `onCompacting`.
- `aisanity init --global` generates merge-safe hook snippets for Claude Code (`~/.claude/settings.json` backup + opt-in install) and Cursor (`~/.cursor/hooks.json`).

### 6.3 Global CLI (`aisanity`)
- `aisanity status [--json] [--session <id>] [--agent <id>]` — displays $S$, $(x, c, u)$, `load`, active pins count, and subagent swarm table.
- `aisanity pin <url|rule|fact> <text> [--global]` | `aisanity pins [--json]` | `aisanity unpin <id>`
- `aisanity heal [--session <id>] [--agent <id>]` — stats all observed files for the agent, prints concise byte/line/digest changes for stale files, updates `agent_observations` to current disk state ($x \to 0$), and prints remaining recovery steps if $c > 0$ or $u > 0$.
- `aisanity verify -- <command...>` — executes verification command, records `verify_pass` (`exit 0`, resetting $u \to 0, c \to 0$) or `verify_fail` (non-zero), and returns the child's exact exit code.
- `aisanity handoff-check [--json]` — exits `0` if all workspace mutations since last `verify_pass` are verified, else exits `78`.
- `aisanity exec -- <command...>` — Tier-3 cooperative shell wrapper for hookless terminal agents; exits `77` on `SANITY_BREAKER` lock without incrementing $c$.
- `aisanity mcp` — zero-dep JSON-RPC 2.0 `stdio` MCP server exposing `vitals`, `pin`, `heal`, `handoff_check` (`< 350` schema tokens).
- `aisanity init [--global] [--opencode] [--claude] [--cursor]` | `aisanity doctor` | `aisanity selftest`
- `aisanity operator unlock [--minutes 5]` | `aisanity operator lock` | `aisanity operator reset-ledger` — requires genuine interactive human TTY (`process.stdin.isTTY === true` and absence of agent harness env markers).

---

## 7. Failure Modes & Self-Test Contract

1. **Assert-Based Hook Self-Test (`aisanity selftest`):**
   Runs automatically during `aisanity init`, `aisanity doctor`, and CI against an isolated temp `AISANITY_HOME`. Asserts:
   - V2 (`event.input.path`) and V1 (`output.args.filePath`) payload normalization;
   - `UNREAD_WRITE`, `STALE_READ`, `REPEAT_CALL_BLOCK`, `PROTECTED_PATH`, `SANITY_BREAKER`, and `TAMPERED` gate blocks;
   - `gate_block` zero-impact on `consecutive_errors` ($c$);
   - Non-UTF8 byte buffer hashing, `> 8 MB` boundary hashing, UTF-8 BOM JSON parsing, and Windows 8.3 `realpathSync.native` workspace matching;
   - Subagent observation isolation and `handoff-check` exit `78` -> `0` transition.
2. **Fail-Open vs. Fail-Closed Boundary:**
   - Intentional `SanityGateError` (`PROTECTED_PATH`, `TAMPERED`, `UNREAD_WRITE`, `STALE_READ`, `REPEAT_CALL_BLOCK`, `SANITY_BREAKER`) -> **Fail-Closed**.
   - Unexpected internal runtime errors (e.g., transient `EPERM` statting an OS lockfile) -> catch, append `internal_fault` if DB reachable, and **Fail-Open** so the user's host session never crashes.

---

## 8. Commercial Verification Matrix

1. **Unit & Mathematical Invariant Suite (`tests/unit.test.mjs`):** Executed under both `node --test` (Node 24) and `BUN_BE_BUN=1 opencode-cli.exe test` (Bun 1.4.4).
2. **60-Turn Multi-Agent Non-Compacting Simulation (`tests/simulation.test.mjs`):** Parent + 2 subagents operating concurrently on real temp files: proves call-#1 stale-write block, call-#3 repeat-loop block, compounding drop below `70`, subagent unverified handoff detection (`exit 78`), and full homeostatic recovery to $S = 100$ via `heal` + `verify` without compacting history.
3. **Live Harness E2E Suite (`tests/e2e.test.mjs`):**
   - Real `opencode-cli.exe run --standalone --archived` session proving live plugin interception, self-protection against `~/.ai-sanity` tampering, compaction pin survival, and clean exit `0`.
   - Native JSON `PreToolUse` stdin hook exit-`2` / exit-`0` contract test.
   - `aisanity mcp` framed stdio JSON-RPC `initialize` -> `tools/list` -> `tools/call` test.
   - Global `npm link` / `aisanity` PATH execution across `D:\Ai-Sanity\Ai-Sanity` and a separate non-git directory.
