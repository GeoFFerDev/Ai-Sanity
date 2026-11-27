# Ai-Sanity (`aisanity`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, test, and verify `ai-sanity` (`aisanity`), a zero-dependency cross-harness cognitive vitals and pre-tool reality-grounding system for AI agents and subagents operating without context compaction.

**Architecture:** One synchronous zero-dependency ESM core backed by an HMAC-chained append-only SQLite WAL ledger (`~/.ai-sanity/ledger.sqlite`) with stat-first raw-Buffer file digests, call-level pre-tool guards (`PROTECTED_PATH`, `TAMPERED`, `REPEAT_CALL_BLOCK`, `UNREAD_WRITE`, `STALE_READ`, `SANITY_BREAKER`), and a frozen `(40, 40, 20)` Sanity Vitals formula. Four thin host surfaces share that core without logic duplication: an OpenCode V2/V1 plugin, a `PreToolUse`/`PostToolUse`/`PreCompact` JSON hook filter, a stdio JSON-RPC MCP server, and the global `aisanity` CLI.

**Tech Stack:** Node.js >= 22.5 (`v24.22.3` verified) and Bun >= 1.4 (`Bun 1.4.4` embedded in `opencode-cli.exe` verified), using built-in `node:sqlite`, `node:crypto`, `node:fs`, `node:path`, `node:child_process`, `node:os`, `node:test`, and `node:assert/strict`.

**Spec:** `D:/Ai-Sanity/Ai-Sanity/docs/specs/2026-11-27-ai-sanity-design.md`

## Global Constraints

- **Runtime floors:** Node.js >= 22.5.0 and Bun >= 1.4.0; `"type": "module"`; zero third-party `dependencies` in `package.json`.
- **Single binary name:** `aisanity` (`"bin": { "aisanity": "./bin/aisanity.mjs" }`), package name `"ai-sanity"`.
- **Zero repo pollution:** Persistent state lives in `~/.ai-sanity/ledger.sqlite` (`WAL` mode, `busy_timeout = 5000`, `synchronous = NORMAL`, `foreign_keys = ON`) and `~/.ai-sanity/secret.key` (`0o600` / user ACL). Tests MUST pass explicit isolated `homeDir` temp directories and MUST close SQLite handles via `.close()` in `after`/`finally` so Bun 1.4.4 exits `0` without hanging.
- **Byte-safe hashing:** Never decode workspace files as UTF-8 when computing digests; hash raw `Buffer` bytes (`<= 8,388,608` bytes -> `"sha256:" + hex` + `0x0A` newline count; `> 8,388,608` bytes -> `"bound64k:" + size + ":" + hex` over 8-byte size + first 64 KB + last 64 KB, `lineCount = -1`). Strip leading `\uFEFF` BOM whenever parsing JSON config/stdin.
- **Frozen Sanity weights & thresholds:** `D_reality(x) = 40 * (1 - Math.exp(-x / 3))`, `D_thrash(c) = (40 * c) / (1 + c)`, `D_unverified(u) = 20 * (1 - Math.exp(-u / 4))`, `S = clamp(0, 100, Math.round(100 - (D_reality + D_thrash + D_unverified)))`. Bands: `85..100` `HEALTHY`, `70..84` `STRAINED`, `0..69` `CRITICAL`. Load bands on session bytes: `< 204800` `low`, `204800..614400` `mod`, `> 614400` `high`.
- **Gate blocks never inflate errors:** Every intentional refusal throws `SanityGateError` (`[AISANITY_GATE:<CODE>] ...`) and records `kind = 'gate_block'`, never `tool_error`.
- **Prompt-prefix cache safety:** Tool stdout is never mutated at any score; `session.hook("context")` emits nothing when `S >= 85`.

---

## File Map

- `package.json` — ESM package manifest, `aisanity` bin entry, test scripts.
- `.gitignore` — Excludes `node_modules/`, `.superpowers/`, `*.sqlite*`, `tmp/`.
- `src/core/errors.mjs` — `GATE_CODES`, `EXIT_CODES`, and `SanityGateError`.
- `src/core/digest.mjs` — Canonical path resolution, `.gitignore`/noise filtering, stat-first raw-Buffer and `>8 MB` boundary file digesting.
- `src/core/ledger.mjs` — SQLite WAL storage, secret key management, HMAC event chain, workspace `(dev, ino)` rename-safe identity, per-agent observations, pins, and operator leases.
- `src/core/vitals.mjs` — Closed-form Sanity equations, per-agent state derivation, load classification, and workspace subagent handoff quarantine check.
- `src/core/guards.mjs` — `createEngine({ homeDir })` implementing Guards 0–3 (`beforeTool`, `afterTool`, `buildContextNudge`, `buildCompactionInjection`, `healAgent`).
- `src/core/selftest.mjs` — Deterministic `runSelfTest()` suite invoked by `aisanity selftest`, `init`, and `doctor`.
- `src/adapters/opencode-plugin.mjs` — Dual V2 (`id`, `setup`) + V1 (`server`) OpenCode plugin.
- `src/adapters/hook-runner.mjs` — Stdin JSON hook processor for Claude Code, Cursor, and Codex.
- `src/adapters/mcp-server.mjs` — Zero-dep stdio JSON-RPC 2.0 MCP server (`Content-Length` and newline JSON framing).
- `src/cli.mjs` & `bin/aisanity.mjs` — CLI parser and command dispatcher.
- `src/index.mjs` — Programmatic barrel exports.
- `tests/digest-and-ledger.test.mjs` — Unit tests for Task 1.
- `tests/vitals-and-guards.test.mjs` — Unit tests for Task 2.
- `tests/adapters-and-cli.test.mjs` — Integration tests for Task 3.
- `tests/simulation-60turn.test.mjs` — 60-turn multi-agent simulation for Task 4.
- `tests/e2e-live-harnesses.test.mjs` — Live `opencode-cli.exe` (Bun 1.4.4) + global CLI E2E tests for Task 5.
- `README.md` & `LICENSE` — Commercial documentation and MIT license.

---

### Task 1: Package Scaffold, Byte-Safe Digester, & HMAC-Chained SQLite WAL Ledger

**Files:**
- Create: `package.json`
- Create: `.gitignore`
- Create: `src/core/errors.mjs`
- Create: `src/core/digest.mjs`
- Create: `src/core/ledger.mjs`
- Test: `tests/digest-and-ledger.test.mjs`

**Interfaces:**
- Consumes: Node/Bun built-ins (`node:sqlite`, `node:crypto`, `node:fs`, `node:path`, `node:os`).
- Produces:
  - `src/core/errors.mjs`:
    - `GATE_CODES = Object.freeze({ PROTECTED_PATH, TAMPERED, REPEAT_CALL_BLOCK, FILE_MISSING, UNREAD_WRITE, STALE_READ, SANITY_BREAKER })`
    - `EXIT_CODES = Object.freeze({ OK: 0, ERROR: 1, HOOK_DENY: 2, SANITY_LOCK: 77, UNVERIFIED_HANDOFF: 78 })`
    - `class SanityGateError extends Error { constructor(code, detail, meta = {}) }` (formats message as `[AISANITY_GATE:${code}] ${detail}`)
  - `src/core/digest.mjs`:
    - `canonicalizePath(inputPath) -> string` (uses `fs.realpathSync.native` when target or ancestor exists, normalizes Windows drive letter uppercase + `/` separators)
    - `toWorkspaceRelPath(workspaceCanon, targetPath) -> string | null` (returns normalized relative path if inside workspace, else `null`)
    - `loadIgnoreMatcher(workspaceCanon) -> (relPath: string) => boolean`
    - `computeFileDigest(absPath, cachedRow = null) -> { exists: boolean, size: number, mtimeNs: string, digest: string, lineCount: number, fromCache: boolean }`
    - `stripBom(text) -> string`
  - `src/core/ledger.mjs`:
    - `openLedger({ homeDir }) -> Ledger` with methods:
      - `resolveWorkspace(cwd) -> { workspaceId, canonicalRealpath, volumeDev, rootIno, gitRootCommit }`
      - `ensureAgentSession({ workspaceId, sessionId, agentId, parentSessionId = null, parentAgentId = null, host = 'cli' })`
      - `getCachedFile(workspaceId, relPath)` / `upsertCachedFile(workspaceId, relPath, digestInfo)`
      - `getObservation(workspaceId, sessionId, agentId, relPath)` / `upsertObservation({ workspaceId, sessionId, agentId, relPath, digestInfo, seq })` / `listObservations(workspaceId, sessionId, agentId)` / `deleteObservation(workspaceId, sessionId, agentId, relPath)`
      - `appendEvent({ workspaceId, sessionId, agentId, kind, toolName = null, relPath = null, byteEstimate = 0, payload = {} }) -> { seq, hmac }`
      - `listSessionEvents(workspaceId, sessionId, agentId)` / `listWorkspaceEvents(workspaceId)`
      - `verifyChain() -> { ok: boolean, count: number, brokenSeq?: number, reason?: string }`
      - `addPin({ workspaceId = null, kind, content, createdBy = 'operator' })` / `listPins(workspaceId)` / `removePin(pinId)`
      - `setOperatorLease({ durationMs, reason })` / `clearOperatorLease()` / `hasActiveOperatorLease()`
      - `resetLedger()`
      - `close()`

- [ ] **Step 1: Write the failing test (`tests/digest-and-ledger.test.mjs`)**

```javascript
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "../src/core/errors.mjs";
import { canonicalizePath, computeFileDigest, loadIgnoreMatcher, stripBom, toWorkspaceRelPath } from "../src/core/digest.mjs";
import { openLedger } from "../src/core/ledger.mjs";

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("computeFileDigest uses stat-first cache, handles invalid UTF-8 bytes, and hashes >8MB via 64KB boundaries", () => {
  const dir = mkTmp("aisanity-digest-");
  try {
    const invalidUtf8 = path.join(dir, "corrupt.md");
    fs.writeFileSync(invalidUtf8, Buffer.from([0xff, 0xfe, 0x0a, 0x80, 0x41, 0x0a]));
    const d1 = computeFileDigest(invalidUtf8);
    assert.equal(d1.exists, true);
    assert.equal(d1.lineCount, 2);
    assert.equal(d1.fromCache, false);
    assert.match(d1.digest, /^sha256:[0-9a-f]{64}$/);

    const d2 = computeFileDigest(invalidUtf8, { size: d1.size, mtime_ns: d1.mtimeNs, digest: d1.digest, line_count: d1.lineCount });
    assert.equal(d2.fromCache, true);
    assert.equal(d2.digest, d1.digest);

    const bigFile = path.join(dir, "huge.bin");
    const bigBuf = Buffer.alloc(8 * 1024 * 1024 + 4096, 0x42);
    bigBuf[0] = 0x11;
    bigBuf[bigBuf.length - 1] = 0x99;
    fs.writeFileSync(bigFile, bigBuf);
    const dBig = computeFileDigest(bigFile);
    assert.equal(dBig.lineCount, -1);
    assert.match(dBig.digest, /^bound64k:8392704:[0-9a-f]{64}$/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("canonicalizePath normalizes case/slashes, stripBom strips UTF-8 BOM, and ignore matcher respects .gitignore", () => {
  const dir = mkTmp("aisanity-canon-");
  try {
    fs.writeFileSync(path.join(dir, ".gitignore"), "coverage/\n*.log\n");
    const canon = canonicalizePath(dir);
    assert.ok(!canon.includes("\\"));
    assert.equal(toWorkspaceRelPath(canon, path.join(dir, "src", "a.js")), "src/a.js");
    assert.equal(toWorkspaceRelPath(canon, path.resolve(dir, "..", "outside.js")), null);

    const isIgnored = loadIgnoreMatcher(canon);
    assert.equal(isIgnored("node_modules/pkg/index.js"), true);
    assert.equal(isIgnored("coverage/lcov.info"), true);
    assert.equal(isIgnored("debug.log"), true);
    assert.equal(isIgnored("src/index.mjs"), false);
    assert.equal(stripBom("\uFEFF{\"ok\":true}"), "{\"ok\":true}");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Ledger preserves workspace identity across folder rename, isolates subagent observations, and detects HMAC tampering", () => {
  const homeDir = mkTmp("aisanity-home-");
  const parentDir = mkTmp("aisanity-ws-");
  const wsA = path.join(parentDir, "project-alpha");
  const wsB = path.join(parentDir, "project-renamed");
  fs.mkdirSync(wsA);
  const ledger = openLedger({ homeDir });
  try {
    const resolved1 = ledger.resolveWorkspace(wsA);
    fs.renameSync(wsA, wsB);
    const resolved2 = ledger.resolveWorkspace(wsB);
    assert.equal(resolved2.workspaceId, resolved1.workspaceId);

    ledger.ensureAgentSession({ workspaceId: resolved2.workspaceId, sessionId: "ses_1", agentId: "build", host: "opencode" });
    ledger.ensureAgentSession({ workspaceId: resolved2.workspaceId, sessionId: "ses_1", agentId: "explore", parentSessionId: "ses_1", parentAgentId: "build", host: "opencode" });

    const ev1 = ledger.appendEvent({ workspaceId: resolved2.workspaceId, sessionId: "ses_1", agentId: "build", kind: "read_obs", relPath: "a.txt", payload: { digest: "sha256:111" } });
    ledger.upsertObservation({
      workspaceId: resolved2.workspaceId,
      sessionId: "ses_1",
      agentId: "build",
      relPath: "a.txt",
      digestInfo: { size: 10, mtimeNs: "100", digest: "sha256:111", lineCount: 1 },
      seq: ev1.seq,
    });

    assert.equal(ledger.getObservation(resolved2.workspaceId, "ses_1", "build", "a.txt").obs_digest, "sha256:111");
    assert.equal(ledger.getObservation(resolved2.workspaceId, "ses_1", "explore", "a.txt"), undefined);

    assert.deepEqual(ledger.verifyChain(), { ok: true, count: 1 });

    // Direct SQLite mutation must break HMAC verification
    ledger.db.prepare("UPDATE events SET payload_json = '{\"forged\":true}' WHERE seq = 1").run();
    const tampered = ledger.verifyChain();
    assert.equal(tampered.ok, false);
    assert.equal(tampered.brokenSeq, 1);

    const err = new SanityGateError(GATE_CODES.TAMPERED, "chain broken");
    assert.match(err.message, /^\[AISANITY_GATE:TAMPERED\]/);
  } finally {
    ledger.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(parentDir, { recursive: true, force: true });
  }
});
```

- [ ] **Step 2: Create minimal `package.json` and `.gitignore`, then run test to verify RED**

Create `package.json` (`"type": "module"`, `"scripts": { "test": "node --test tests/*.test.mjs" }`) and `.gitignore`, then run:
`node --test tests/digest-and-ledger.test.mjs`
Expected: FAIL (`ERR_MODULE_NOT_FOUND` for `../src/core/errors.mjs`).

- [ ] **Step 3: Implement `src/core/errors.mjs`, `src/core/digest.mjs`, and `src/core/ledger.mjs`**

Implement exact specifications from Spec Sections 2.1–2.4 and Task 1 `Produces` signatures:
- `errors.mjs`: Frozen `GATE_CODES`, `EXIT_CODES`, and `SanityGateError`.
- `digest.mjs`: Resolve existing ancestor with `fs.realpathSync.native` and join non-existent leaf segments cleanly so `canonicalizePath` works for both existing files and not-yet-created `write` targets; normalize drive letters (`^[a-z]:` -> uppercase) and `/` separators; parse `.gitignore` lines into fast segment/glob matchers; implement `computeFileDigest` with `statSync(..., { bigint: true })`, raw `Buffer` SHA-256 + `0x0A` scan up to `8_388_608` bytes, and `fs.openSync`/`fs.readSync`/`fs.closeSync` 64 KB head+tail SHA-256 above `8_388_608` bytes.
- `ledger.mjs`: Create `homeDir`, load or generate 32-byte `secret.key` (`mode: 0o600`), open `ledger.sqlite` via `DatabaseSync`, set `WAL` + `synchronous = NORMAL` + `busy_timeout = 5000` + `foreign_keys = ON`, execute schema DDL from Spec Section 2.3, implement `(volume_dev, root_ino)` + `.git` root-commit workspace matching, HMAC-SHA256 `appendEvent` & gap-free `verifyChain`, pins CRUD, operator lease helpers, and idempotent `close()`.

- [ ] **Step 4: Run tests under both Node 24 and embedded Bun 1.4.4 to verify GREEN**

Run:
`node --test tests/digest-and-ledger.test.mjs`
and:
`$env:BUN_BE_BUN="1"; & "$env:LOCALAPPDATA\Programs\ai.opencode.desktop\resources\opencode-cli.exe" test tests/digest-and-ledger.test.mjs`
Expected: PASS (`0 fail`) on both runtimes with clean exit `0`.

- [ ] **Step 5: Commit Task 1**

`git add package.json .gitignore src/core/errors.mjs src/core/digest.mjs src/core/ledger.mjs tests/digest-and-ledger.test.mjs && git commit -m "feat(core): add byte-safe file digester and HMAC-chained SQLite WAL ledger"`

---

### Task 2: Frozen Sanity Vitals Math, Call-Level Pre-Tool Guards, Subagent Quarantine, & Self-Test Suite

**Files:**
- Create: `src/core/vitals.mjs`
- Create: `src/core/guards.mjs`
- Create: `src/core/selftest.mjs`
- Create: `src/index.mjs`
- Test: `tests/vitals-and-guards.test.mjs`

**Interfaces:**
- Consumes: `src/core/errors.mjs`, `src/core/digest.mjs`, `src/core/ledger.mjs`.
- Produces:
  - `src/core/vitals.mjs`:
    - `computeRealityPenalty(x) -> number` (`40 * (1 - Math.exp(-x / 3))`)
    - `computeThrashPenalty(c) -> number` (`(40 * c) / (1 + c)`)
    - `computeUnverifiedPenalty(u) -> number` (`20 * (1 - Math.exp(-u / 4))`)
    - `classifySanityBand(score) -> 'HEALTHY' | 'STRAINED' | 'CRITICAL'`
    - `classifyLoadBand(bytes) -> 'low' | 'mod' | 'high'`
    - `deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId }) -> { score, band, x, c, u, dReality, dThrash, dUnverified, staleFiles, unverifiedFiles, loadBytes, loadBand }`
    - `checkWorkspaceHandoff(ledger, workspaceId) -> { ok: boolean, latestVerifySeq: number, unverifiedMutations: Array<{ relPath, sessionId, agentId, seq }> }`
  - `src/core/guards.mjs`:
    - `normalizeToolTarget(toolName, rawInput) -> { kind: 'read'|'write'|'edit'|'shell'|'other', pathArg: string|null, command: string|null, callSig: string, byteEstimate: number }`
    - `isVerificationCommand(cmd) -> boolean`
    - `isRecoveryShellCommand(cmd) -> boolean`
    - `createEngine({ homeDir }) -> Engine` with `{ ledger, beforeTool(ctx), afterTool(ctx), buildContextNudge(ctx), buildCompactionInjection(ctx), healAgent(ctx), getStatus(ctx), handoffCheck(cwd), close() }`
  - `src/core/selftest.mjs`:
    - `runSelfTest() -> { ok: true, assertions: number }`

- [ ] **Step 1: Write the failing test (`tests/vitals-and-guards.test.mjs`)**

```javascript
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "../src/core/errors.mjs";
import { computeRealityPenalty, computeThrashPenalty, computeUnverifiedPenalty, classifyLoadBand } from "../src/core/vitals.mjs";
import { createEngine } from "../src/core/guards.mjs";
import { runSelfTest } from "../src/core/selftest.mjs";

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("Frozen Sanity curves and load bands match specification exactly", () => {
  assert.equal(computeRealityPenalty(0), 0);
  assert.ok(Math.abs(computeRealityPenalty(3) - 40 * (1 - Math.exp(-1))) < 1e-9);
  assert.equal(computeThrashPenalty(0), 0);
  assert.equal(computeThrashPenalty(1), 20);
  assert.equal(computeThrashPenalty(3), 30);
  assert.equal(computeUnverifiedPenalty(0), 0);
  assert.ok(Math.abs(computeUnverifiedPenalty(4) - 20 * (1 - Math.exp(-1))) < 1e-9);
  assert.equal(classifyLoadBand(100_000), "low");
  assert.equal(classifyLoadBand(300_000), "mod");
  assert.equal(classifyLoadBand(700_000), "high");
});

test("Call-level guards enforce UNREAD_WRITE, STALE_READ, new-file allow, PROTECTED_PATH, REPEAT_CALL_BLOCK, and gate_block exclusion", () => {
  const homeDir = mkTmp("aisanity-g-home-");
  const wsDir = mkTmp("aisanity-g-ws-");
  const existingFile = path.join(wsDir, "app.js");
  fs.writeFileSync(existingFile, "export const v = 1;\n");
  const engine = createEngine({ homeDir });

  try {
    const base = { workspaceCwd: wsDir, sessionId: "s1", agentId: "build", host: "opencode" };

    // 1. Existing file write before read -> UNREAD_WRITE, and c stays 0
    assert.throws(
      () => engine.beforeTool({ ...base, toolName: "edit", input: { path: existingFile, oldString: "1", newString: "2" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.UNREAD_WRITE,
    );
    assert.equal(engine.getStatus(base).c, 0);
    assert.equal(engine.getStatus(base).score, 100);

    // 2. Protected path write -> PROTECTED_PATH
    assert.throws(
      () => engine.beforeTool({ ...base, toolName: "bash", input: { command: `rm -rf "${homeDir}"` } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
    );

    // 3. New file creation via write is allowed without prior read
    const newFile = path.join(wsDir, "created.js");
    engine.beforeTool({ ...base, toolName: "write", input: { path: newFile, content: "export const n = 1;\n" } });
    fs.writeFileSync(newFile, "export const n = 1;\n");
    engine.afterTool({ ...base, toolName: "write", input: { path: newFile, content: "export const n = 1;\n" }, status: "completed" });
    assert.equal(engine.getStatus(base).u, 1);

    // 4. Read existingFile -> edit succeeds; external disk edit -> STALE_READ
    engine.beforeTool({ ...base, toolName: "read", input: { path: existingFile } });
    engine.afterTool({ ...base, toolName: "read", input: { path: existingFile }, status: "completed" });
    engine.beforeTool({ ...base, toolName: "edit", input: { path: existingFile, oldString: "1", newString: "2" } });
    fs.writeFileSync(existingFile, "export const v = 2;\n");
    engine.afterTool({ ...base, toolName: "edit", input: { path: existingFile }, status: "completed" });

    // External modification (simulating user edit or sibling subagent)
    fs.writeFileSync(existingFile, "export const v = 999;\n");
    assert.throws(
      () => engine.beforeTool({ ...base, toolName: "edit", input: { path: existingFile, oldString: "2", newString: "3" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.STALE_READ,
    );

    // 5. Repeat identical failing shell call -> call #3 blocked with REPEAT_CALL_BLOCK
    for (let i = 0; i < 2; i++) {
      engine.beforeTool({ ...base, toolName: "bash", input: { command: "false-cmd --bad" } });
      engine.afterTool({ ...base, toolName: "bash", input: { command: "false-cmd --bad" }, status: "error", errorText: "exit code 1" });
    }
    assert.throws(
      () => engine.beforeTool({ ...base, toolName: "bash", input: { command: "false-cmd --bad" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.REPEAT_CALL_BLOCK,
    );
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("Subagent quarantine, SANITY_BREAKER (<70), and heal + verify restore S to 100", () => {
  const homeDir = mkTmp("aisanity-q-home-");
  const wsDir = mkTmp("aisanity-q-ws-");
  const f1 = path.join(wsDir, "m1.js");
  const f2 = path.join(wsDir, "m2.js");
  fs.writeFileSync(f1, "a\n");
  fs.writeFileSync(f2, "b\n");
  const engine = createEngine({ homeDir });

  try {
    const parent = { workspaceCwd: wsDir, sessionId: "s1", agentId: "build", host: "opencode" };
    const sub = { workspaceCwd: wsDir, sessionId: "s1_sub", agentId: "maker", parentSessionId: "s1", parentAgentId: "build", host: "opencode" };

    // Parent reads f1 and f2
    for (const f of [f1, f2]) {
      engine.beforeTool({ ...parent, toolName: "read", input: { path: f } });
      engine.afterTool({ ...parent, toolName: "read", input: { path: f }, status: "completed" });
    }

    // Subagent reads and mutates f1 without verifying -> handoffCheck flags unverified subagent mutation
    engine.beforeTool({ ...sub, toolName: "read", input: { path: f1 } });
    engine.afterTool({ ...sub, toolName: "read", input: { path: f1 }, status: "completed" });
    engine.beforeTool({ ...sub, toolName: "write", input: { path: f1, content: "a_sub\n" } });
    fs.writeFileSync(f1, "a_sub\n");
    engine.afterTool({ ...sub, toolName: "write", input: { path: f1 }, status: "completed" });

    const hc1 = engine.handoffCheck(wsDir);
    assert.equal(hc1.ok, false);
    assert.equal(hc1.unverifiedMutations[0].agentId, "maker");

    // External edit to f2 + 2 shell errors on parent -> x=2 (19.46) + c=2 (26.67) => S = 54 (<70 CRITICAL)
    fs.writeFileSync(f2, "b_ext\n");
    for (let i = 0; i < 2; i++) {
      engine.beforeTool({ ...parent, toolName: "bash", input: { command: `bad-${i}` } });
      engine.afterTool({ ...parent, toolName: "bash", input: { command: `bad-${i}` }, status: "error", errorText: "failed" });
    }

    const stLow = engine.getStatus(parent);
    assert.ok(stLow.score < 70, `expected <70, got ${stLow.score}`);
    assert.equal(stLow.band, "CRITICAL");

    // Breaker blocks new file writes while S < 70, but allows heal & test verification
    assert.throws(
      () => engine.beforeTool({ ...parent, toolName: "write", input: { path: path.join(wsDir, "blocked.js"), content: "x" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.SANITY_BREAKER,
    );

    const healed = engine.healAgent(parent);
    assert.equal(healed.syncedFiles.length, 2);

    // Passing test command clears c -> 0 and workspace u -> 0
    engine.beforeTool({ ...parent, toolName: "bash", input: { command: "node --test" } });
    engine.afterTool({ ...parent, toolName: "bash", input: { command: "node --test" }, status: "completed", exitCode: 0 });

    const stHigh = engine.getStatus(parent);
    assert.equal(stHigh.score, 100);
    assert.equal(engine.buildContextNudge(parent), null);
    assert.equal(engine.handoffCheck(wsDir).ok, true);

    const stResult = runSelfTest();
    assert.equal(stResult.ok, true);
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
```

- [ ] **Step 2: Run test to verify RED**

Run: `node --test tests/vitals-and-guards.test.mjs`
Expected: FAIL (`ERR_MODULE_NOT_FOUND` for `../src/core/vitals.mjs`).

- [ ] **Step 3: Implement `src/core/vitals.mjs`, `src/core/guards.mjs`, `src/core/selftest.mjs`, and `src/index.mjs`**

Implement exact guard order (Guards 0–3), input path normalization (`input?.path ?? input?.filePath ?? input?.file_path ?? input?.target_file`), protected-path detection (`~/.ai-sanity`, `.config/opencode/plugins/ai-sanity`, `opencode.json`, `.claude/settings.json`, `.cursor/hooks.json`), closed-form vitals math, `<aisanity-nudge>` (`<= 280 chars` only when `S < 85`, `null` when `S >= 85`), compaction pin formatter, `healAgent`, `handoffCheck`, and `runSelfTest()` covering all 10 self-test assertions in Spec Section 7.1.

- [ ] **Step 4: Run tests under both Node 24 and Bun 1.4.4 to verify GREEN**

Run:
`node --test tests/digest-and-ledger.test.mjs tests/vitals-and-guards.test.mjs`
and:
`$env:BUN_BE_BUN="1"; & "$env:LOCALAPPDATA\Programs\ai.opencode.desktop\resources\opencode-cli.exe" test tests/digest-and-ledger.test.mjs tests/vitals-and-guards.test.mjs`
Expected: PASS (`0 fail`) on both runtimes.

- [ ] **Step 5: Commit Task 2**

`git add src/core/vitals.mjs src/core/guards.mjs src/core/selftest.mjs src/index.mjs tests/vitals-and-guards.test.mjs && git commit -m "feat(guards): add frozen sanity vitals, pre-tool guards, subagent quarantine, and selftest"`

---

### Task 3: Universal Host Adapters (OpenCode Plugin, JSON Hook Filter, Stdio MCP Server) & Global CLI

**Files:**
- Create: `src/adapters/opencode-plugin.mjs`
- Create: `src/adapters/hook-runner.mjs`
- Create: `src/adapters/mcp-server.mjs`
- Create: `src/cli.mjs`
- Create: `bin/aisanity.mjs`
- Test: `tests/adapters-and-cli.test.mjs`

**Interfaces:**
- Consumes: `src/core/errors.mjs`, `src/core/digest.mjs`, `src/core/guards.mjs`, `src/core/selftest.mjs`.
- Produces:
  - `src/adapters/opencode-plugin.mjs`:
    - `createOpenCodePlugin({ homeDir } = {}) -> { id: 'ai-sanity', setup(ctx), server(input) }`
    - Default export `createOpenCodePlugin()` for direct OpenCode plugin loading.
  - `src/adapters/hook-runner.mjs`:
    - `runJsonHook({ provider, stdinText, cwd, homeDir }) -> { exitCode: number, stdout: string, stderr: string }`
  - `src/adapters/mcp-server.mjs`:
    - `handleMcpMessage(engine, msg, defaultCwd) -> object | null`
    - `startMcpServer({ homeDir, cwd, inputStream, outputStream })`
  - `src/cli.mjs` & `bin/aisanity.mjs`:
    - `runCli(argv, io = {}) -> Promise<number>` implementing `status`, `pin`, `pins`, `unpin`, `heal`, `verify`, `handoff-check`, `exec`, `hook`, `mcp`, `init`, `doctor`, `selftest`, `operator`.

- [ ] **Step 1: Write the failing test (`tests/adapters-and-cli.test.mjs`)**

```javascript
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { EXIT_CODES } from "../src/core/errors.mjs";
import { createOpenCodePlugin } from "../src/adapters/opencode-plugin.mjs";
import { runJsonHook } from "../src/adapters/hook-runner.mjs";
import { handleMcpMessage } from "../src/adapters/mcp-server.mjs";
import { createEngine } from "../src/core/guards.mjs";

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("OpenCode V2 plugin gates unread writes, stays silent on healthy context, injects pins on compaction, and closes cleanly", async () => {
  const homeDir = mkTmp("aisanity-oc-home-");
  const wsDir = mkTmp("aisanity-oc-ws-");
  const f = path.join(wsDir, "svc.ts");
  fs.writeFileSync(f, "export const x = 1;\n");

  const hooks = { toolBefore: null, toolAfter: null, context: null, compaction: null, addedTools: [] };
  const plugin = createOpenCodePlugin({ homeDir });
  const cleanup = await plugin.setup({
    directory: wsDir,
    tool: {
      hook: async (name, fn) => {
        if (name === "execute.before") hooks.toolBefore = fn;
        if (name === "execute.after") hooks.toolAfter = fn;
      },
      transform: async (cb) => {
        cb({ namespace() {}, add(def) { hooks.addedTools.push(def); } });
      },
    },
    session: {
      hook: async (name, fn) => {
        if (name === "context") hooks.context = fn;
        if (name === "compaction") hooks.compaction = fn;
      },
    },
  });

  try {
    // Pin a repo URL via registered plugin tool
    const pinTool = hooks.addedTools.find((t) => t.name === "pin");
    await pinTool.execute({ kind: "url", content: "https://github.com/GeoFFerDev/Ai-Sanity" });

    // Healthy session -> zero system context injection (cache safe)
    const ctxEv = { sessionID: "ses_1", agent: "build", system: [] };
    hooks.context(ctxEv);
    assert.equal(ctxEv.system.length, 0);

    // Compaction -> injects pinned URL
    const compEv = { sessionID: "ses_1", agent: "build", system: [] };
    hooks.compaction(compEv);
    assert.equal(compEv.system.length, 1);
    assert.match(compEv.system[0].text, /GeoFFerDev\/Ai-Sanity/);

    // Unread write throws gate error
    assert.throws(
      () => hooks.toolBefore({ tool: "write", sessionID: "ses_1", agent: "build", input: { path: f, content: "new" } }),
      /AISANITY_GATE:UNREAD_WRITE/,
    );
  } finally {
    cleanup();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("JSON hook runner returns exit 2 on PreToolUse gate block and 0 after PostToolUse read", () => {
  const homeDir = mkTmp("aisanity-hk-home-");
  const wsDir = mkTmp("aisanity-hk-ws-");
  const f = path.join(wsDir, "main.py");
  fs.writeFileSync(f, "print(1)\n");
  try {
    const preBlocked = runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: "\uFEFF" + JSON.stringify({ hook_event_name: "PreToolUse", session_id: "c1", tool_name: "Edit", tool_input: { file_path: f } }),
    });
    assert.equal(preBlocked.exitCode, EXIT_CODES.HOOK_DENY);
    assert.match(preBlocked.stderr, /UNREAD_WRITE/);

    runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ hook_event_name: "PostToolUse", session_id: "c1", tool_name: "Read", tool_input: { file_path: f } }),
    });

    const preAllowed = runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ hook_event_name: "PreToolUse", session_id: "c1", tool_name: "Edit", tool_input: { file_path: f } }),
    });
    assert.equal(preAllowed.exitCode, EXIT_CODES.OK);
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("MCP handler schema stays under 350 tokens (~1400 chars) and CLI bin executes end-to-end", () => {
  const homeDir = mkTmp("aisanity-cli-home-");
  const wsDir = mkTmp("aisanity-cli-ws-");
  const engine = createEngine({ homeDir });
  try {
    const listResp = handleMcpMessage(engine, { jsonrpc: "2.0", id: 1, method: "tools/list" }, wsDir);
    const serialized = JSON.stringify(listResp.result.tools);
    assert.ok(serialized.length < 1400, `MCP schema too large: ${serialized.length} chars`);
  } finally {
    engine.close();
  }

  const binPath = path.resolve("bin/aisanity.mjs");
  const env = { ...process.env, AISANITY_HOME: homeDir };
  const pinRun = spawnSync(process.execPath, [binPath, "pin", "url", "https://github.com/GeoFFerDev/Ai-Sanity"], { cwd: wsDir, env, encoding: "utf8" });
  assert.equal(pinRun.status, 0, pinRun.stderr);

  const stRun = spawnSync(process.execPath, [binPath, "status", "--json"], { cwd: wsDir, env, encoding: "utf8" });
  assert.equal(stRun.status, 0, stRun.stderr);
  const parsed = JSON.parse(stRun.stdout);
  assert.equal(parsed.score, 100);
  assert.equal(parsed.pinsCount, 1);

  const selfRun = spawnSync(process.execPath, [binPath, "selftest"], { cwd: wsDir, env, encoding: "utf8" });
  assert.equal(selfRun.status, 0, selfRun.stderr);

  fs.rmSync(homeDir, { recursive: true, force: true });
  fs.rmSync(wsDir, { recursive: true, force: true });
});
```

- [ ] **Step 2: Run test to verify RED**

Run: `node --test tests/adapters-and-cli.test.mjs`
Expected: FAIL (`ERR_MODULE_NOT_FOUND` for `../src/adapters/opencode-plugin.mjs`).

- [ ] **Step 3: Implement `opencode-plugin.mjs`, `hook-runner.mjs`, `mcp-server.mjs`, `cli.mjs`, and `bin/aisanity.mjs`**

Implement:
- `opencode-plugin.mjs`: V2 `setup(ctx)` + V1 `server(input)` bridge; `execute.before`, `execute.after`, `session.hook("context")`, `session.hook("compaction")`, `tool.transform` (`vitals`, `pin`, `heal`, `handoff_check`), and `() => engine.close()` cleanup. Ensure `aisanity init --opencode` generates a self-contained loader `~/.config/opencode/plugins/ai-sanity.js` importing the installed package path via `pathToFileURL` without editing `opencode.json`.
- `hook-runner.mjs`: BOM-safe JSON parser supporting Claude Code (`PreToolUse`, `PostToolUse`, `PreCompact`), Cursor (`beforeShellExecution`, `beforeFileEdit`, `afterFileEdit`), and Codex hook shapes; exit code `2` on `SanityGateError`.
- `mcp-server.mjs`: Compact 4-tool MCP JSON-RPC 2.0 server (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`) supporting both `Content-Length` framing and newline-delimited JSON.
- `cli.mjs` & `bin/aisanity.mjs`: All Spec Section 6.3 commands, exit `77` on `exec` breaker lock, exit `78` on `handoff-check` unverified mutations, TTY guard on `operator`, and deterministic `engine.close()`.

- [ ] **Step 4: Run tests under both Node 24 and Bun 1.4.4 to verify GREEN**

Run:
`node --test tests/digest-and-ledger.test.mjs tests/vitals-and-guards.test.mjs tests/adapters-and-cli.test.mjs`
and:
`$env:BUN_BE_BUN="1"; & "$env:LOCALAPPDATA\Programs\ai.opencode.desktop\resources\opencode-cli.exe" test tests/digest-and-ledger.test.mjs tests/vitals-and-guards.test.mjs tests/adapters-and-cli.test.mjs`
Expected: PASS (`0 fail`) on both runtimes.

- [ ] **Step 5: Commit Task 3**

`git add src/adapters/opencode-plugin.mjs src/adapters/hook-runner.mjs src/adapters/mcp-server.mjs src/cli.mjs bin/aisanity.mjs tests/adapters-and-cli.test.mjs && git commit -m "feat(adapters): add OpenCode V2/V1 plugin, JSON hook runner, MCP server, and CLI"`

---

### Task 4: 60-Turn Multi-Agent Non-Compacting Drift, Breaker, & Self-Correction Simulation

**Files:**
- Create: `tests/simulation-60turn.test.mjs`

**Interfaces:**
- Consumes: `src/index.mjs` (`createEngine`, `GATE_CODES`, `EXIT_CODES`).
- Produces: Deterministic 60-turn multi-agent verification harness exercising Parent (`build`) + Explorer (`explore`) + Maker (`maker`) across 10 workspace files without compaction, proving:
  1. Call-#1 `UNREAD_WRITE` block and immediate self-correction on read;
  2. Concurrent subagent mutation triggering parent `STALE_READ` on pre-subagent observation + `handoffCheck` quarantine (`ok: false`);
  3. Call-#3 `REPEAT_CALL_BLOCK` without inflating `c` on the gate refusal itself;
  4. Compounding drift + errors + unverified mutations pushing `S < 70` (`SANITY_BREAKER`) around mid-trajectory while preserving high byte-load (`loadBand === "high"`);
  5. Closed-loop homeostatic recovery (`healAgent` + `verify_pass`) restoring `S === 100` even while `loadBand` remains `"high"` (proving grounding recovery is orthogonal to raw paid-API context volume);
  6. Compaction hook preserving every pinned URL and architectural constraint verbatim;
  7. Full 60+ event HMAC chain integrity (`verifyChain().ok === true`).

- [ ] **Step 1: Write the 60-turn simulation test (`tests/simulation-60turn.test.mjs`)**

Write the complete 60-step multi-agent state-machine test against real temp files on disk asserting exact score bands, gate codes, load transitions (`low` -> `mod` -> `high`), subagent isolation (`explore` stays `S === 100` even while `build` drops below `70`), homeostatic restoration (`S === 100`), and end-to-end HMAC chain verification.

- [ ] **Step 2: Run the simulation on Node 24 and Bun 1.4.4 (fix any edge cases discovered via TDD)**

Run:
`node --test tests/simulation-60turn.test.mjs`
and:
`$env:BUN_BE_BUN="1"; & "$env:LOCALAPPDATA\Programs\ai.opencode.desktop\resources\opencode-cli.exe" test tests/simulation-60turn.test.mjs`
Expected: PASS (`0 fail`) on both runtimes.

- [ ] **Step 3: Commit Task 4**

`git add tests/simulation-60turn.test.mjs && git commit -m "test(simulation): add 60-turn multi-agent non-compacting drift and recovery verification"`

---

### Task 5: Live OpenCode 2.4.1 E2E Suite, Global PATH Installation, & Commercial Documentation

**Files:**
- Create: `tests/e2e-live-harnesses.test.mjs`
- Create: `LICENSE`
- Modify: `README.md`

**Interfaces:**
- Consumes: `bin/aisanity.mjs`, `src/adapters/opencode-plugin.mjs`, `opencode-cli.exe` (when present on host).
- Produces:
  - Live E2E test spawning real `$null | opencode-cli.exe run --standalone --archived` against an isolated temp workspace with `ai-sanity` plugin loaded, verifying:
    1. Unread write to an existing file is blocked live in OpenCode 2.4.1 (`Bun 1.4.4`), agent reads file, retries write, and succeeds;
    2. Protected-path tamper attempt on `AISANITY_HOME` is blocked live;
    3. `aisanity mcp` child process completes stdio JSON-RPC `initialize` -> `tools/list` -> `tools/call` (`vitals`, `pin`, `handoff_check`) cleanly and exits `0` when stdin closes.
  - Global `npm link` installation so `aisanity` is live on global `PATH` across any directory/terminal on this machine, plus `aisanity init --global --opencode` installing `~/.config/opencode/plugins/ai-sanity.js` verified via `aisanity doctor` and `aisanity selftest`.
  - Commercial-grade MIT `LICENSE` and `README.md` documenting exact architecture, formulas, benchmarks, CLI/OpenCode/Claude/Cursor/MCP setup, and subagent quarantine.

- [ ] **Step 1: Write `tests/e2e-live-harnesses.test.mjs` and run it**

Write live child-process E2E tests for `aisanity mcp` stdio framing, `aisanity exec` exit `77` breaker lock, and live `opencode-cli.exe run --standalone --archived` plugin enforcement. Run:
`node --test tests/*.test.mjs`
Expected: PASS (`0 fail`).

- [ ] **Step 2: Write `LICENSE` (MIT) and commercial `README.md`**

Document exact verified behavior, mathematical vitals (`D_reality`, `D_thrash`, `D_unverified`), prompt-cache preservation, subagent quarantine, and quickstart for OpenCode, Claude Code, Cursor, Codex, MCP IDEs, and raw terminals.

- [ ] **Step 3: Install globally (`npm link` + `aisanity init --global --opencode`) and verify across two independent directories**

Run:
`npm link`
`aisanity --version`
`aisanity selftest`
`aisanity init --global --opencode`
`aisanity doctor`
Verify `aisanity status` in both `D:\Ai-Sanity\Ai-Sanity` and a brand-new non-git temp directory.

- [ ] **Step 4: Run full dual-runtime verification suite and commit**

Run full test suite under Node 24 (`npm test`) and embedded Bun 1.4.4 (`BUN_BE_BUN=1 opencode-cli.exe test`), check `git status` and `git diff`, and commit:
`git add LICENSE README.md tests/e2e-live-harnesses.test.mjs && git commit -m "docs: add commercial README, MIT license, and live OpenCode/MCP E2E suite"`
