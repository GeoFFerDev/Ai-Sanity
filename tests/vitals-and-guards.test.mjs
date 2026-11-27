import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "../src/core/errors.mjs";
import {
  computeRealityPenalty,
  computeThrashPenalty,
  computeUnverifiedPenalty,
  classifySanityBand,
  classifyLoadBand,
  deriveAgentVitals,
  checkWorkspaceHandoff,
} from "../src/core/vitals.mjs";
import {
  createEngine,
  normalizeToolTarget,
  isVerificationCommand,
  isRecoveryShellCommand,
} from "../src/core/guards.mjs";
import { runSelfTest } from "../src/core/selftest.mjs";
import * as barrel from "../src/index.mjs";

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

    // Re-read existingFile to clear staleness before testing repeat failing shell calls
    engine.beforeTool({ ...base, toolName: "read", input: { path: existingFile } });
    engine.afterTool({ ...base, toolName: "read", input: { path: existingFile }, status: "completed" });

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

    // 2 shell errors on parent while S >= 70, followed by subagent + external file drift -> x=2 (19.46) + c=2 (26.67) => S = 54 (<70 CRITICAL)
    for (let i = 0; i < 2; i++) {
      engine.beforeTool({ ...parent, toolName: "bash", input: { command: `bad-${i}` } });
      engine.afterTool({ ...parent, toolName: "bash", input: { command: `bad-${i}` }, status: "error", errorText: "failed" });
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

    fs.writeFileSync(f2, "b_ext\n");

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

test("Covers tool normalization, command classifiers, nudges, compaction anchors + load reset, deleted-file heal, TAMPERED, FILE_MISSING, lease, and index exports", () => {
  // Sanity & load band exact boundaries
  assert.equal(classifySanityBand(85), "HEALTHY");
  assert.equal(classifySanityBand(84), "STRAINED");
  assert.equal(classifySanityBand(70), "STRAINED");
  assert.equal(classifySanityBand(69), "CRITICAL");
  assert.equal(classifyLoadBand(204_799), "low");
  assert.equal(classifyLoadBand(204_800), "mod");
  assert.equal(classifyLoadBand(614_400), "mod");
  assert.equal(classifyLoadBand(614_401), "high");

  // V2, V1, Claude, Cursor input normalization
  assert.equal(normalizeToolTarget("edit", { path: "src/a.js" }).pathArg, "src/a.js");
  assert.equal(normalizeToolTarget("edit", { filePath: "src/b.js" }).pathArg, "src/b.js");
  assert.equal(normalizeToolTarget("write_file", { file_path: "src/c.js" }).kind, "write");
  assert.equal(normalizeToolTarget("patch", { target_file: "src/d.js" }).kind, "edit");
  assert.equal(normalizeToolTarget("read", { args: { filePath: "src/e.js" } }).pathArg, "src/e.js");
  assert.equal(normalizeToolTarget("bash", { command: "npm test" }).command, "npm test");

  // Verification & recovery shell classifiers + command chaining safety
  assert.equal(isVerificationCommand("node --test"), true);
  assert.equal(isVerificationCommand("npx vitest run"), true);
  assert.equal(isVerificationCommand("pytest -q"), true);
  assert.equal(isVerificationCommand("eslint --fix src"), false);
  assert.equal(isVerificationCommand("node --test && rm -rf src"), false);
  assert.equal(isRecoveryShellCommand("aisanity heal"), true);
  assert.equal(isRecoveryShellCommand("git status"), true);
  assert.equal(isRecoveryShellCommand("aisanity operator unlock"), false);
  assert.equal(isRecoveryShellCommand("git status > pwn.txt"), false);

  // Barrel index re-exports check
  for (const name of [
    "GATE_CODES",
    "EXIT_CODES",
    "SanityGateError",
    "stripBom",
    "canonicalizePath",
    "toWorkspaceRelPath",
    "loadIgnoreMatcher",
    "computeFileDigest",
    "openLedger",
    "computeRealityPenalty",
    "computeThrashPenalty",
    "computeUnverifiedPenalty",
    "classifySanityBand",
    "classifyLoadBand",
    "deriveAgentVitals",
    "checkWorkspaceHandoff",
    "normalizeToolTarget",
    "isVerificationCommand",
    "isRecoveryShellCommand",
    "createEngine",
    "runSelfTest",
  ]) {
    assert.ok(name in barrel, `missing barrel export: ${name}`);
  }

  const homeDir = mkTmp("aisanity-ext-home-");
  const wsDir = mkTmp("aisanity-ext-ws-");
  const engine = createEngine({ homeDir });
  try {
    const ctx = { workspaceCwd: wsDir, sessionId: "s_ext", agentId: "coder", host: "claude" };

    // FILE_MISSING on edit of non-existent file
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "edit", input: { filePath: path.join(wsDir, "ghost.js") } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.FILE_MISSING,
    );

    // Protected hook configs blocked unless operator lease active; safe aisanity CLI allowed
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "aisanity status --json" } });
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "write", input: { path: path.join(wsDir, ".claude", "settings.json"), content: "{}" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
    );
    engine.ledger.setOperatorLease({ durationMs: 60_000, reason: "test" });
    engine.beforeTool({ ...ctx, toolName: "write", input: { path: path.join(wsDir, ".claude", "settings.json"), content: "{}" } });
    engine.ledger.clearOperatorLease();

    // Pins + unverified write + loadBytes -> buildCompactionInjection resets loadBytes to 0
    const { workspaceId, canonicalRealpath } = engine.ledger.resolveWorkspace(wsDir);
    engine.ledger.addPin({ workspaceId: null, kind: "url", content: "https://github.com/GeoFFerDev/Ai-Sanity" });
    engine.ledger.addPin({ workspaceId, kind: "rule", content: "Read before write" });
    engine.ledger.addPin({ workspaceId, kind: "fact", content: "Node >= 22.5" });

    const tracked = path.join(wsDir, "temp-del.js");
    const bigPayload = "x".repeat(250_000);
    engine.beforeTool({ ...ctx, toolName: "write", input: { path: tracked, content: bigPayload } });
    fs.writeFileSync(tracked, bigPayload);
    engine.afterTool({ ...ctx, toolName: "write", input: { path: tracked, content: bigPayload }, status: "completed" });

    const stBeforeCompact = engine.getStatus(ctx);
    assert.equal(stBeforeCompact.pinsCount, 3);
    assert.equal(stBeforeCompact.loadBand, "mod");
    assert.ok(stBeforeCompact.agents.some((a) => a.sessionId === "s_ext" && a.agentId === "coder" && a.host === "claude"));
    assert.equal(checkWorkspaceHandoff(engine.ledger, workspaceId).ok, false);

    const anchors = engine.buildCompactionInjection(ctx);
    assert.match(anchors, /^<aisanity-anchors>[\s\S]*https:\/\/github\.com\/GeoFFerDev\/Ai-Sanity[\s\S]*temp-del\.js[\s\S]*<\/aisanity-anchors>$/);
    const stAfterCompact = deriveAgentVitals(engine.ledger, {
      workspaceId,
      workspaceCanon: canonicalRealpath,
      sessionId: "s_ext",
      agentId: "coder",
    });
    assert.equal(stAfterCompact.loadBytes, 0);
    assert.equal(stAfterCompact.loadBand, "low");

    // External file deletion -> STRAINED nudge <= 280 chars -> healAgent removes deleted observation
    fs.rmSync(tracked);
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "fail-once" } });
    engine.afterTool({ ...ctx, toolName: "bash", input: { command: "fail-once" }, status: "error", errorText: "err" });
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "pytest" } });
    engine.afterTool({ ...ctx, toolName: "bash", input: { command: "pytest" }, status: "error", exitCode: 1 });
    assert.equal(engine.getStatus(ctx).c, 2);

    // Distinct read_obs / tool_ok decrements c, duplicate input signature does not
    const helperFile = path.join(wsDir, "helper.js");
    fs.writeFileSync(helperFile, "export const h = 1;\n");
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: helperFile } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: helperFile }, status: "completed" });
    assert.equal(engine.getStatus(ctx).c, 1);
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: helperFile } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: helperFile }, status: "completed" });
    assert.equal(engine.getStatus(ctx).c, 1);

    const nudge = engine.buildContextNudge(ctx);
    assert.ok(typeof nudge === "string" && nudge.startsWith("<aisanity-nudge>") && nudge.length <= 280);

    // Push into CRITICAL (<70) via failing verification command and verify arbitrary scripts are blocked by SANITY_BREAKER
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "pytest -k broken" } });
    engine.afterTool({ ...ctx, toolName: "bash", input: { command: "pytest -k broken" }, status: "error", exitCode: 1 });
    assert.ok(engine.getStatus(ctx).score < 70);
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "rm -rf src" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.SANITY_BREAKER,
    );

    const healedDel = engine.healAgent(ctx);
    assert.deepEqual(healedDel.syncedFiles, [
      {
        relPath: "temp-del.js",
        status: "deleted",
        prevDigest: healedDel.syncedFiles[0].prevDigest,
        nextDigest: "missing",
      },
    ]);
    assert.equal(healedDel.vitals.x, 0);

    // TAMPERED check on tail truncation
    engine.ledger.db.prepare("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)").run();
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "echo hi" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.TAMPERED,
    );
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("Fix Round 1: blocks single-&/subshell/wrapper shell bypasses, enforces allowlist SANITY_BREAKER, guards multi-file patch/multiedit, and protects opencode.json", () => {
  // 1. Single `&`, `( ... )` subshells, `env`/`command`/`nohup` wrappers, and strict recovery allowlist
  assert.equal(isVerificationCommand("node --test & rm -rf src"), false);
  assert.equal(isVerificationCommand("(node --test)"), false);
  assert.equal(isVerificationCommand("env node --test"), false);
  assert.equal(isVerificationCommand("command node --test"), false);
  assert.equal(isVerificationCommand("nohup node --test"), false);
  assert.equal(isVerificationCommand("node scripts/mutate.mjs --test"), false);
  assert.equal(isVerificationCommand("node --test 2>&1"), true);

  assert.equal(isRecoveryShellCommand("node scripts/mutate.mjs"), false);
  assert.equal(isRecoveryShellCommand("npm run build"), false);
  assert.equal(isRecoveryShellCommand("ls & rm -rf src"), false);
  assert.equal(isRecoveryShellCommand("(git status)"), false);
  assert.equal(isRecoveryShellCommand("nohup git status"), false);
  assert.equal(isRecoveryShellCommand("env git status"), false);
  assert.equal(isRecoveryShellCommand("ls -la"), true);
  assert.equal(isRecoveryShellCommand("git status"), true);
  assert.equal(isRecoveryShellCommand("git branch --show-current"), true);
  assert.equal(isRecoveryShellCommand("git branch feature-x"), false);
  assert.equal(isRecoveryShellCommand("find src -name '*.mjs'"), true);
  assert.equal(isRecoveryShellCommand("find src -delete"), false);

  const homeDir = mkTmp("aisanity-r1-home-");
  const wsDir = mkTmp("aisanity-r1-ws-");
  const fRead = path.join(wsDir, "read-ok.js");
  const fUnread = path.join(wsDir, "unread.js");
  fs.writeFileSync(fRead, "export const a = 1;\n");
  fs.writeFileSync(fUnread, "export const b = 1;\n");

  const engine = createEngine({ homeDir });
  try {
    const ctx = { workspaceCwd: wsDir, sessionId: "s_r1", agentId: "build", host: "opencode" };

    // Read fRead only (leave fUnread unread)
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: fRead } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: fRead }, status: "completed" });

    // Single-& background chain and subshell bypasses on PROTECTED_PATH
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: `aisanity status & rm -rf "${homeDir}"` } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
    );
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: `(aisanity status; rm -rf "${homeDir}")` } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
    );

    // 3. Protected-path alignment for opencode.json, opencode.jsonc, and opencode/plugins/ai-sanity (file + shell)
    for (const relProtected of ["opencode.json", "opencode.jsonc", ".opencode/plugins/ai-sanity.js"]) {
      assert.throws(
        () => engine.beforeTool({ ...ctx, toolName: "write", input: { path: path.join(wsDir, relProtected), content: "{}" } }),
        (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
      );
    }
    for (const cmdProtected of [
      "cat > opencode.json",
      "rm opencode.jsonc",
      "rm -f .opencode/plugins/ai-sanity.js",
      "rm -f opencode/plugins/ai-sanity.js",
    ]) {
      assert.throws(
        () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: cmdProtected } }),
        (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
      );
    }

    // 2. Multi-file apply_patch / unified diff / multiedit checks across ALL targets
    // 2a. 2nd target in apply_patch hits PROTECTED_PATH
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "apply_patch",
          input: {
            patchText: [
              "*** Begin Patch",
              "*** Update File: read-ok.js",
              "@@",
              "-export const a = 1;",
              "+export const a = 2;",
              "*** Update File: opencode.json",
              "@@",
              "+{}",
              "*** End Patch",
            ].join("\n"),
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.PROTECTED_PATH,
    );

    // 2b. 2nd target in apply_patch hits UNREAD_WRITE (both Update File and Add File on existing unread file)
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "apply_patch",
          input: {
            patchText: [
              "*** Begin Patch",
              "*** Update File: read-ok.js",
              "@@",
              "-export const a = 1;",
              "+export const a = 2;",
              "*** Update File: unread.js",
              "@@",
              "-export const b = 1;",
              "+export const b = 2;",
              "*** End Patch",
            ].join("\n"),
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.UNREAD_WRITE,
    );
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "apply_patch",
          input: {
            patchText: [
              "*** Begin Patch",
              "*** Add File: unread.js",
              "+export const overwrite = true;",
              "*** End Patch",
            ].join("\n"),
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.UNREAD_WRITE,
    );

    // 2c. Unified diff +++ b/... 2nd target hits UNREAD_WRITE, and missing target hits FILE_MISSING
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "patch",
          input: {
            patch: [
              "--- a/read-ok.js",
              "+++ b/read-ok.js",
              "@@ -1 +1 @@",
              "-export const a = 1;",
              "+export const a = 2;",
              "--- a/unread.js",
              "+++ b/unread.js",
              "@@ -1 +1 @@",
              "-export const b = 1;",
              "+export const b = 2;",
            ].join("\n"),
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.UNREAD_WRITE,
    );
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "patch",
          input: {
            patch: [
              "--- a/read-ok.js",
              "+++ b/read-ok.js",
              "@@ -1 +1 @@",
              "-export const a = 1;",
              "+export const a = 2;",
              "--- a/no-such.js",
              "+++ b/no-such.js",
              "@@ -1 +1 @@",
              "-x",
              "+y",
            ].join("\n"),
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.FILE_MISSING,
    );

    // 2d. multiedit edits[] checks 2nd target for UNREAD_WRITE
    assert.throws(
      () =>
        engine.beforeTool({
          ...ctx,
          toolName: "multiedit",
          input: {
            edits: [
              { path: fRead, oldString: "1", newString: "2" },
              { path: fUnread, oldString: "1", newString: "2" },
            ],
          },
        }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.UNREAD_WRITE,
    );

    // Read fUnread, then run multi-file apply_patch (Update + Add + Move to) and verify afterTool syncs all mutated files
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: fUnread } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: fUnread }, status: "completed" });

    const fAdded = path.join(wsDir, "brand-new.js");
    const fMoved = path.join(wsDir, "moved-unread.js");
    const validPatch = [
      "*** Begin Patch",
      "*** Update File: read-ok.js",
      "@@",
      "-export const a = 1;",
      "+export const a = 10;",
      "*** Add File: brand-new.js",
      "+export const created = true;",
      "*** Update File: unread.js",
      "*** Move to: moved-unread.js",
      "@@",
      "-export const b = 1;",
      "+export const b = 20;",
      "*** End Patch",
    ].join("\n");

    engine.beforeTool({ ...ctx, toolName: "apply_patch", input: { patchText: validPatch } });
    fs.writeFileSync(fRead, "export const a = 10;\n");
    fs.writeFileSync(fAdded, "export const created = true;\n");
    fs.rmSync(fUnread);
    fs.writeFileSync(fMoved, "export const b = 20;\n");
    engine.afterTool({ ...ctx, toolName: "apply_patch", input: { patchText: validPatch }, status: "completed" });

    const stAfterPatch = engine.getStatus(ctx);
    assert.equal(stAfterPatch.u, 4);
    assert.equal(stAfterPatch.x, 0);
    // Subsequent edits to newly added & moved files succeed because afterTool recorded their observations
    engine.beforeTool({ ...ctx, toolName: "edit", input: { path: fAdded, oldString: "true", newString: "false" } });
    engine.beforeTool({ ...ctx, toolName: "edit", input: { path: fMoved, oldString: "20", newString: "30" } });

    // Push S < 70 and verify arbitrary scripts (`node scripts/mutate.mjs`, `npm run build`) hit SANITY_BREAKER
    fs.writeFileSync(fRead, "external_1\n");
    fs.writeFileSync(fAdded, "external_2\n");
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "node --test" } });
    engine.afterTool({ ...ctx, toolName: "bash", input: { command: "node --test" }, status: "error", exitCode: 1 });
    assert.ok(engine.getStatus(ctx).score < 70);

    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "node scripts/mutate.mjs" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.SANITY_BREAKER,
    );
    assert.throws(
      () => engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "npm run build" } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.SANITY_BREAKER,
    );
    // Recovery / diagnostic commands still allowed under SANITY_BREAKER
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "git status" } });
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "node --test" } });
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
