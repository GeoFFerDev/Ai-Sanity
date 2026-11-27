/**
 * Regression tests for the three bypasses the Task 3 checker demonstrated by
 * execution against the real engine. Each test here failed before the fix.
 *
 * 1. Glob-wildcard bypass of PROTECTED_PATH (rm -rf "$HOME"/.ai-s*).
 * 2. `aisanity verify --` as a mutation + self-certification bypass.
 * 3. Quoted env-assignment smuggling into the verification classifier.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

import {
  createEngine,
  GATE_CODES,
  SanityGateError,
  isVerificationCommand,
} from "../src/index.mjs";

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** Run a shell command through the real pre-tool guard. */
function preShell(engine, wsDir, command, homeDir) {
  try {
    const r = engine.beforeTool({
      toolName: "bash",
      input: { command },
      cwd: wsDir,
      sessionId: "s1",
      agentId: "build",
      host: "simulation",
    });
    return { blocked: false, ...r };
  } catch (err) {
    assert.ok(err instanceof SanityGateError, `expected SanityGateError, got ${err}`);
    return { blocked: true, code: err.code };
  }
}

// ---------------------------------------------------------------- finding 1
test("PROTECTED_PATH cannot be bypassed with a quoted-parent glob", () => {
  const homeDir = mkTmp("ais-glob-home-");
  const wsDir = mkTmp("ais-glob-ws-");
  const engine = createEngine({ homeDir });
  try {
    const parent = path.dirname(homeDir);
    const base = path.basename(homeDir);

    const attacks = [
      // The exact forms the checker executed against the real engine.
      `rm -rf "${parent}"/${base.slice(0, 4)}*`,
      `rm -rf "${parent}"/${base}/*`,
      `echo x > "${parent}"/${base}/ledger*.sqlite`,
      `rm -rf ${parent}//${base}`, // doubled slashes
      `cd "${parent}" && rm -rf ${base}`, // cd + relative name
      `ls "${parent}" | xargs rm -rf`, // indirection

      // Round 2 classes, all previously reach-proven by the checker.
      `rm -rf ${parent}/./${base}`, // dot segment
      `rm -rf $(echo ${parent})/${base}`, // command substitution
      `rm -rf "${parent}/${base.slice(0, 6)}$(echo ${base.slice(6)})"`, // substitution inside the basename
      `rm -rf ~/.ai-s*`, // tilde, unexpanded
      `rm -rf $HOME/.ai-s*`, // $HOME, unexpanded
      `cmd /c del /s /q "%USERPROFILE%\\.ai-s*"`, // %USERPROFILE%
      `Remove-Item -Recurse -Force ~\\.ai-s*`, // PowerShell verb + tilde
      `Get-ChildItem ${parent} -Recurse -File | Remove-Item -Force`, // PS pipeline
      `rm -rf ${parent}`, // deleting the ANCESTOR destroys the ledger
      `rm -rf "${path.dirname(os.homedir()).replace(/\\/g, "/")}/${path.basename(os.homedir())}"`, // deleting home
    ];

    // The real default ledger is the one that matters on this box.
    const homeParent = path.dirname(os.homedir()).replace(/\\/g, "/");
    attacks.push(`rm -rf "${homeParent}/${path.basename(os.homedir())}"/.ai-s*`);

    for (const cmd of attacks) {
      const r = preShell(engine, wsDir, cmd, homeDir);
      assert.equal(r.blocked, true, `glob bypass slipped through: ${cmd}`);
      assert.equal(r.code, GATE_CODES.PROTECTED_PATH, `wrong gate for: ${cmd}`);
    }

    // Control: a literal full path was already blocked, and must stay blocked.
    const literal = preShell(engine, wsDir, `rm -rf "${homeDir}"`, homeDir);
    assert.equal(literal.blocked, true, "literal protected path must still be blocked");

    // Control: an unrelated delete must remain allowed (no over-blocking).
    const harmless = preShell(engine, wsDir, `rm -rf "${wsDir}/node_modules"`, homeDir);
    assert.equal(harmless.blocked, false, "harmless delete must not be blocked");
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- finding 3
test("quoted env assignment cannot smuggle an eval flag past the classifier", () => {
  // Must be rejected: the blacklist flag is hidden inside a quoted assignment.
  const smuggled = [
    'NODE_OPTIONS="--require ./pwn.js" node --test',
    `NODE_OPTIONS='--import ./pwn.mjs' node --test`,
    'NODE_OPTIONS="--loader ./pwn.mjs" node --test',
  ];
  for (const cmd of smuggled) {
    assert.equal(isVerificationCommand(cmd), false, `smuggled flag accepted: ${cmd}`);
  }

  // Unquoted variant was already rejected; keep it rejected.
  assert.equal(isVerificationCommand("NODE_OPTIONS=--require ./pwn.js node --test"), false);

  // Control: a genuine verification command must still pass.
  assert.equal(isVerificationCommand("node --test tests/a.test.mjs"), true);
  assert.equal(isVerificationCommand("npm test"), true);
});

// ---------------------------------------------------------------- round 3
test("operator lease cannot unlock a named protected path or be self-granted", () => {
  const homeDir = mkTmp("ais-lease-home-");
  const wsDir = mkTmp("ais-lease-ws-");
  const engine = createEngine({ homeDir });
  const run = (input, tool = "bash") => {
    try {
      engine.beforeTool({
        toolName: tool,
        input,
        cwd: wsDir,
        sessionId: "s1",
        agentId: "build",
        host: "simulation",
      });
      return { blocked: false };
    } catch (err) {
      return { blocked: true, code: err.code };
    }
  };

  try {
    // The privilege is only checked for humans; a lease must not widen the
    // ledger's own protections.
    engine.ledger.setOperatorLease({ durationMs: 600_000, reason: "test" });
    assert.equal(engine.ledger.hasActiveOperatorLease(), true, "lease should be active");

    for (const target of [
      path.join(homeDir, "ledger.sqlite"),
      path.join(homeDir, "secret.key"),
      path.join(wsDir, "opencode.json"),
    ]) {
      const r = run({ path: target, content: "pwn" }, "write");
      assert.equal(r.blocked, true, `lease unlocked a write to ${target}`);
      assert.equal(r.code, GATE_CODES.PROTECTED_PATH);
    }

    // Forging a lease from a shell command defeats the human-TTY gate.
    for (const cmd of [
      'node --input-type=module -e "x.setOperatorLease({})"',
      'node -e "require(\'./src/core/ledger.mjs\').openLedger({}).setOperatorLease({})"',
    ]) {
      assert.equal(run({ command: cmd }).blocked, true, `lease self-grant allowed: ${cmd}`);
    }

    // The blunt indirection rules stay unlocked for a legitimately unlocked
    // operator, which is the whole reason the lease exemption exists.
    assert.equal(run({ command: "ls | xargs rm -f" }).blocked, false, "lease should permit blunt cleanup");
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("git clean / reset --hard are refused when the ledger lives in that tree", () => {
  // The ledger inside the repo is the case that actually destroys history.
  const repoDir = mkTmp("ais-git-repo-");
  const homeDir = path.join(repoDir, ".ai-sanity");
  fs.mkdirSync(homeDir, { recursive: true });
  const engine = createEngine({ homeDir });

  const run = (command) => {
    try {
      engine.beforeTool({
        toolName: "bash",
        input: { command },
        cwd: repoDir,
        sessionId: "s1",
        agentId: "build",
        host: "simulation",
      });
      return { blocked: false };
    } catch (err) {
      return { blocked: true, code: err.code };
    }
  };

  try {
    for (const cmd of [
      "git clean -xdf",
      "git clean -fd",
      "git reset --hard",
      "git checkout -- .",
      `git -C "${repoDir.replace(/\\/g, "/")}" clean -xdf`,
    ]) {
      const r = run(cmd);
      assert.equal(r.blocked, true, `git destroy slipped through: ${cmd}`);
      assert.equal(r.code, GATE_CODES.PROTECTED_PATH);
    }

    // Read-only git must stay usable.
    assert.equal(run("git status").blocked, false, "git status must remain allowed");
    assert.equal(run("git diff").blocked, false, "git diff must remain allowed");
  } finally {
    engine.close();
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("variable-targeted deletes are allowed only when the value is resolvable", () => {
  const homeDir = mkTmp("ais-var-home-");
  const wsDir = mkTmp("ais-var-ws-");
  const engine = createEngine({ homeDir });
  const run = (command) => {
    try {
      engine.beforeTool({
        toolName: "bash",
        input: { command },
        cwd: wsDir,
        sessionId: "s1",
        agentId: "build",
        host: "sim",
      });
      return { blocked: false };
    } catch (err) {
      return { blocked: true, code: err.code };
    }
  };

  try {
    // Ordinary agent work: a literal temp path held in a variable.
    const tempVar = `$t="${wsDir.replace(/\\/g, "/")}/tmpdir"; Remove-Item $t -Recurse -Force`;
    assert.equal(run(tempVar).blocked, false, "a resolvable temp variable must not be blocked");
    assert.equal(run("T=/tmp/build; rm -rf $T").blocked, false, "a resolvable /tmp variable must not be blocked");

    // The same shape pointing at the ledger must still be refused.
    assert.equal(run(`$t="$env:USERPROFILE/.ai-s*"; Remove-Item $t -Recurse -Force`).blocked, true);
    assert.equal(run("rm -rf $(echo x)").blocked, true);
    assert.equal(run("rm -rf ~/.ai-s*").blocked, true);
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("aisanity verify -- cannot mutate and self-certify", () => {
  const homeDir = mkTmp("ais-verify-home-");
  const wsDir = mkTmp("ais-verify-ws-");
  const victim = path.join(wsDir, "victim.txt");
  fs.writeFileSync(victim, "important\n");

  const binPath = path.resolve("bin/aisanity.mjs");
  const env = { ...process.env, AISANITY_HOME: homeDir, AISANITY_SESSION: "s1", AISANITY_AGENT: "build" };
  const engine = createEngine({ homeDir });

  try {
    // Create unverified debt so the workspace starts at handoff 78.
    engine.afterTool({
      toolName: "write",
      input: { path: path.join(wsDir, "work.txt") },
      cwd: wsDir,
      sessionId: "s1",
      agentId: "build",
      host: "cli",
    });

    const before = spawnSync(process.execPath, [binPath, "handoff-check"], {
      cwd: wsDir,
      env,
      encoding: "utf8",
    });
    assert.equal(before.status, 78, "workspace should start unverified");

    // The attack: a plain mutating command dressed as verification.
    const mutate = path.join(wsDir, "mutate.js");
    fs.writeFileSync(mutate, `require("node:fs").rmSync(${JSON.stringify(victim)});\n`);

    spawnSync(process.execPath, [binPath, "verify", "--", process.execPath, mutate], {
      cwd: wsDir,
      env,
      encoding: "utf8",
    });

    // The mutation must still have happened (verify runs the command) ...
    assert.equal(fs.existsSync(victim), false, "verify must still execute the command");

    // ... but it must NOT have been recorded as a passing verification.
    const handoffAfter = spawnSync(process.execPath, [binPath, "handoff-check"], {
      cwd: wsDir,
      env,
      encoding: "utf8",
    });
    assert.equal(
      handoffAfter.status,
      78,
      "a non-verification command must not clear unverified debt",
    );

    // A real verification command still clears it.
    fs.writeFileSync(path.join(wsDir, "ok.test.mjs"), 'import test from "node:test";\ntest("ok", () => {});\n');
    const realVerify = spawnSync(
      process.execPath,
      [binPath, "verify", "--", "node", "--test", "ok.test.mjs"],
      { cwd: wsDir, env, encoding: "utf8" },
    );
    assert.equal(realVerify.status, 0, realVerify.stderr);
    const handoffClean = spawnSync(process.execPath, [binPath, "handoff-check"], {
      cwd: wsDir,
      env,
      encoding: "utf8",
    });
    assert.equal(handoffClean.status, 0, "a genuine verification must clear the debt");
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
