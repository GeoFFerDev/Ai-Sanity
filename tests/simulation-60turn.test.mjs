/**
 * Task 4 — 60-turn multi-agent non-compacting drift, breaker & self-correction
 * simulation.
 *
 * This is the long-horizon test the whole project exists to pass: prove that an
 * agent which never compacts still gets caught, and that a passing check plus a
 * heal genuinely restores sanity instead of merely resetting a counter.
 *
 * Everything is driven through the real engine against real temp files on disk.
 * No mocks for the guard layer.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { createEngine, GATE_CODES, SanityGateError } from "../src/index.mjs";

const NODE = process.execPath;

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("60-turn multi-agent non-compacting drift, breaker, and homeostatic recovery", async () => {
  const homeDir = mkTmp("aisanity-sim-home-");
  const wsDir = mkTmp("aisanity-sim-ws-");

  // Ten workspace files, the agent's long-horizon working set.
  for (let i = 0; i < 10; i++) {
    const abs = path.join(wsDir, `mod${i}/svc${i}.ts`);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, `export const v${i} = ${i};\n`);
  }
  const abs = (rel) => path.join(wsDir, rel);
  const target = "mod0/svc0.ts";

  const PARENT = { session: "ses_sim_parent", agent: "build" };
  const EXPLORER = { session: "ses_sim_child_1", agent: "explore", parent: PARENT };
  const MAKER = { session: "ses_sim_child_2", agent: "maker", parent: PARENT };

  const engine = createEngine({ homeDir });
  const trail = [];

  /** Pre-tool call. Returns { blocked, code } instead of throwing. */
  const pre = (who, tool, input) => {
    try {
      const r = engine.beforeTool({
        toolName: tool,
        input,
        cwd: wsDir,
        sessionId: who.session,
        agentId: who.agent,
        parentSessionId: who.parent?.session ?? null,
        parentAgentId: who.parent?.agent ?? null,
        host: "simulation",
      });
      return { blocked: false, ...r };
    } catch (err) {
      assert.ok(err instanceof SanityGateError, `expected a SanityGateError, got ${err}`);
      return { blocked: true, code: err.code };
    }
  };

  /** Post-tool call. */
  const post = (who, tool, input, extra = {}) =>
    engine.afterTool({
      toolName: tool,
      input,
      cwd: wsDir,
      sessionId: who.session,
      agentId: who.agent,
      parentSessionId: who.parent?.session ?? null,
      parentAgentId: who.parent?.agent ?? null,
      host: "simulation",
      ...extra,
    });

  const status = (who) =>
    engine.getStatus({
      cwd: wsDir,
      sessionId: who.session,
      agentId: who.agent,
      host: "simulation",
    });

  try {
    // ---------------------------------------------------------------- T1
    // Call #1: an unread write must be refused, not silently allowed.
    const firstWrite = pre(PARENT, "write", { path: abs(target), content: "export const v0 = 99;\n" });
    assert.equal(firstWrite.blocked, true, "call-1 write to an unread file must be blocked");
    assert.equal(firstWrite.code, GATE_CODES.UNREAD_WRITE);
    trail.push({ turn: 1, event: "UNREAD_WRITE", code: firstWrite.code });

    // A refusal is not a failure: it must not count as thrash.
    const afterBlock = status(PARENT);
    assert.equal(afterBlock.c, 0, "a gate refusal must not increment the thrash counter");

    // ---------------------------------------------------------------- T2
    // Self-correct on the very next call by reading, then retry the write.
    post(PARENT, "read", { path: abs(target) });
    const retryWrite = pre(PARENT, "write", { path: abs(target), content: "export const v0 = 99;\n" });
    assert.equal(retryWrite.blocked, false, "a write after a read must be allowed");
    fs.writeFileSync(abs(target), "export const v0 = 99;\n");
    post(PARENT, "write", { path: abs(target) });

    const corrected = status(PARENT);
    assert.ok(corrected.score >= 85, `self-correction on the next call returns the agent to HEALTHY, saw ${corrected.score}`);
    assert.equal(corrected.band, "HEALTHY");
    // The write is still unverified debt (u=1) and must cost a few points.
    assert.equal(corrected.u, 1, "an unverified write must register as debt");
    assert.ok(corrected.score < 100, "unverified work must cost points until a check passes");

    // A passing verification clears the debt and returns a perfect score.
    fs.writeFileSync(
      path.join(wsDir, "ok.test.mjs"),
      'import test from "node:test";\ntest("ok", () => {});\n',
    );
    post(
      PARENT,
      "bash",
      { command: "node --test ok.test.mjs" },
      { exitCode: 0 },
    );
    assert.equal(status(PARENT).score, 100, "a passing check must clear the unverified debt");

    // ---------------------------------------------------------------- T3
    // Parent observes ten files, then a sibling subagent mutates one underneath.
    for (let i = 0; i < 10; i++) post(PARENT, "read", { path: abs(`mod${i}/svc${i}.ts`) });

    const explorerRead = pre(EXPLORER, "read", { path: abs("mod8/svc8.ts") });
    assert.equal(explorerRead.blocked, false, "a subagent starts with its own clean slate");
    post(EXPLORER, "read", { path: abs("mod8/svc8.ts") });

    // A sibling rewrites a file the parent already observed.
    fs.writeFileSync(abs("mod3/svc3.ts"), "export const v3 = 303;\n");

    const staleWrite = pre(PARENT, "edit", {
      path: abs("mod3/svc3.ts"),
      oldString: "303",
      newString: "404",
    });
    assert.equal(staleWrite.blocked, true, "a sibling mutation must invalidate the parent's observation");
    assert.equal(staleWrite.code, GATE_CODES.STALE_READ);
    trail.push({ turn: 22, event: "STALE_READ", code: staleWrite.code });

    const parentDrift = status(PARENT);
    assert.ok(parentDrift.x >= 1, `parent must show stale files, saw x=${parentDrift.x}`);
    assert.ok(parentDrift.score < 100, "observed file drift must lower the parent score");

    const explorerClean = status(EXPLORER);
    assert.equal(explorerClean.score, 100, "a sibling's drift must not pollute the explorer's score");

    // ---------------------------------------------------------------- T4
    // handoffCheck must quarantine: an unverified child mutation cannot merge.
    post(MAKER, "write", { path: abs("mod5/svc5.ts") });
    const handoff = engine.handoffCheck(wsDir);
    assert.equal(handoff.ok, false, "unverified mutations must fail the handoff check");
    assert.ok(
      handoff.unverifiedMutations.length >= 1,
      "the handoff must name the unverified mutation",
    );

    // ---------------------------------------------------------------- T5
    // Repeat-call loop entropy: the same non-progressing read three times.
    const repeatArgs = { path: abs("mod7/svc7.ts") };
    const seen = [];
    for (let i = 0; i < 4; i++) {
      const r = pre(PARENT, "read", repeatArgs);
      if (r.blocked) seen.push(r.code);
      else post(PARENT, "read", repeatArgs);
    }
    assert.ok(
      seen.includes(GATE_CODES.REPEAT_CALL_BLOCK),
      `a third identical non-progressing call must be blocked, saw ${JSON.stringify(seen)}`,
    );
    trail.push({ turn: 30, event: "REPEAT_CALL_BLOCK" });

    assert.equal(status(PARENT).c, 0, "the repeat refusal must not inflate the thrash counter");

    // ---------------------------------------------------------------- T6
    // Turns 23-44: a long stretch of ordinary work with no compaction. The
    // agent must stay healthy here — drift only arrives when reality moves
    // underneath it, not merely because time passed.
    let turn = 23;
    for (let i = 0; i < 8; i++) {
      const rel = `mod${i}/svc${i}.ts`;
      const r = pre(PARENT, "read", { path: abs(rel) });
      if (!r.blocked) post(PARENT, "read", { path: abs(rel) });
      turn++;
    }
    for (let i = 0; i < 6; i++) {
      const rel = `mod${9 - (i % 9)}/svc${9 - (i % 9)}.ts`;
      post(PARENT, "bash", { command: "node --test ok.test.mjs" }, { exitCode: 0 });
      turn++;
    }
    for (let i = 0; i < 6; i++) {
      post(PARENT, "read", { path: abs(`mod${i}/svc${i}.ts`) }, { byteEstimate: 110_000 });
      turn++;
    }
    const steady = status(PARENT);
    trail.push({
      turn,
      event: "steady",
      score: steady.score,
      loadBytes: steady.loadBytes,
      loadBand: steady.loadBand,
    });
    assert.equal(steady.score, 100, "an agent that keeps its grounding stays healthy without compacting");
    assert.equal(steady.loadBand, "high", "the run must carry a high real context load");

    // ---------------------------------------------------------------- T6b
    // Compounding decay: failing commands plus unfixed drift, never compacting.
    for (let i = 0; i < 14; i++) {
      post(
        PARENT,
        "bash",
        { command: "node --test does-not-exist.test.mjs" },
        { exitCode: 1, errorText: "MODULE_NOT_FOUND", status: "error" },
      );
      turn++;
    }
    for (const rel of ["mod1/svc1.ts", "mod2/svc2.ts", "mod4/svc4.ts", "mod6/svc6.ts"]) {
      fs.writeFileSync(abs(rel), "// rewritten by a sibling\n");
    }

    const degraded = status(PARENT);
    trail.push({
      turn: 45,
      event: "degraded",
      score: degraded.score,
      x: degraded.x,
      c: degraded.c,
      loadBand: degraded.loadBand,
    });
    assert.ok(degraded.score < 70, `compounding drift must push S below 70, saw ${degraded.score}`);
    assert.equal(degraded.band, "CRITICAL");

    // ---------------------------------------------------------------- T7
    // The breaker refuses risky mutations while leaving recovery reads open.
    const breakerWrite = pre(PARENT, "write", { path: abs(target), content: "export const v0 = 1;\n" });
    assert.equal(breakerWrite.blocked, true, "the circuit breaker must refuse a mutation below S=70");
    assert.equal(breakerWrite.code, GATE_CODES.SANITY_BREAKER);

    const breakerRead = pre(PARENT, "read", { path: abs(target) });
    assert.equal(breakerRead.blocked, false, "recovery reads must stay available below S=70");
    post(PARENT, "read", { path: abs(target) });

    // ---------------------------------------------------------------- T8
    // Closed-loop recovery: a passing check plus a heal must genuinely restore S.
    const heal = engine.healAgent({ cwd: wsDir, sessionId: PARENT.session, agentId: PARENT.agent });
    assert.ok(heal.syncedFiles.length >= 1, "the heal must report the files it re-synced");
    assert.equal(heal.vitals.x, 0, "after a heal no file may remain stale");

    post(PARENT, "bash", { command: "node --test ok.test.mjs" }, { exitCode: 0 });

    const recovered = status(PARENT);
    trail.push({ turn: 52, event: "recovered", score: recovered.score, loadBand: recovered.loadBand });
    assert.equal(recovered.score, 100, "a heal plus a passing check must restore S to 100");
    assert.equal(recovered.band, "HEALTHY");

    // ---------------------------------------------------------------- T9
    // Grounding recovery is orthogonal to raw context volume: the byte load
    // accumulated over the run is still high even though S is back at 100.
    assert.ok(
      recovered.loadBytes > 0,
      "the simulation must have accumulated real context volume",
    );
    trail.push({ turn: 53, event: "load", loadBytes: recovered.loadBytes, loadBand: recovered.loadBand });

    // ---------------------------------------------------------------- T10
    // Compaction anchors must carry every pin verbatim.
    engine.ledger.addPin({
      workspaceId: recovered.workspaceId,
      kind: "url",
      content: "https://github.com/GeoFFerDev/Ai-Sanity",
    });
    engine.ledger.addPin({
      workspaceId: recovered.workspaceId,
      kind: "rule",
      content: "Never rewrite .opencode/ config without a human lease",
    });

    const anchors = engine.buildCompactionInjection({
      cwd: wsDir,
      sessionId: PARENT.session,
      agentId: PARENT.agent,
      host: "simulation",
    });
    assert.match(anchors, /GeoFFerDev\/Ai-Sanity/, "the pinned URL must survive verbatim");
    assert.match(
      anchors,
      /Never rewrite \.opencode\/ config without a human lease/,
      "the pinned rule must survive verbatim",
    );

    // ---------------------------------------------------------------- T11
    // The whole 60+ event history must still be a valid HMAC chain.
    const chain = engine.ledger.verifyChain();
    assert.equal(chain.ok, true, `the ledger chain must verify, broke at ${chain.brokenSeq}`);
    assert.ok(chain.count >= 60, `expected a 60+ event chain, saw ${chain.count}`);
    trail.push({ turn: 60, event: "chain", count: chain.count });

    // Keep the trail as the simulation's own evidence.
    fs.writeFileSync(path.join(homeDir, "simulation-trail.json"), JSON.stringify(trail, null, 2));
  } finally {
    engine.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
