import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createEngine } from "../src/core/guards.mjs";
import { buildObserverAgentMarkdown } from "../src/core/observer.mjs";
import { createOpenCodePlugin } from "../src/adapters/opencode-plugin.mjs";
import { runCli } from "../src/cli.mjs";

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function safeRm(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch {
    /* ignore temp cleanup locks */
  }
}

test("Watchtower records proof-of-life heartbeats, detects silent bypasses, translates gate spikes & internal faults into plain-English remedies, and fires one-shot observer alerts", () => {
  const homeDir = mkTmp("ais-obs-home-");
  const wsDir = mkTmp("ais-obs-ws-");
  const target = path.join(wsDir, "service.mjs");
  fs.writeFileSync(target, "export const ok = true;\n");

  const engine = createEngine({ homeDir });
  try {
    const ctx = { workspaceCwd: wsDir, sessionId: "s_obs", agentId: "build", host: "opencode" };

    // Before any hook fires -> liveness is NEVER_SEEN
    const snap0 = engine.getWatchSnapshot(ctx);
    assert.equal(snap0.liveness.state, "NEVER_SEEN");
    assert.equal(snap0.liveness.totalCallsGuarded, 0);

    // Normal read -> heartbeat becomes ACTIVE
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: target } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: target }, status: "completed" });
    const snap1 = engine.getWatchSnapshot(ctx);
    assert.equal(snap1.liveness.state, "ACTIVE");
    assert.ok(snap1.liveness.totalCallsGuarded >= 1);

    // Protected path attempt -> immediate CRITICAL incident with plain-English what + action
    assert.throws(() =>
      engine.beforeTool({ ...ctx, toolName: "bash", input: { command: `rm -rf "${homeDir}"` } }),
    );
    const incidents1 = engine.listIncidents({ workspaceCwd: wsDir });
    assert.ok(incidents1.some((inc) => inc.code === "PROTECTED_PATH_ATTEMPT" && inc.severity === "critical"));
    const protInc = incidents1.find((inc) => inc.code === "PROTECTED_PATH_ATTEMPT");
    assert.match(protInc.action, /operator unlock/i);

    // One-shot observer alert surfaces once, then returns null on subsequent turns (cache-safe!)
    const alert1 = engine.consumeObserverAlert(ctx);
    assert.ok(alert1);
    assert.match(alert1, /^<aisanity-observer-alert>[\s\S]*PROTECTED_PATH_ATTEMPT[\s\S]*<\/aisanity-observer-alert>$/);
    const alert2 = engine.consumeObserverAlert(ctx);
    assert.equal(alert2, null, "already-surfaced incident must not repeat on subsequent turns");

    // Simulate internal guard fault -> fails open AND logs INTERNAL_FAULT incident
    const origVerify = engine.ledger.verifyChain;
    engine.ledger.verifyChain = () => {
      throw new Error("simulated transient sqlite stat fault");
    };
    const resFault = engine.beforeTool({ ...ctx, toolName: "write", input: { path: target, content: "x" } });
    assert.equal(resFault.allowed, true);
    engine.ledger.verifyChain = origVerify;

    const incidents2 = engine.listIncidents({ workspaceCwd: wsDir });
    assert.ok(incidents2.some((inc) => inc.code === "INTERNAL_FAULT" && inc.severity === "critical"));

    // Simulate silent bypass: age heartbeat into the past, then modify observed file on disk outside hooks
    const { workspaceId } = engine.ledger.resolveWorkspace(wsDir);
    const twentyMinAgo = Date.now() - 20 * 60_000;
    engine.ledger.db
      .prepare("UPDATE observer_heartbeats SET last_pulse_at = ? WHERE workspace_id = ?")
      .run(twentyMinAgo, workspaceId);
    fs.writeFileSync(target, "export const modifiedOutsideHooks = true;\n");

    const snapBypass = engine.getWatchSnapshot(ctx);
    assert.equal(snapBypass.liveness.state, "IDLE");
    assert.ok(
      snapBypass.anomalies.some((a) => a.code === "SILENT_BYPASS"),
      "must flag observed file modified while hooks were idle",
    );
  } finally {
    engine.close();
    safeRm(homeDir);
    safeRm(wsDir);
  }
});

test("CLI watch --once, CLI incidents, init @aisanity-observer read-only subagent, and OpenCode idle subagent observer work end-to-end", async () => {
  const md = buildObserverAgentMarkdown();
  assert.match(md, /mode:\s*subagent/);
  assert.match(md, /action:\s*edit[\s\S]*effect:\s*deny/);
  assert.match(md, /aisanity watch --once --json/);

  const rootTmp = mkTmp("ais-obs-cli-");
  const homeDir = path.join(rootTmp, "home");
  const wsDir = path.join(rootTmp, "ws");
  const cfgDir = path.join(rootTmp, "cfg");
  fs.mkdirSync(wsDir, { recursive: true });
  const f = path.join(wsDir, "worker.js");
  fs.writeFileSync(f, "export const w = 1;\n");

  async function execCli(args) {
    let out = "";
    let err = "";
    const code = await runCli(args, {
      cwd: wsDir,
      homeDir,
      env: { AISANITY_HOME: homeDir },
      isTTY: false,
      stdout: (s) => { out += s; },
      stderr: (s) => { err += s; },
    });
    return { code, out, err };
  }

  try {
    // 1. init installs plugins/ai-sanity.js AND agents/aisanity-observer.md without touching opencode.json
    const initRes = await execCli(["init", "--opencode", "--claude", "--config-dir", cfgDir]);
    assert.equal(initRes.code, 0, initRes.err);
    const observerPath = path.join(cfgDir, "agents", "aisanity-observer.md");
    assert.equal(fs.existsSync(observerPath), true, "init must install agents/aisanity-observer.md");
    assert.equal(fs.existsSync(path.join(cfgDir, "opencode.json")), false);

    const docRes = await execCli(["doctor", "--json", "--config-dir", cfgDir]);
    assert.equal(docRes.code, 0);
    assert.equal(JSON.parse(docRes.out).observerAgent.installed, true);

    // 2. OpenCode plugin subscribes to session.idle and logs UNVERIFIED_SUBAGENT when a subagent stops dirty
    const appLogs = [];
    const hooks = {};
    let eventStreamResolve;
    const plugin = createOpenCodePlugin({ homeDir });
    const cleanup = await plugin.setup({
      location: { directory: wsDir },
      app: {
        log: ({ body }) => {
          appLogs.push(body);
        },
      },
      tool: {
        hook: async (name, fn) => {
          hooks[`tool.${name}`] = fn;
        },
        transform: async () => {},
      },
      session: {
        hook: async (name, fn) => {
          hooks[`session.${name}`] = fn;
        },
      },
      event: {
        subscribe: async function* ({ signal }) {
          yield { type: "session.idle", sessionID: "sub_ses_1", agent: "maker" };
          if (eventStreamResolve) eventStreamResolve();
          await new Promise((resolve) => {
            if (signal?.aborted) return resolve();
            signal?.addEventListener("abort", resolve, { once: true });
          });
        },
      },
    });

    try {
      // Subagent mutates worker.js without verifying
      hooks["tool.execute.before"]({ tool: "read", sessionID: "sub_ses_1", agent: "maker", input: { path: f } });
      hooks["tool.execute.after"]({ tool: "read", sessionID: "sub_ses_1", agent: "maker", input: { path: f }, status: "completed" });
      hooks["tool.execute.before"]({ tool: "write", sessionID: "sub_ses_1", agent: "maker", input: { path: f, content: "export const w = 2;\n" } });
      fs.writeFileSync(f, "export const w = 2;\n");
      hooks["tool.execute.after"]({ tool: "write", sessionID: "sub_ses_1", agent: "maker", input: { path: f }, status: "completed" });

      // Trigger another unread write on a second file to generate a gate block + app.log
      const f2 = path.join(wsDir, "unread.js");
      fs.writeFileSync(f2, "1\n");
      assert.throws(() =>
        hooks["tool.execute.before"]({ tool: "edit", sessionID: "sub_ses_1", agent: "maker", input: { path: f2, oldString: "1", newString: "2" } }),
      );

      // CLI watch --once (--json and human text) & incidents
      const watchJson = await execCli(["watch", "--once", "--json"]);
      assert.equal(watchJson.code, 0, watchJson.err);
      const parsedWatch = JSON.parse(watchJson.out);
      assert.equal(parsedWatch.liveness.state, "ACTIVE");
      assert.ok(parsedWatch.anomalies.some((a) => a.code === "UNVERIFIED_HANDOFF"));

      const watchHuman = await execCli(["watch", "--once"]);
      assert.equal(watchHuman.code, 0);
      assert.match(watchHuman.out, /Watchtower/i);
      assert.match(watchHuman.out, /ACTIVE/);

      const incCli = await execCli(["incidents", "--json"]);
      assert.equal(incCli.code, 0);
      assert.ok(Array.isArray(JSON.parse(incCli.out)));
    } finally {
      cleanup();
    }
  } finally {
    safeRm(rootTmp);
  }
});
