import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createEngine, extractPromptUrls } from "../src/core/guards.mjs";
import { createOpenCodePlugin } from "../src/adapters/opencode-plugin.mjs";
import { runJsonHook } from "../src/adapters/hook-runner.mjs";
import { handleMcpMessage } from "../src/adapters/mcp-server.mjs";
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

test("extractPromptUrls harvests user URLs, filters localhost/schema noise, and redacts secret query params", () => {
  const urls = extractPromptUrls(
    "Push to https://github.com/GeoFFerDev/Ai-Sanity, check https://api.example.com/v1/docs?api_key=supersecret123&page=2, ignore http://localhost:3000/test and https://opencode.ai/config.json.",
  );
  assert.deepEqual(urls, [
    "https://github.com/GeoFFerDev/Ai-Sanity",
    "https://api.example.com/v1/docs?api_key=<redacted>&page=2",
  ]);
});

test("Cache-stable <aisanity-knowledge> capsule works WITHOUT compaction, tracks verified hotspots only on verify_pass, and stays byte-identical across turns", () => {
  const homeDir = mkTmp("ais-know-home-");
  const wsDir = mkTmp("ais-know-ws-");
  const authFile = path.join(wsDir, "auth.mjs");
  fs.writeFileSync(authFile, "export const ttl = 900;\n");

  const engine = createEngine({ homeDir });
  try {
    const ctx = { workspaceCwd: wsDir, sessionId: "s_no_compact", agentId: "build", host: "opencode" };

    // Empty workspace -> null capsule (zero overhead)
    assert.equal(engine.buildKnowledgeCapsule(ctx), null);
    assert.equal(engine.buildWorkingMemoryBlock(ctx), null);

    // Auto-harvest URL from user prompt + add an architectural rule
    const harvested = engine.harvestPromptKnowledge({
      ...ctx,
      text: "Remember our repo https://github.com/GeoFFerDev/Ai-Sanity and keep auth stateless.",
    });
    assert.deepEqual(harvested.pinnedUrls, ["https://github.com/GeoFFerDev/Ai-Sanity"]);
    engine.ledger.addPin({ workspaceId: engine.ledger.resolveWorkspace(wsDir).workspaceId, kind: "rule", content: "Never mutate opencode.json" });

    // Read + edit auth.mjs WITHOUT verify_pass yet -> capsule contains pins, NOT unverified file churn
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: authFile } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: authFile }, status: "completed" });
    engine.beforeTool({ ...ctx, toolName: "write", input: { path: authFile, content: "export const ttl = 1800;\n" } });
    fs.writeFileSync(authFile, "export const ttl = 1800;\n");
    engine.afterTool({ ...ctx, toolName: "write", input: { path: authFile }, status: "completed" });

    const cap1 = engine.buildKnowledgeCapsule(ctx);
    assert.ok(cap1, "capsule must be emitted without waiting for compaction");
    assert.match(cap1, /^<aisanity-knowledge>[\s\S]*<\/aisanity-knowledge>$/);
    assert.match(cap1, /https:\/\/github\.com\/GeoFFerDev\/Ai-Sanity/);
    assert.match(cap1, /Never mutate opencode\.json/);
    assert.doesNotMatch(cap1, /\[verified-files\]/, "unverified edits must not churn prefix capsule");

    // Subsequent ordinary read turns produce the EXACT same byte string (100% prompt-prefix cache safe)
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: authFile } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: authFile }, status: "completed" });
    const cap2 = engine.buildKnowledgeCapsule(ctx);
    assert.equal(cap2, cap1, "knowledge capsule must be byte-identical across turns");

    // Once verify_pass runs, auth.mjs graduates into [verified-files] and is visible to a brand-new subagent!
    engine.beforeTool({ ...ctx, toolName: "bash", input: { command: "node --test" } });
    engine.afterTool({ ...ctx, toolName: "bash", input: { command: "node --test" }, status: "completed", exitCode: 0 });

    const subCtx = { workspaceCwd: wsDir, sessionId: "s_sub_child", agentId: "explore", parentSessionId: "s_no_compact", parentAgentId: "build", host: "opencode" };
    const subCap = engine.buildKnowledgeCapsule(subCtx);
    assert.match(subCap, /\[verified-files\] auth\.mjs/);
    assert.match(subCap, /GeoFFerDev\/Ai-Sanity/);
  } finally {
    engine.close();
    safeRm(homeDir);
    safeRm(wsDir);
  }
});

test("High-load uncompacted sessions emit band-latched <aisanity-working-memory> and compaction preserves session working set", () => {
  const homeDir = mkTmp("ais-wm-home-");
  const wsDir = mkTmp("ais-wm-ws-");
  const f1 = path.join(wsDir, "core.mjs");
  fs.writeFileSync(f1, "export const k = 1;\n");

  const engine = createEngine({ homeDir });
  try {
    const ctx = { workspaceCwd: wsDir, sessionId: "s_heavy", agentId: "build", host: "opencode" };
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: f1 } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: f1 }, status: "completed", byteEstimate: 1000 });
    engine.beforeTool({ ...ctx, toolName: "write", input: { path: f1, content: "export const k = 2;\n" } });
    fs.writeFileSync(f1, "export const k = 2;\n");
    engine.afterTool({ ...ctx, toolName: "write", input: { path: f1 }, status: "completed", byteEstimate: 650_000 });

    // Load is now 'high' (> 614,400 bytes) without compaction, while S is still HEALTHY (96)
    const st = engine.getStatus(ctx);
    assert.equal(st.loadBand, "high");
    assert.ok(st.score >= 85);

    const wm1 = engine.buildWorkingMemoryBlock(ctx);
    assert.ok(wm1);
    assert.match(wm1, /^<aisanity-working-memory>.*load=high.*core\.mjs.*<\/aisanity-working-memory>$/);

    // Another 50KB read inside 'high' band keeps working-memory string byte-identical (no raw byte counter churn!)
    engine.beforeTool({ ...ctx, toolName: "read", input: { path: f1 } });
    engine.afterTool({ ...ctx, toolName: "read", input: { path: f1 }, status: "completed", byteEstimate: 50_000 });
    const wm2 = engine.buildWorkingMemoryBlock(ctx);
    assert.equal(wm2, wm1, "working-memory block must be band-latched without per-turn byte churn");

    // Compaction injection preserves pins, verified-files, AND session-working-set, and resets load back to 'low'
    const comp = engine.buildCompactionInjection(ctx);
    assert.match(comp, /<aisanity-anchors>/);
    assert.match(comp, /\[session-files\] core\.mjs/);
    assert.equal(engine.buildWorkingMemoryBlock(ctx), null, "after compaction resets load to low, working-memory latch clears");
  } finally {
    engine.close();
    safeRm(homeDir);
    safeRm(wsDir);
  }
});

test("OpenCode prompt/context hooks, Claude SessionStart/SubagentStart/UserPromptSubmit hooks, MCP vitals query, and CLI brief/recall work end-to-end", async () => {
  const homeDir = mkTmp("ais-e2e-know-home-");
  const wsDir = mkTmp("ais-e2e-know-ws-");
  const dbFile = path.join(wsDir, "token-refresh.mjs");
  fs.writeFileSync(dbFile, "export const refresh = true;\n");

  const hooks = {};
  const addedTools = [];
  const plugin = createOpenCodePlugin({ homeDir });
  const cleanup = await plugin.setup({
    location: { directory: wsDir },
    tool: {
      hook: async (name, fn) => {
        hooks[`tool.${name}`] = fn;
      },
      transform: async (cb) => {
        cb({ namespace() {}, add(def) { addedTools.push(def); } });
      },
    },
    session: {
      hook: async (name, fn) => {
        hooks[`session.${name}`] = fn;
      },
    },
  });

  try {
    // 1. OpenCode prompt hook auto-harvests URL from user prompt
    assert.equal(typeof hooks["session.prompt"], "function");
    hooks["session.prompt"]({
      sessionID: "oc_1",
      prompt: { text: "Check spec at https://github.com/GeoFFerDev/Ai-Sanity/blob/main/README.md" },
    });

    // 2. OpenCode context hook immediately surfaces <aisanity-knowledge> on healthy turn without compaction
    const ctxEv = { sessionID: "oc_1", agent: "build", system: [] };
    hooks["session.context"](ctxEv);
    assert.equal(ctxEv.system.length, 1);
    assert.match(ctxEv.system[0].text, /<aisanity-knowledge>[\s\S]*GeoFFerDev\/Ai-Sanity[\s\S]*<\/aisanity-knowledge>/);

    // 3. Claude UserPromptSubmit + SessionStart + SubagentStart hooks
    const promptHook = runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({
        hook_event_name: "UserPromptSubmit",
        session_id: "cl_1",
        prompt: "Docs mirror: https://docs.example.org/architecture",
      }),
    });
    assert.equal(promptHook.exitCode, 0);

    const subStart = runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({
        hook_event_name: "SubagentStart",
        session_id: "cl_sub_1",
        agent_type: "Explore",
      }),
    });
    assert.equal(subStart.exitCode, 0);
    assert.match(subStart.stdout, /docs\.example\.org\/architecture/);
    assert.match(subStart.stdout, /GeoFFerDev\/Ai-Sanity/);

    // 4. Record read + write + verify on token-refresh.mjs, then test CLI brief & recall + MCP vitals query
    hooks["tool.execute.before"]({ tool: "read", sessionID: "oc_1", agent: "build", input: { path: dbFile } });
    hooks["tool.execute.after"]({ tool: "read", sessionID: "oc_1", agent: "build", input: { path: dbFile }, status: "completed" });
    hooks["tool.execute.before"]({ tool: "write", sessionID: "oc_1", agent: "build", input: { path: dbFile, content: "export const refresh = 60;\n" } });
    fs.writeFileSync(dbFile, "export const refresh = 60;\n");
    hooks["tool.execute.after"]({ tool: "write", sessionID: "oc_1", agent: "build", input: { path: dbFile }, status: "completed" });
    hooks["tool.execute.before"]({ tool: "bash", sessionID: "oc_1", agent: "build", input: { command: "node --test" } });
    hooks["tool.execute.after"]({ tool: "bash", sessionID: "oc_1", agent: "build", input: { command: "node --test" }, status: "completed", exitCode: 0 });

    // MCP schema stays < 1400 chars and vitals supports query recall
    const listResp = handleMcpMessage(
      { ledger: null },
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      wsDir,
    );
    assert.ok(JSON.stringify(listResp.result.tools).length < 1400);

    const eng2 = createEngine({ homeDir });
    try {
      const mcpRecall = handleMcpMessage(
        eng2,
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "vitals", arguments: { query: "refresh" } } },
        wsDir,
      );
      const mcpData = JSON.parse(mcpRecall.result.content[0].text);
      assert.ok(mcpData.recall.files.some((f) => f.includes("token-refresh.mjs")));
    } finally {
      eng2.close();
    }

    // CLI brief & recall
    let briefOut = "";
    const briefCode = await runCli(["brief", "--json", "--session", "oc_1", "--agent", "build"], {
      cwd: wsDir,
      homeDir,
      stdout: (s) => { briefOut += s; },
      stderr: () => {},
    });
    assert.equal(briefCode, 0);
    const briefJson = JSON.parse(briefOut);
    assert.ok(briefJson.verifiedHotspots.includes("token-refresh.mjs"));
    assert.equal(briefJson.pins.length, 2);

    let recallOut = "";
    const recallCode = await runCli(["recall", "architecture", "--json"], {
      cwd: wsDir,
      homeDir,
      stdout: (s) => { recallOut += s; },
      stderr: () => {},
    });
    assert.equal(recallCode, 0);
    const recallJson = JSON.parse(recallOut);
    assert.equal(recallJson.pins.length, 1);
    assert.match(recallJson.pins[0].content, /docs\.example\.org\/architecture/);
  } finally {
    cleanup();
    safeRm(homeDir);
    safeRm(wsDir);
  }
});
