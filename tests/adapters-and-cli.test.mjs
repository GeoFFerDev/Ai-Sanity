import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { EXIT_CODES } from "../src/core/errors.mjs";
import { createOpenCodePlugin } from "../src/adapters/opencode-plugin.mjs";
import { runJsonHook } from "../src/adapters/hook-runner.mjs";
import { handleMcpMessage, startMcpServer } from "../src/adapters/mcp-server.mjs";
import { runCli } from "../src/cli.mjs";
import { createEngine } from "../src/core/guards.mjs";
import * as barrel from "../src/index.mjs";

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
    // Empty workspace before pinning -> zero system context injection
    const emptyCtxEv = { sessionID: "ses_1", agent: "build", system: [] };
    hooks.context(emptyCtxEv);
    assert.equal(emptyCtxEv.system.length, 0);

    // Pin a repo URL via registered plugin tool
    const pinTool = hooks.addedTools.find((t) => t.name === "pin");
    await pinTool.execute({ kind: "url", content: "https://github.com/GeoFFerDev/Ai-Sanity" });

    // Healthy session after pinning -> emits byte-stable <aisanity-knowledge> without waiting for compaction (cache-safe)
    const ctxEv = { sessionID: "ses_1", agent: "build", system: [] };
    const ctxEv2 = { sessionID: "ses_1", agent: "build", system: [] };
    hooks.context(ctxEv);
    hooks.context(ctxEv2);
    assert.equal(ctxEv.system.length, 1);
    assert.match(ctxEv.system[0].text, /^<aisanity-knowledge>[\s\S]*GeoFFerDev\/Ai-Sanity[\s\S]*<\/aisanity-knowledge>$/);
    assert.equal(ctxEv2.system[0].text, ctxEv.system[0].text);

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

test("OpenCode plugin lazy-loads ledger, supports V2 nudges + all 4 tools, and bridges V1 server(input) hooks", async () => {
  const baseTmp = mkTmp("aisanity-oc-v1v2-");
  const lazyHome = path.join(baseTmp, "lazy-home");
  const wsDir = path.join(baseTmp, "ws");
  fs.mkdirSync(wsDir, { recursive: true });
  const targetFile = path.join(wsDir, "mod.js");
  fs.writeFileSync(targetFile, "export const v = 1;\n");

  // Lazy engine check: creating the plugin object must NOT create homeDir or ledger.sqlite before setup/server
  const plugin = createOpenCodePlugin({ homeDir: lazyHome });
  assert.equal(plugin.id, "ai-sanity");
  assert.equal(fs.existsSync(lazyHome), false);

  // V2 full tool + nudge lifecycle
  const hooks = { toolBefore: null, toolAfter: null, context: null, compaction: null, addedTools: [] };
  const cleanupV2 = await plugin.setup({
    directory: wsDir,
    tool: {
      hook: async (name, fn) => {
        if (name === "execute.before") hooks.toolBefore = fn;
        if (name === "execute.after") hooks.toolAfter = fn;
      },
      transform: async (cb) => {
        cb({
          namespace() {
            return {
              add(def) {
                hooks.addedTools.push(def);
              },
            };
          },
        });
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
    assert.equal(fs.existsSync(path.join(lazyHome, "ledger.sqlite")), true);
    assert.deepEqual(
      hooks.addedTools.map((t) => t.name),
      ["vitals", "pin", "heal", "handoff_check"],
    );

    // Read -> write -> external drift + error -> STRAINED nudge in context hook
    hooks.toolBefore({ tool: "read", sessionID: "s_v2", agent: "build", input: { path: targetFile } });
    hooks.toolAfter({ tool: "read", sessionID: "s_v2", agent: "build", input: { path: targetFile }, status: "completed" });
    hooks.toolBefore({ tool: "write", sessionID: "s_v2", agent: "build", input: { path: targetFile, content: "export const v = 2;\n" } });
    fs.writeFileSync(targetFile, "export const v = 2;\n");
    hooks.toolAfter({ tool: "write", sessionID: "s_v2", agent: "build", input: { path: targetFile }, status: "completed" });

    // External modification makes x = 1, u = 1 -> S = 84 (STRAINED)
    fs.writeFileSync(targetFile, "export const v = 99;\n");
    const strainedEv = { sessionID: "s_v2", agent: "build", system: [] };
    hooks.context(strainedEv);
    assert.equal(strainedEv.system.length, 1);
    assert.match(strainedEv.system[0].text, /^<aisanity-nudge>.*<\/aisanity-nudge>$/);

    const vitalsTool = hooks.addedTools.find((t) => t.name === "vitals");
    const healTool = hooks.addedTools.find((t) => t.name === "heal");
    const hcTool = hooks.addedTools.find((t) => t.name === "handoff_check");

    const vRes = await vitalsTool.execute({}, { sessionID: "s_v2", agent: "build", directory: wsDir });
    assert.equal(JSON.parse(vRes.content).x, 1);

    const hRes = await healTool.execute({}, { sessionID: "s_v2", agent: "build", directory: wsDir });
    assert.equal(JSON.parse(hRes.content).vitals.x, 0);

    const hcRes = await hcTool.execute({}, { directory: wsDir });
    assert.equal(JSON.parse(hcRes.content).ok, false);
  } finally {
    cleanupV2();
  }

  // V1 server(input) bridge test (including callID correlation between before & after)
  const v1Home = path.join(baseTmp, "v1-home");
  const v1Plugin = createOpenCodePlugin({ homeDir: v1Home });
  const v1Hooks = await v1Plugin.server({ directory: wsDir });
  try {
    assert.throws(
      () => v1Hooks["tool.execute.before"]({ tool: "edit", sessionID: "s_v1", callID: "c1" }, { args: { filePath: targetFile } }),
      /AISANITY_GATE:UNREAD_WRITE/,
    );

    v1Hooks["tool.execute.before"]({ tool: "read", sessionID: "s_v1", callID: "c2" }, { args: { filePath: targetFile } });
    v1Hooks["tool.execute.after"]({ tool: "read", sessionID: "s_v1", callID: "c2" }, { output: "contents", metadata: {} });

    // Now edit succeeds because callID c2 correlated the filePath to afterTool
    v1Hooks["tool.execute.before"]({ tool: "edit", sessionID: "s_v1", callID: "c3" }, { args: { filePath: targetFile } });
    fs.writeFileSync(targetFile, "export const v = 100;\n");
    v1Hooks["tool.execute.after"]({ tool: "edit", sessionID: "s_v1", callID: "c3" }, { output: "ok", metadata: {} });

    // Trigger STRAINED and verify V1 system.transform + compacting hooks
    fs.writeFileSync(targetFile, "export const v = 200;\n");
    const sysOut = { system: [] };
    v1Hooks["experimental.chat.system.transform"]({ sessionID: "s_v1" }, sysOut);
    assert.equal(sysOut.system.length, 1);
    assert.match(sysOut.system[0], /^<aisanity-nudge>/);

    const compOut = { context: [] };
    v1Hooks["experimental.session.compacting"]({ sessionID: "s_v1" }, compOut);
    assert.equal(compOut.context.length, 1);
    assert.match(compOut.context[0], /<aisanity-anchors>/);
  } finally {
    v1Hooks.dispose();
    fs.rmSync(baseTmp, { recursive: true, force: true });
  }
});

test("JSON hook runner handles Cursor, Codex, PreCompact, protected paths, and fail-open malformed payloads", () => {
  const homeDir = mkTmp("aisanity-hk2-home-");
  const wsDir = mkTmp("aisanity-hk2-ws-");
  const f = path.join(wsDir, "cursor.ts");
  fs.writeFileSync(f, "const a = 1;\n");
  try {
    // Malformed JSON fails open (exit 0) so host sessions never crash
    const malformed = runJsonHook({ provider: "claude", cwd: wsDir, homeDir, stdinText: "{not-valid-json" });
    assert.equal(malformed.exitCode, EXIT_CODES.OK);

    // Cursor beforeFileEdit blocks unread existing file
    const curBlocked = runJsonHook({
      provider: "cursor",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ event: "beforeFileEdit", conversation_id: "cur_1", file_path: f, edits: [{ old_string: "1", new_string: "2" }] }),
    });
    assert.equal(curBlocked.exitCode, EXIT_CODES.HOOK_DENY);
    assert.match(curBlocked.stderr, /UNREAD_WRITE/);

    // Cursor beforeShellExecution blocks protected path access
    const curShellBlocked = runJsonHook({
      provider: "cursor",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ hook_event_name: "beforeShellExecution", conversation_id: "cur_1", command: `rm -rf "${homeDir}"` }),
    });
    assert.equal(curShellBlocked.exitCode, EXIT_CODES.HOOK_DENY);
    assert.match(curShellBlocked.stderr, /PROTECTED_PATH/);

    // Codex read -> edit -> PreCompact flow
    runJsonHook({
      provider: "codex",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ event: "PostToolUse", thread_id: "cx_1", tool_name: "read_file", tool_input: { path: f } }),
    });
    const cxAllowed = runJsonHook({
      provider: "codex",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ event: "PreToolUse", thread_id: "cx_1", tool_name: "write_file", tool_input: { path: f, content: "const a = 2;\n" } }),
    });
    assert.equal(cxAllowed.exitCode, EXIT_CODES.OK);

    const preCompact = runJsonHook({
      provider: "claude",
      cwd: wsDir,
      homeDir,
      stdinText: JSON.stringify({ hook_event_name: "PreCompact", session_id: "cx_1" }),
    });
    assert.equal(preCompact.exitCode, EXIT_CODES.OK);
    assert.match(preCompact.stdout, /<aisanity-anchors>/);
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("MCP server supports both Content-Length framing and newline-delimited JSON with matching reply framing", async () => {
  const homeDir = mkTmp("aisanity-mcp-home-");
  const wsDir = mkTmp("aisanity-mcp-ws-");
  try {
    // 1. Content-Length framing (including multi-byte UTF-8 payload)
    const inHeader = new PassThrough();
    const outHeader = new PassThrough();
    let rawHeaderOut = Buffer.alloc(0);
    outHeader.on("data", (chunk) => {
      rawHeaderOut = Buffer.concat([rawHeaderOut, Buffer.from(chunk)]);
    });

    const srv1 = startMcpServer({ homeDir, cwd: wsDir, inputStream: inHeader, outputStream: outHeader });
    const sendHeaderFrame = (obj) => {
      const body = Buffer.from(JSON.stringify(obj), "utf8");
      inHeader.write(`Content-Length: ${body.length}\r\n\r\n`);
      inHeader.write(body);
    };

    sendHeaderFrame({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    sendHeaderFrame({ jsonrpc: "2.0", method: "notifications/initialized" });
    sendHeaderFrame({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "pin", arguments: { kind: "fact", content: "UTF-8 anchor — S ∈ [0, 100]" } },
    });
    sendHeaderFrame({ jsonrpc: "2.0", id: 3, method: "ping" });
    inHeader.end();
    await srv1.done;

    const headerText = rawHeaderOut.toString("utf8");
    assert.match(headerText, /^Content-Length: \d+\r\n\r\n/);
    const headerBodies = headerText
      .split(/Content-Length: \d+\r\n\r\n/)
      .filter((s) => s.trim().length > 0)
      .map((s) => JSON.parse(s));
    assert.equal(headerBodies.length, 3); // notifications/initialized produces no response
    assert.equal(headerBodies[0].id, 1);
    assert.equal(headerBodies[0].result.serverInfo.name, "ai-sanity");
    assert.equal(JSON.parse(headerBodies[1].result.content[0].text).ok, true);
    assert.deepEqual(headerBodies[2].result, {});

    // 2. Newline-delimited JSON framing
    const inLine = new PassThrough();
    const outLine = new PassThrough();
    let rawLineOut = "";
    outLine.setEncoding("utf8");
    outLine.on("data", (chunk) => {
      rawLineOut += chunk;
    });

    const srv2 = startMcpServer({ homeDir, cwd: wsDir, inputStream: inLine, outputStream: outLine });
    inLine.write(JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "vitals", arguments: {} } }) + "\n");
    inLine.write(JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "handoff_check", arguments: {} } }) + "\n");
    inLine.end();
    await srv2.done;

    assert.ok(!rawLineOut.includes("Content-Length:"), "newline input must receive newline replies");
    const lineParsed = rawLineOut
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.equal(lineParsed.length, 2);
    assert.equal(JSON.parse(lineParsed[0].result.content[0].text).pinsCount, 1);
    assert.equal(JSON.parse(lineParsed[1].result.content[0].text).ok, true);
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("CLI covers pins/unpin, heal, verify, handoff-check (78->0), exec (77 without c++), init (--config-dir), doctor, operator TTY guard, and barrel exports", async () => {
  for (const fnName of ["createOpenCodePlugin", "runJsonHook", "handleMcpMessage", "startMcpServer", "runCli"]) {
    assert.equal(typeof barrel[fnName], "function", `missing barrel export ${fnName}`);
  }

  const rootTmp = mkTmp("aisanity-cli-full-");
  const homeDir = path.join(rootTmp, "home");
  const wsDir = path.join(rootTmp, "ws");
  const cfgDir = path.join(rootTmp, "cfg");
  fs.mkdirSync(wsDir, { recursive: true });

  async function execCli(args, overrides = {}) {
    let out = "";
    let err = "";
    const code = await runCli(args, {
      cwd: wsDir,
      homeDir,
      env: { AISANITY_HOME: homeDir },
      isTTY: false,
      stdout: (s) => {
        out += s;
      },
      stderr: (s) => {
        err += s;
      },
      ...overrides,
    });
    return { code, out, err };
  }

  try {
    // --version & --help
    const ver = await execCli(["--version"]);
    assert.equal(ver.code, 0);
    assert.match(ver.out.trim(), /^\d+\.\d+\.\d+$/);

    const help = await execCli(["--help"]);
    assert.equal(help.code, 0);
    assert.match(help.out, /handoff-check/);

    // pin / pins / unpin
    const p1 = await execCli(["pin", "rule", "Always read before write", "--global"]);
    assert.equal(p1.code, 0);
    const pList = await execCli(["pins", "--json"]);
    assert.equal(pList.code, 0);
    const pinsArr = JSON.parse(pList.out);
    assert.equal(pinsArr.length, 1);
    assert.equal(pinsArr[0].scope, "global");

    const unp = await execCli(["unpin", String(pinsArr[0].pinId)]);
    assert.equal(unp.code, 0);
    assert.equal(JSON.parse((await execCli(["pins", "--json"])).out).length, 0);

    // Subagent mutation -> handoff-check returns 78 -> verify -- node -e "process.exit(0)" clears to 0
    const f1 = path.join(wsDir, "a.js");
    const f2 = path.join(wsDir, "b.js");
    fs.writeFileSync(f1, "1\n");
    fs.writeFileSync(f2, "2\n");

    const eng = createEngine({ homeDir });
    try {
      const ctx = { workspaceCwd: wsDir, sessionId: "default", agentId: "main", host: "cli" };
      eng.beforeTool({ ...ctx, toolName: "read", input: { path: f1 } });
      eng.afterTool({ ...ctx, toolName: "read", input: { path: f1 }, status: "completed" });
      eng.beforeTool({ ...ctx, toolName: "read", input: { path: f2 } });
      eng.afterTool({ ...ctx, toolName: "read", input: { path: f2 }, status: "completed" });
      eng.beforeTool({ ...ctx, toolName: "write", input: { path: f1, content: "11\n" } });
      fs.writeFileSync(f1, "11\n");
      eng.afterTool({ ...ctx, toolName: "write", input: { path: f1 }, status: "completed" });
    } finally {
      eng.close();
    }

    const hcDirty = await execCli(["handoff-check", "--json"]);
    assert.equal(hcDirty.code, EXIT_CODES.UNVERIFIED_HANDOFF);
    assert.equal(JSON.parse(hcDirty.out).ok, false);

    // Push score < 70 via two failing exec commands + 2 external file drifts
    const fail1 = await execCli(["exec", "--", process.execPath, "-e", "process.exit(3)"]);
    assert.equal(fail1.code, 3);
    const fail2 = await execCli(["exec", "--", process.execPath, "-e", "process.exit(4)"]);
    assert.equal(fail2.code, 4);
    fs.writeFileSync(f1, "drift1\n");
    fs.writeFileSync(f2, "drift2\n");

    const stCrit = JSON.parse((await execCli(["status", "--json"])).out);
    assert.ok(stCrit.score < 70, `expected <70, got ${stCrit.score}`);
    const cBeforeLock = stCrit.c;

    // exec while S < 70 exits 77 (SANITY_LOCK) and does NOT increment c
    const lockedExec = await execCli(["exec", "--", process.execPath, "-e", "process.exit(0)"]);
    assert.equal(lockedExec.code, EXIT_CODES.SANITY_LOCK);
    assert.match(lockedExec.err, /SANITY_BREAKER/);
    const stAfterLock = JSON.parse((await execCli(["status", "--json"])).out);
    assert.equal(stAfterLock.c, cBeforeLock);

    // heal + verify restores S === 100 and handoff-check === 0
    const healed = await execCli(["heal", "--json"]);
    assert.equal(healed.code, 0);
    assert.equal(JSON.parse(healed.out).vitals.x, 0);

    // `node -e` is NOT a verification command (it is arbitrary code), so it
    // must not be able to certify work. This was the self-certification bypass.
    const verFail = await execCli(["verify", "--", process.execPath, "-e", "process.exit(5)"]);
    assert.equal(verFail.code, 5);
    const hcStillUnverified = await execCli(["handoff-check", "--json"]);
    assert.equal(
      hcStillUnverified.code,
      EXIT_CODES.UNVERIFIED_HANDOFF,
      "non-verification commands must not clear unverified debt",
    );

    // A genuine verification command does certify.
    fs.writeFileSync(path.join(wsDir, "probe.test.mjs"), 'import test from "node:test";\ntest("ok", () => {});\n');
    const verPass = await execCli(["verify", "--", "node", "--test", "probe.test.mjs"]);
    assert.equal(verPass.code, 0);

    const hcClean = await execCli(["handoff-check", "--json"]);
    assert.equal(hcClean.code, EXIT_CODES.OK);
    assert.equal(JSON.parse(hcClean.out).ok, true);
    assert.equal(JSON.parse((await execCli(["status", "--json"])).out).score, 100);

    // init --opencode --claude --cursor --config-dir <cfgDir> (isolated, never edits opencode.json)
    const initRes = await execCli(["init", "--opencode", "--claude", "--cursor", "--config-dir", cfgDir]);
    assert.equal(initRes.code, 0, initRes.err);
    const loaderPath = path.join(cfgDir, "plugins", "ai-sanity.js");
    assert.equal(fs.existsSync(loaderPath), true);
    assert.equal(fs.existsSync(path.join(cfgDir, "opencode.json")), false);
    const loaderMod = await import(pathToFileURL(loaderPath).href);
    assert.equal(loaderMod.default.id, "ai-sanity");
    assert.equal(typeof loaderMod.createOpenCodePlugin, "function");

    // doctor
    const docRes = await execCli(["doctor", "--json", "--config-dir", cfgDir]);
    assert.equal(docRes.code, 0, docRes.err);
    assert.equal(JSON.parse(docRes.out).ok, true);

    // operator TTY + harness marker enforcement
    const opNonTty = await execCli(["operator", "unlock", "--minutes", "5"], { isTTY: false, env: { AISANITY_HOME: homeDir } });
    assert.notEqual(opNonTty.code, 0);

    for (const marker of ["OPENCODE", "CLAUDECODE", "CURSOR_TRACE_ID", "CODEX_SANDBOX"]) {
      const opHarness = await execCli(["operator", "unlock"], {
        isTTY: true,
        env: { AISANITY_HOME: homeDir, [marker]: "1" },
      });
      assert.notEqual(opHarness.code, 0, `expected operator block when ${marker} is set`);
    }

    const opUnlock = await execCli(["operator", "unlock", "--minutes", "5"], {
      isTTY: true,
      env: { AISANITY_HOME: homeDir },
    });
    assert.equal(opUnlock.code, 0, opUnlock.err);

    const opLock = await execCli(["operator", "lock"], {
      isTTY: true,
      env: { AISANITY_HOME: homeDir },
    });
    assert.equal(opLock.code, 0, opLock.err);

    const opReset = await execCli(["operator", "reset-ledger"], {
      isTTY: true,
      env: { AISANITY_HOME: homeDir },
    });
    assert.equal(opReset.code, 0, opReset.err);
  } finally {
    fs.rmSync(rootTmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Regression: the LIVE OpenCode 2.4.1 host exposes the workspace as
// ctx.location.directory and never sets ctx.directory. Reading only ctx.directory
// silently fall back to process.cwd(), so the engine resolved the wrong
// workspace and the gate never fired in a real session.
test("plugin resolves the workspace from ctx.location.directory (live host shape)", async () => {
  const homeDir = mkTmp("ais-loc-home-");
  const wsDir = mkTmp("ais-loc-ws-");
  const otherDir = mkTmp("ais-loc-other-");
  const target = path.join(wsDir, "cfg.ts");
  fs.writeFileSync(target, "export const a = 1;\n");

  const hooks = {};
  const plugin = createOpenCodePlugin({ homeDir });
  const prevCwd = process.cwd();
  try {
    // Run from an unrelated directory, exactly like the CLI does.
    process.chdir(otherDir);

    await plugin.setup({
      // The real host shape: location.directory, no directory/worktree/cwd.
      location: { directory: wsDir, project: { id: "p", directory: wsDir, canonical: wsDir } },
      tool: {
        hook: async (name, fn) => {
          hooks[name] = fn;
        },
        transform: async () => {},
      },
      session: { hook: async () => {} },
      event: { subscribe: async () => {} },
    });

    // A single-argument hook call, `id` (not callID), as the host delivers it.
    const ev = {
      tool: "write",
      info: { name: "write", id: "write" },
      codemode: false,
      sessionID: "ses_loc",
      agent: "build",
      messageID: "msg_1",
      id: "call-x-0-0",
      input: { path: target, content: "export const a = 2;\n" },
    };

    assert.throws(
      () => hooks["execute.before"](ev),
      /AISANITY_GATE:UNREAD_WRITE/,
      "the gate must fire against the workspace the host reports, not process.cwd()",
    );
  } finally {
    process.chdir(prevCwd);
    // Windows keeps the SQLite handle briefly after close; retry then ignore.
    for (const dir of [homeDir, wsDir, otherDir]) {
      try {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } catch {
        /* temp cleanup only */
      }
    }
  }
});
