import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GATE_CODES, SanityGateError } from "./errors.mjs";
import { canonicalizePath, computeFileDigest, stripBom } from "./digest.mjs";
import { createEngine, normalizeToolTarget } from "./guards.mjs";

export function runSelfTest() {
  let assertions = 0;
  function check(cond, msg) {
    if (!cond) {
      throw new Error(`SelfTest failed: ${msg}`);
    }
    assertions += 1;
  }

  function checkGate(fn, expectedCode, label) {
    let caught = null;
    try {
      fn();
    } catch (err) {
      caught = err;
    }
    check(
      caught instanceof SanityGateError && caught.code === expectedCode,
      `${label} expected gate ${expectedCode}, got ${caught ? `${caught.code ?? caught.name}: ${caught.message}` : "no error"}`,
    );
  }

  const rootTmp = fs.mkdtempSync(path.join(os.tmpdir(), "aisanity-selftest-"));
  const homeDir = path.join(rootTmp, "home");
  const wsInitial = path.join(rootTmp, "Workspace-Before");
  const wsRenamed = path.join(rootTmp, "workspace-renamed");
  const junctionDir = path.join(rootTmp, "ws-link");
  fs.mkdirSync(wsInitial, { recursive: true });

  const engine = createEngine({ homeDir });
  try {
    // 1. V2 (input.path) + V1 (filePath / output.args.filePath) normalization
    const v2 = normalizeToolTarget("edit", { input: { path: "src/app.js" } });
    const v1 = normalizeToolTarget("edit", { args: { filePath: "src/app.js" } });
    const v1Direct = normalizeToolTarget("edit", { filePath: "src/app.js" });
    check(v2.kind === "edit" && v2.pathArg === "src/app.js", "V2 input.path normalization");
    check(v1.kind === "edit" && v1.pathArg === "src/app.js", "V1 args.filePath normalization");
    check(v2.callSig === v1Direct.callSig, "V2/V1 callSig parity");

    // 2. UTF-8 BOM stripping
    const parsedBom = JSON.parse(stripBom('\uFEFF{"ok":true,"v":2}'));
    check(parsedBom.ok === true && parsedBom.v === 2, "UTF-8 BOM stripping");

    // 3. Non-UTF8 byte buffer hashing & >8 MB boundary digest
    const binFile = path.join(rootTmp, "non-utf8.bin");
    fs.writeFileSync(binFile, Buffer.from([0xff, 0xfe, 0x0a, 0x80, 0xc3, 0x28]));
    const dBin = computeFileDigest(binFile);
    check(dBin.exists && dBin.lineCount === 1 && dBin.digest.startsWith("sha256:"), "Non-UTF8 raw buffer digest");

    const hugeFile = path.join(rootTmp, "boundary.bin");
    const hugeBuf = Buffer.alloc(8 * 1024 * 1024 + 4096, 0x5a);
    hugeBuf[0] = 0x10;
    hugeBuf[hugeBuf.length - 1] = 0xef;
    fs.writeFileSync(hugeFile, hugeBuf);
    const dHuge = computeFileDigest(hugeFile);
    fs.rmSync(hugeFile, { force: true });
    check(
      dHuge.lineCount === -1 && dHuge.digest.startsWith(`bound64k:${8 * 1024 * 1024 + 4096}:`),
      ">8MB boundary digest",
    );

    // 4. 8.3 / realpathSync.native normalization & folder rename (dev, ino) continuity
    const ws1 = engine.ledger.resolveWorkspace(wsInitial);
    const altCasePath =
      process.platform === "win32"
        ? `${wsInitial.slice(0, 1).toLowerCase()}${wsInitial.slice(1)}\\`
        : `${wsInitial}/`;
    check(canonicalizePath(altCasePath) === ws1.canonicalRealpath, "canonicalizePath native normalization");
    const wsAlt = engine.ledger.resolveWorkspace(altCasePath);
    check(ws1.workspaceId === wsAlt.workspaceId, "realpathSync.native canonical workspace match");

    if (process.platform === "win32" && fs.existsSync("C:\\PROGRA~1") && fs.existsSync("C:\\Program Files")) {
      check(
        canonicalizePath("C:\\PROGRA~1") === canonicalizePath("C:\\Program Files"),
        "Windows 8.3 PROGRA~1 -> Program Files native resolution",
      );
    }

    try {
      fs.symlinkSync(wsInitial, junctionDir, process.platform === "win32" ? "junction" : "dir");
      const wsLink = engine.ledger.resolveWorkspace(junctionDir);
      check(wsLink.workspaceId === ws1.workspaceId, "symlink/junction realpathSync.native match");
      fs.rmSync(junctionDir, { recursive: true, force: true });
    } catch {
      // Symlinks disallowed by environment policy; base native realpath check already passed.
    }

    fs.renameSync(wsInitial, wsRenamed);
    const ws2 = engine.ledger.resolveWorkspace(wsRenamed);
    check(ws2.workspaceId === ws1.workspaceId, "folder rename (dev, ino) workspace continuity");

    const f1 = path.join(wsRenamed, "core.js");
    const f2 = path.join(wsRenamed, "util.js");
    fs.writeFileSync(f1, "export const a = 1;\n");
    fs.writeFileSync(f2, "export const b = 1;\n");

    const parent = { workspaceCwd: wsRenamed, sessionId: "st_ses", agentId: "build", host: "selftest" };
    const sub = {
      workspaceCwd: wsRenamed,
      sessionId: "st_ses_sub",
      agentId: "worker",
      parentSessionId: "st_ses",
      parentAgentId: "build",
      host: "selftest",
    };

    // 5. PROTECTED_PATH, FILE_MISSING, UNREAD_WRITE + gate_block zero-impact on c
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "write", input: { path: path.join(homeDir, "pwn.txt"), content: "x" } }),
      GATE_CODES.PROTECTED_PATH,
      "PROTECTED_PATH file",
    );
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "bash", input: { command: `rm -rf "${homeDir}"` } }),
      GATE_CODES.PROTECTED_PATH,
      "PROTECTED_PATH shell",
    );
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "edit", output: { args: { filePath: path.join(wsRenamed, "missing.js") } } }),
      GATE_CODES.FILE_MISSING,
      "FILE_MISSING via V1 filePath",
    );
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "edit", input: { path: f1, oldString: "1", newString: "2" } }),
      GATE_CODES.UNREAD_WRITE,
      "UNREAD_WRITE",
    );
    check(engine.getStatus(parent).c === 0, "gate_block zero-impact on c");

    // 6. Parent reads f1 & f2; subagent mutates f1 -> STALE_READ on parent & handoffCheck isolation
    for (const f of [f1, f2]) {
      engine.beforeTool({ ...parent, toolName: "read", input: { path: f } });
      engine.afterTool({ ...parent, toolName: "read", input: { path: f }, status: "completed" });
    }

    engine.beforeTool({ ...sub, toolName: "read", input: { filePath: f1 } });
    engine.afterTool({ ...sub, toolName: "read", input: { filePath: f1 }, status: "completed" });
    engine.beforeTool({ ...sub, toolName: "write", input: { filePath: f1, content: "export const a = 2;\n" } });
    fs.writeFileSync(f1, "export const a = 2;\n");
    engine.afterTool({ ...sub, toolName: "write", input: { filePath: f1 }, status: "completed" });

    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "edit", input: { path: f1, oldString: "1", newString: "3" } }),
      GATE_CODES.STALE_READ,
      "STALE_READ after subagent mutation",
    );

    const hcDirty = engine.handoffCheck(wsRenamed);
    check(hcDirty.ok === false && hcDirty.unverifiedMutations[0]?.agentId === "worker", "subagent handoffCheck quarantine");

    // Re-sync f1 via read before testing REPEAT_CALL_BLOCK while S >= 70, then trigger SANITY_BREAKER (< 70)
    engine.beforeTool({ ...parent, toolName: "read", input: { path: f1 } });
    engine.afterTool({ ...parent, toolName: "read", input: { path: f1 }, status: "completed" });

    // 7. REPEAT_CALL_BLOCK (3rd identical failing call) + SANITY_BREAKER (< 70) + recovery
    for (let i = 0; i < 2; i++) {
      engine.beforeTool({ ...parent, toolName: "bash", input: { command: "broken-cmd --flag" } });
      engine.afterTool({ ...parent, toolName: "bash", input: { command: "broken-cmd --flag" }, status: "error", errorText: "exit 1" });
    }
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "bash", input: { command: "broken-cmd --flag" } }),
      GATE_CODES.REPEAT_CALL_BLOCK,
      "REPEAT_CALL_BLOCK",
    );

    fs.writeFileSync(f1, "export const a = 99;\n");
    fs.writeFileSync(f2, "export const b = 99;\n");
    check(engine.getStatus(parent).score < 70, "score dropped into CRITICAL (<70)");
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "write", input: { path: path.join(wsRenamed, "new.js"), content: "1" } }),
      GATE_CODES.SANITY_BREAKER,
      "SANITY_BREAKER file write",
    );
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "bash", input: { command: "node scripts/mutate.mjs" } }),
      GATE_CODES.SANITY_BREAKER,
      "SANITY_BREAKER non-recovery script",
    );

    engine.healAgent(parent);
    engine.beforeTool({ ...parent, toolName: "bash", input: { command: "node --test" } });
    engine.afterTool({ ...parent, toolName: "bash", input: { command: "node --test" }, status: "completed", exitCode: 0 });
    check(engine.getStatus(parent).score === 100, "heal + verify restores S === 100");
    check(engine.handoffCheck(wsRenamed).ok === true, "handoffCheck passes after verify_pass");

    // 8. TAMPERED gate (both UPDATE payload forgery and DELETE tail truncation)
    engine.ledger.db.prepare("UPDATE events SET payload_json = '{\"forged\":true}' WHERE seq = 1").run();
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "bash", input: { command: "echo test" } }),
      GATE_CODES.TAMPERED,
      "TAMPERED on UPDATE",
    );

    engine.ledger.resetLedger({ keepWorkspaces: true });
    engine.ledger.ensureAgentSession({ workspaceId: ws2.workspaceId, sessionId: "t1", agentId: "a1" });
    engine.ledger.appendEvent({ workspaceId: ws2.workspaceId, sessionId: "t1", agentId: "a1", kind: "session_start" });
    engine.ledger.appendEvent({ workspaceId: ws2.workspaceId, sessionId: "t1", agentId: "a1", kind: "tool_ok", toolName: "ls" });
    engine.ledger.db.prepare("DELETE FROM events WHERE seq = 2").run();
    checkGate(
      () => engine.beforeTool({ ...parent, toolName: "bash", input: { command: "echo test" } }),
      GATE_CODES.TAMPERED,
      "TAMPERED on DELETE tail truncation",
    );

    return { ok: true, assertions };
  } finally {
    engine.close();
    fs.rmSync(rootTmp, { recursive: true, force: true });
  }
}
