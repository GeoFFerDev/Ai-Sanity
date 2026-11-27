import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EXIT_CODES, GATE_CODES, SanityGateError } from "../src/core/errors.mjs";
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

test("Covers missing-file digest, camelCase cache hits, file cache, pins, operator leases, sequence gap detection, resetLedger, and idempotent close", () => {
  const homeDir = mkTmp("aisanity-home2-");
  const wsDir = mkTmp("aisanity-ws2-");
  const ledger = openLedger({ homeDir });
  try {
    assert.equal(EXIT_CODES.OK, 0);
    assert.equal(EXIT_CODES.HOOK_DENY, 2);
    assert.equal(EXIT_CODES.SANITY_LOCK, 77);
    assert.equal(EXIT_CODES.UNVERIFIED_HANDOFF, 78);

    const missing = computeFileDigest(path.join(wsDir, "does-not-exist.txt"));
    assert.deepEqual(missing, {
      exists: false,
      size: 0,
      mtimeNs: "0",
      digest: "missing",
      lineCount: 0,
      fromCache: false,
    });

    const sampleFile = path.join(wsDir, "hello.txt");
    fs.writeFileSync(sampleFile, "line1\nline2\n");
    const fresh = computeFileDigest(sampleFile);
    const camelHit = computeFileDigest(sampleFile, {
      size: fresh.size,
      mtimeNs: fresh.mtimeNs,
      digest: fresh.digest,
      lineCount: fresh.lineCount,
    });
    assert.equal(camelHit.fromCache, true);
    assert.equal(camelHit.lineCount, 2);

    const { workspaceId } = ledger.resolveWorkspace(wsDir);
    ledger.upsertCachedFile(workspaceId, "hello.txt", fresh);
    const cachedRow = ledger.getCachedFile(workspaceId, "hello.txt");
    assert.equal(cachedRow.digest, fresh.digest);

    ledger.ensureAgentSession({ workspaceId, sessionId: "s1", agentId: "a1" });
    const e1 = ledger.appendEvent({ workspaceId, sessionId: "s1", agentId: "a1", kind: "read_obs", relPath: "hello.txt" });
    const e2 = ledger.appendEvent({ workspaceId, sessionId: "s1", agentId: "a1", kind: "tool_ok", toolName: "read" });
    assert.equal(e1.seq, 1);
    assert.equal(e2.seq, 2);
    assert.equal(ledger.listSessionEvents(workspaceId, "s1", "a1").length, 2);
    assert.equal(ledger.listWorkspaceEvents(workspaceId).length, 2);

    ledger.upsertObservation({ workspaceId, sessionId: "s1", agentId: "a1", relPath: "hello.txt", digestInfo: fresh, seq: e1.seq });
    assert.equal(ledger.listObservations(workspaceId, "s1", "a1").length, 1);
    ledger.deleteObservation(workspaceId, "s1", "a1", "hello.txt");
    assert.equal(ledger.listObservations(workspaceId, "s1", "a1").length, 0);

    const gPin = ledger.addPin({ workspaceId: null, kind: "url", content: "https://example.com/spec" });
    const wPin = ledger.addPin({ workspaceId, kind: "rule", content: "Never skip read before write" });
    assert.equal(ledger.listPins(workspaceId).length, 2);
    ledger.removePin(gPin.pin_id);
    assert.equal(ledger.listPins(workspaceId).length, 1);
    assert.equal(ledger.listPins(workspaceId)[0].pin_id, wPin.pin_id);

    assert.equal(ledger.hasActiveOperatorLease(), false);
    ledger.setOperatorLease({ durationMs: 60_000, reason: "maintenance" });
    assert.equal(ledger.hasActiveOperatorLease(), true);
    ledger.clearOperatorLease();
    assert.equal(ledger.hasActiveOperatorLease(), false);

    // Delete seq 1 directly to verify gapless sequence check
    ledger.db.prepare("DELETE FROM events WHERE seq = 1").run();
    const gapCheck = ledger.verifyChain();
    assert.equal(gapCheck.ok, false);
    assert.equal(gapCheck.brokenSeq, 1);

    ledger.resetLedger();
    assert.deepEqual(ledger.verifyChain(), { ok: true, count: 0 });

    ledger.close();
    ledger.close(); // idempotent second close
  } finally {
    ledger.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("openLedger atomically replaces truncated (<32 byte) secret.key and configures busy_timeout + WAL", () => {
  const homeDir = mkTmp("aisanity-trunc-key-");
  const wsDir = mkTmp("aisanity-trunc-ws-");
  const keyPath = path.join(homeDir, "secret.key");
  try {
    const truncatedBytes = Buffer.from("short");
    fs.writeFileSync(keyPath, truncatedBytes, { mode: 0o600 });
    assert.equal(fs.readFileSync(keyPath).length, 5);

    const ledger = openLedger({ homeDir });
    try {
      const healedKey = fs.readFileSync(keyPath);
      assert.equal(healedKey.length, 32);
      assert.notDeepEqual(healedKey, truncatedBytes);

      const leftovers = fs.readdirSync(homeDir).filter((name) => name.startsWith("secret.key.tmp"));
      assert.deepEqual(leftovers, []);

      const busyRow = ledger.db.prepare("PRAGMA busy_timeout").get();
      assert.equal(Number(Object.values(busyRow)[0]), 5000);
      const journalRow = ledger.db.prepare("PRAGMA journal_mode").get();
      assert.equal(String(Object.values(journalRow)[0]).toLowerCase(), "wal");

      const { workspaceId } = ledger.resolveWorkspace(wsDir);
      ledger.ensureAgentSession({ workspaceId, sessionId: "s_trunc", agentId: "main" });
      ledger.appendEvent({ workspaceId, sessionId: "s_trunc", agentId: "main", kind: "session_start" });
      assert.deepEqual(ledger.verifyChain(), { ok: true, count: 1 });
    } finally {
      ledger.close();
    }

    // Reopening must preserve the healed 32-byte key and validate existing HMAC chain
    const ledger2 = openLedger({ homeDir });
    try {
      assert.deepEqual(ledger2.verifyChain(), { ok: true, count: 1 });
    } finally {
      ledger2.close();
    }
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
