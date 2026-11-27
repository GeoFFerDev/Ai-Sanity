/**
 * The three safety fixes, each proved here rather than asserted in prose.
 *
 * 1. A faulty chain check must NOT brick every mutation (that is what turned a
 *    missing function into "no agent can edit anything").
 * 2. Deleting ledger.sqlite must be DETECTED rather than silently resetting.
 * 3. Reading the loader / grepping the source must not be blocked.
 */
import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

import { createEngine, GATE_CODES, SanityGateError, EXIT_CODES } from "../src/index.mjs"
import { runCli } from "../src/cli.mjs"

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

function safeRm(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
  } catch {
    /* temp cleanup only */
  }
}

const wsCtx = (ws, session = "s1") => ({
  cwd: ws,
  sessionId: session,
  agentId: "build",
  host: "simulation",
})

// ---------------------------------------------------------------- fix 1
test("a fault inside the guard does not brick mutations", async () => {
  const homeDir = mkTmp("ais-fix1-home-")
  const wsDir = mkTmp("ais-fix1-ws-")
  const target = path.join(wsDir, "a.ts")
  fs.writeFileSync(target, "export const a = 1;\n")

  const engine = createEngine({ homeDir })
  try {
    // Read first so the mutation is otherwise legal.
    engine.afterTool({ ...wsCtx(wsDir), toolName: "read", input: { path: target } })

    // Simulate the exact failure that locked me out: verifyChain throwing.
    const realVerify = engine.ledger.verifyChain
    engine.ledger.verifyChain = () => {
      throw new Error("readAnchor is not defined")
    }

    // A mutation must still be permitted: a broken guard is not a tampered chain.
    const result = engine.beforeTool({ ...wsCtx(wsDir), toolName: "write", input: { path: target } })
    assert.equal(result.allowed, true, "an internal fault must not block a legal mutation")

    engine.ledger.verifyChain = realVerify
  } finally {
    engine.close()
    safeRm(homeDir)
    safeRm(wsDir)
  }
})

test("a genuine tamper still blocks mutations", async () => {
  const homeDir = mkTmp("ais-fix1b-home-")
  const wsDir = mkTmp("ais-fix1b-ws-")
  const target = path.join(wsDir, "b.ts")
  fs.writeFileSync(target, "export const b = 1;\n")

  const engine = createEngine({ homeDir })
  try {
    engine.afterTool({ ...wsCtx(wsDir), toolName: "read", input: { path: target } })
    // A real detection: verifyChain reports not-ok.
    engine.ledger.verifyChain = () => ({ ok: false, reason: "hmac mismatch at seq 3", brokenSeq: 3 })

    assert.throws(
      () => engine.beforeTool({ ...wsCtx(wsDir), toolName: "write", input: { path: target } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.TAMPERED,
      "a real tamper must still be refused",
    )
  } finally {
    engine.close()
    safeRm(homeDir)
    safeRm(wsDir)
  }
})

// ---------------------------------------------------------------- fix 2
test("deleting ledger.sqlite is detected via the external anchor", async () => {
  const homeDir = mkTmp("ais-fix2-home-")
  const wsDir = mkTmp("ais-fix2-ws-")
  const target = path.join(wsDir, "c.ts")
  fs.writeFileSync(target, "export const c = 1;\n")

  let engine = createEngine({ homeDir })
  try {
    for (let i = 0; i < 4; i++) {
      engine.afterTool({ ...wsCtx(wsDir), toolName: "read", input: { path: target } })
    }
    const before = engine.ledger.verifyChain()
    assert.equal(before.ok, true)
    assert.ok(before.count >= 4, "expected real events before erasure")

    const anchorPath = path.join(homeDir, "anchor.json")
    assert.equal(fs.existsSync(anchorPath), true, "the anchor must be written")
  } finally {
    engine.close()
  }

  // Erase the ledger exactly as a hostile or careless agent would.
  for (const suffix of ["", "-wal", "-shm"]) {
    fs.rmSync(path.join(homeDir, `ledger.sqlite${suffix}`), { force: true })
  }

  engine = createEngine({ homeDir })
  try {
    const after = engine.ledger.verifyChain()
    assert.equal(after.ok, false, "an erased ledger must NOT verify clean")
    assert.match(String(after.reason), /erased|replaced/i)

    // Reads stay available (they are how an agent recovers), but a MUTATION
    // must be refused on the strength of the detected erasure.
    assert.throws(
      () => engine.beforeTool({ ...wsCtx(wsDir), toolName: "write", input: { path: target } }),
      (err) => err instanceof SanityGateError && err.code === GATE_CODES.TAMPERED,
      "an erased ledger must refuse mutations",
    )
  } finally {
    engine.close()
  }

  // The recovery switch must still let the process run.
  process.env.AISANITY_NO_ANCHOR = "1"
  engine = createEngine({ homeDir })
  try {
    assert.equal(engine.ledger.verifyChain().ok, true, "AISANITY_NO_ANCHOR must restore trust")
  } finally {
    delete process.env.AISANITY_NO_ANCHOR
    engine.close()
    safeRm(homeDir)
    safeRm(wsDir)
  }
})

// ---------------------------------------------------------------- fix 3
test("reading the loader and naming the lease symbols is not blocked", () => {
  const homeDir = mkTmp("ais-fix3-home-")
  const wsDir = mkTmp("ais-fix3-ws-")
  const engine = createEngine({ homeDir })
  const run = (command) => {
    try {
      engine.beforeTool({ ...wsCtx(wsDir), toolName: "bash", input: { command } })
      return { blocked: false }
    } catch (err) {
      return { blocked: true, code: err.code }
    }
  }

  try {
    const loader = path.join(os.homedir(), ".config", "opencode", "plugins", "ai-sanity.js")
    const readOnly = [
      `cat "${loader}"`,
      `Get-Content "${loader}"`,
      `Select-String -Path "src/core/ledger.mjs" -Pattern "openLedger"`,
      `grep -n setOperatorLease src/core/guards.mjs`,
      `ls "${path.dirname(loader)}"`,
    ]
    for (const cmd of readOnly) {
      assert.equal(run(cmd).blocked, false, `read-only inspection must be allowed: ${cmd}`)
    }

    const writes = [
      `echo pwn > "${loader}"`,
      `Remove-Item "${loader}" -Force`,
    ]
    for (const cmd of writes) {
      assert.equal(run(cmd).blocked, true, `writing the loader must be blocked: ${cmd}`)
    }
  } finally {
    engine.close()
    safeRm(homeDir)
    safeRm(wsDir)
  }
})

// ---------------------------------------------------------------- fix 3b
test("aisanity repair runs even when the chain is broken", async () => {
  const homeDir = mkTmp("ais-fix3b-home-")
  const out = []
  const err = []
  try {
    const code = await runCli(["repair", "--reset-anchor", "--home-dir", homeDir], {
      cwd: homeDir,
      env: { ...process.env, AISANITY_HOME: homeDir },
      stdout: { write: (s) => out.push(String(s)) },
      stderr: { write: (s) => err.push(String(s)) },
    })
    assert.equal(code, EXIT_CODES.OK, "repair must always exit 0")
    assert.match(out.join(""), /chain after repair/i)
  } finally {
    safeRm(homeDir)
  }
})
