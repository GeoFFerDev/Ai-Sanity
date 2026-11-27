import fs from "node:fs";
import path from "node:path";
import { GATE_CODES } from "./errors.mjs";
import { computeFileDigest } from "./digest.mjs";
import { checkWorkspaceHandoff, deriveAgentVitals } from "./vitals.mjs";

const ACTIVE_PULSE_WINDOW_MS = 15 * 60_000;
const GATE_SPIKE_WINDOW_MS = 2 * 60_000;
const GATE_SPIKE_THRESHOLD = 3;
const MAX_OBSERVER_ALERT_CHARS = 360;

export function translateGateIncident(gateCode, meta = {}) {
  const toolLabel = meta.toolName ? ` on '${meta.toolName}'` : "";
  const pathLabel = meta.relPath || meta.targetPath ? ` (${meta.relPath || meta.targetPath})` : "";

  switch (gateCode) {
    case GATE_CODES.PROTECTED_PATH:
      return {
        immediate: true,
        severity: "critical",
        code: "PROTECTED_PATH_ATTEMPT",
        summary: `Agent attempted to access or mutate a protected Ai-Sanity ledger or host hook path${toolLabel}${pathLabel}.`,
        action:
          "Inspect the agent's last command; if you intentionally want to edit host hook files, run 'aisanity operator unlock --minutes 5' in a separate human terminal.",
      };
    case GATE_CODES.TAMPERED:
      return {
        immediate: true,
        severity: "critical",
        code: "TAMPER_DETECTED",
        summary: "Ledger HMAC chain or external erasure anchor failed integrity verification.",
        action:
          "Run 'aisanity doctor' to inspect; run 'aisanity repair --reset-anchor' (or 'aisanity operator reset-ledger' in a human terminal) to restore operation.",
      };
    case GATE_CODES.SANITY_BREAKER:
      return {
        immediate: true,
        severity: "critical",
        code: "BREAKER_TRIP",
        summary: `Sanity circuit-breaker tripped (S=${meta.score ?? "<70"}) — mutating calls paused to prevent hallucinated edits.`,
        action:
          "Run 'aisanity heal' to re-sync stale file observations, then run 'aisanity verify -- <test-cmd>' to restore Sanity to 100.",
      };
    case GATE_CODES.REPEAT_CALL_BLOCK:
      return {
        immediate: true,
        severity: "warn",
        code: "REPEAT_LOOP_CAUGHT",
        summary: `Agent repeated an identical non-progressing tool call 3 times${toolLabel}.`,
        action:
          "Stop retrying the same call; read stderr/file state or run 'aisanity brief' before choosing a different step.",
      };
    case GATE_CODES.STALE_READ:
      return {
        immediate: false,
        severity: "info",
        code: "STALE_READ_CAUGHT",
        summary: `Blocked edit to '${meta.relPath ?? "file"}' because disk contents changed since last read.`,
        action: "Re-read the file (or run 'aisanity heal') before editing.",
      };
    case GATE_CODES.UNREAD_WRITE:
      return {
        immediate: false,
        severity: "info",
        code: "UNREAD_WRITE_CAUGHT",
        summary: `Blocked overwrite/edit of existing file '${meta.relPath ?? "file"}' before reading it.`,
        action: "Read the existing file first so edits are grounded in real bytes.",
      };
    default:
      return {
        immediate: false,
        severity: "info",
        code: String(gateCode || "GATE_BLOCK"),
        summary: `Pre-tool gate '${gateCode}' blocked an unsafe call${toolLabel}${pathLabel}.`,
        action: "Follow the gate message instructions or check 'aisanity watch --once'.",
      };
  }
}

export function computeWatchSnapshot(ledger, ctx = {}) {
  const nowMs = Number(ctx.nowMs ?? Date.now());
  const cwd = ctx.workspaceCwd ?? ctx.cwd ?? process.cwd();
  const ws = ledger.resolveWorkspace(cwd);
  const workspaceId = ws.workspaceId;
  const workspaceCanon = ws.canonicalRealpath;
  const sessionId = String(ctx.sessionId ?? "default");
  const agentId = String(ctx.agentId ?? "main");

  const heartbeats = ledger.listHeartbeats(workspaceId);
  let totalCallsGuarded = 0;
  let totalBlocks = 0;
  let totalFaults = 0;
  let latestPulseAt = 0;
  let latestHost = null;

  for (const hb of heartbeats) {
    totalCallsGuarded += Number(hb.calls_guarded) || 0;
    totalBlocks += Number(hb.blocks_count) || 0;
    totalFaults += Number(hb.faults_count) || 0;
    const pulse = Number(hb.last_pulse_at) || 0;
    if (pulse > latestPulseAt) {
      latestPulseAt = pulse;
      latestHost = String(hb.host);
    }
  }

  let livenessState = "NEVER_SEEN";
  let livenessMessage =
    "No hook calls observed in this workspace yet. Run 'aisanity doctor' or 'aisanity init --opencode' to verify host wiring.";
  const silenceMs = latestPulseAt > 0 ? Math.max(0, nowMs - latestPulseAt) : null;

  if (totalCallsGuarded > 0 || totalBlocks > 0 || latestPulseAt > 0) {
    if (silenceMs !== null && silenceMs <= ACTIVE_PULSE_WINDOW_MS) {
      livenessState = "ACTIVE";
      livenessMessage = `Hooks actively guarding calls on '${latestHost ?? "unknown"}' (last pulse ${Math.round(silenceMs / 1000)}s ago, ${totalCallsGuarded} call(s) guarded, ${totalBlocks} block(s), ${totalFaults} fault(s)).`;
    } else {
      livenessState = "IDLE";
      livenessMessage = `No hook pulse for ${Math.round((silenceMs ?? 0) / 60_000)}m (last host '${latestHost ?? "unknown"}', ${totalCallsGuarded} call(s) guarded).`;
    }
  }

  const chain = (() => {
    try {
      return ledger.verifyChain();
    } catch (err) {
      return { ok: false, reason: `verifyChain error: ${String(err?.message ?? err)}` };
    }
  })();

  // Pre-scan workspace_files BEFORE deriveAgentVitals updates the stat-first file cache
  const preBypassed = new Set();
  if (livenessState === "IDLE" || livenessState === "NEVER_SEEN") {
    const cachedRows = ledger.listWorkspaceFiles(workspaceId);
    for (const row of cachedRows.slice(0, 30)) {
      const abs = path.join(workspaceCanon, String(row.rel_path));
      if (!fs.existsSync(abs)) {
        preBypassed.add(String(row.rel_path));
        continue;
      }
      const live = computeFileDigest(abs);
      if (live.digest !== String(row.digest)) {
        preBypassed.add(String(row.rel_path));
      }
    }
  }

  const vitals = deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId });
  if (livenessState === "IDLE" || livenessState === "NEVER_SEEN") {
    for (const rel of vitals.staleFiles) {
      preBypassed.add(String(rel));
    }
  }
  const handoff = checkWorkspaceHandoff(ledger, workspaceId);
  const anomalies = [];

  if (!chain.ok) {
    anomalies.push({
      severity: "critical",
      code: "TAMPER_DETECTED",
      summary: `Ledger chain integrity check failed: ${chain.reason ?? "unknown"}.`,
      action: "Run 'aisanity repair --reset-anchor' or 'aisanity doctor' to inspect and restore.",
    });
  }

  if (totalFaults > 0) {
    anomalies.push({
      severity: "warn",
      code: "INTERNAL_FAULT_HISTORY",
      summary: `${totalFaults} internal guard fault(s) occurred and failed open.`,
      action: "Run 'aisanity incidents' and 'aisanity selftest' to verify guard health.",
    });
  }

  if (vitals.score < 70) {
    anomalies.push({
      severity: "critical",
      code: "SANITY_CRITICAL",
      summary: `Agent '${sessionId}/${agentId}' is in CRITICAL state (S=${vitals.score}/100, x=${vitals.x}, c=${vitals.c}, u=${vitals.u}).`,
      action: "Run 'aisanity heal' and 'aisanity verify -- <test-cmd>' to recover S to 100.",
    });
  } else if (vitals.score < 85) {
    anomalies.push({
      severity: "warn",
      code: "SANITY_STRAINED",
      summary: `Agent '${sessionId}/${agentId}' is STRAINED (S=${vitals.score}/100, x=${vitals.x}, c=${vitals.c}, u=${vitals.u}).`,
      action:
        vitals.x > 0
          ? "Re-read drifted files or run 'aisanity heal'."
          : "Run your test suite via 'aisanity verify -- <test-cmd>'.",
    });
  }

  if (!handoff.ok) {
    const subMut = handoff.unverifiedMutations.filter(
      (m) => m.agentId !== "main" && m.agentId !== "build",
    );
    anomalies.push({
      severity: subMut.length > 0 ? "warn" : "info",
      code: "UNVERIFIED_HANDOFF",
      summary: `${handoff.unverifiedMutations.length} workspace file mutation(s) have not been verified by a passing test run${subMut.length > 0 ? ` (${subMut.length} from subagents)` : ""}.`,
      action: "Run 'aisanity verify -- <test-cmd>' before trusting or merging changes.",
    });
  }

  // Silent bypass detection: observed/tracked files changed on disk while hooks were idle or never seen
  if ((livenessState === "IDLE" || livenessState === "NEVER_SEEN") && preBypassed.size > 0) {
    const bypassed = Array.from(preBypassed);
    anomalies.push({
      severity: "warn",
      code: "SILENT_BYPASS",
      summary: `${bypassed.length} tracked file(s) changed on disk while hooks were ${livenessState.toLowerCase()} (${bypassed.slice(0, 3).join(", ")}).`,
      action:
        "Edits happened outside active Ai-Sanity hooks (manual edit, formatter, or unhooked tool). Run 'aisanity heal' so agents re-sync to disk.",
    });
  }

  const agents = ledger.listAgentSessions(workspaceId).map((row) => {
    const av = deriveAgentVitals(ledger, {
      workspaceId,
      workspaceCanon,
      sessionId: String(row.session_id),
      agentId: String(row.agent_id),
    });
    return {
      sessionId: String(row.session_id),
      agentId: String(row.agent_id),
      host: String(row.host),
      score: av.score,
      band: av.band,
      x: av.x,
      c: av.c,
      u: av.u,
      loadBand: av.loadBand,
      lastSeenAt: Number(row.last_seen_at),
    };
  });

  const recentIncidents = ledger.listIncidents({ workspaceId, limit: 10 });

  return {
    checkedAt: new Date(nowMs).toISOString(),
    workspaceId,
    workspacePath: workspaceCanon,
    healthy: chain.ok && vitals.score >= 85 && totalFaults === 0,
    liveness: {
      state: livenessState,
      latestHost,
      latestPulseAt: latestPulseAt || null,
      silenceMs,
      totalCallsGuarded,
      totalBlocks,
      totalFaults,
      message: livenessMessage,
    },
    chain,
    vitals,
    anomalies,
    agents,
    recentIncidents,
  };
}

export function checkGateSpikeAndRecord(ledger, { workspaceId, sessionId, agentId, host, code, toolName, relPath, detail, meta = {} }) {
  const translated = translateGateIncident(code, { toolName, relPath, detail, ...meta });
  if (translated.immediate) {
    return ledger.recordIncident({
      workspaceId,
      sessionId,
      agentId,
      host,
      severity: translated.severity,
      code: translated.code,
      summary: translated.summary,
      action: translated.action,
      detail: { gateCode: code, toolName, relPath, ...meta },
    });
  }

  // For routine call-level blocks (UNREAD_WRITE / STALE_READ / FILE_MISSING), escalate to a
  // warn incident if >= 3 gate_block events happen within 2 minutes for this agent.
  const now = Date.now();
  const recentBlocks = ledger
    .listSessionEvents(workspaceId, sessionId, agentId)
    .filter((ev) => ev.kind === "gate_block" && now - Number(ev.ts) <= GATE_SPIKE_WINDOW_MS);

  if (recentBlocks.length >= GATE_SPIKE_THRESHOLD) {
    const existingRecent = ledger
      .listIncidents({ workspaceId, sessionId, limit: 5 })
      .some((inc) => inc.code === "GATE_SPIKE" && now - Number(inc.ts) <= GATE_SPIKE_WINDOW_MS);
    if (!existingRecent) {
      return ledger.recordIncident({
        workspaceId,
        sessionId,
        agentId,
        host,
        severity: "warn",
        code: "GATE_SPIKE",
        summary: `Agent '${agentId}' hit ${recentBlocks.length} pre-tool blocks in the last 2 minutes (latest: ${code}${relPath ? ` on ${relPath}` : ""}).`,
        action: "Run 'aisanity heal' and 'aisanity brief' to re-synchronize the agent with current disk files.",
        detail: { recentBlockCount: recentBlocks.length, latestGate: code, relPath },
      });
    }
  }
  return null;
}

export function formatObserverAlertBlock(incident) {
  if (!incident) return null;
  const openTag = "<aisanity-observer-alert>";
  const closeTag = "</aisanity-observer-alert>";
  const sev = String(incident.severity || "warn").toUpperCase();
  let inner = `[OBSERVER:${sev}:${incident.code}] ${incident.summary} Fix: ${incident.action}`;
  const maxInner = MAX_OBSERVER_ALERT_CHARS - openTag.length - closeTag.length;
  if (inner.length > maxInner) {
    inner = `${inner.slice(0, maxInner - 3)}...`;
  }
  return `${openTag}${inner}${closeTag}`;
}

export function formatWatchHumanReport(snap) {
  const lines = [
    `=== Ai-Sanity Watchtower (${snap.checkedAt}) ===`,
    `Workspace : ${snap.workspacePath}`,
    `Liveness  : [${snap.liveness.state}] ${snap.liveness.message}`,
    `Chain     : ${snap.chain.ok ? `OK (${snap.chain.count} verified events)` : `BROKEN (${snap.chain.reason})`}`,
    `Primary   : S=${snap.vitals.score}/100 (${snap.vitals.band}) | x=${snap.vitals.x} c=${snap.vitals.c} u=${snap.vitals.u} | load=${snap.vitals.loadBand}`,
  ];

  if (snap.agents.length > 0) {
    lines.push("", "Active Agents / Subagents:");
    for (const a of snap.agents.slice(0, 8)) {
      lines.push(
        `  - ${a.sessionId}/${a.agentId} [${a.host}]: S=${a.score} (${a.band}) x=${a.x} c=${a.c} u=${a.u} load=${a.loadBand}`,
      );
    }
  }

  if (snap.anomalies.length > 0) {
    lines.push("", "Active Warnings / Unusual Conditions:");
    for (const anom of snap.anomalies) {
      lines.push(`  [${anom.severity.toUpperCase()}] ${anom.code}: ${anom.summary}`);
      lines.push(`    -> What to do: ${anom.action}`);
    }
  } else {
    lines.push("", "Active Warnings: None — all monitored vitals and integrity checks look healthy.");
  }

  if (snap.recentIncidents.length > 0) {
    lines.push("", "Recent Observer Incidents:");
    for (const inc of snap.recentIncidents.slice(0, 5)) {
      const stamp = new Date(inc.ts).toISOString().slice(11, 19);
      lines.push(`  ${stamp} [${inc.severity.toUpperCase()}] ${inc.code} (${inc.agentId}): ${inc.summary}`);
      lines.push(`    -> Remedy: ${inc.action}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export function buildObserverAgentMarkdown() {
  return [
    "---",
    "description: Always-ready read-only Ai-Sanity Watchtower diagnostician. Inspects hook liveness, multi-hour sanity vitals, anomalies, and incident logs to explain what happened and the exact fix without mutating any files.",
    "mode: subagent",
    'color: "#10b981"',
    "permissions:",
    '  - action: "*"',
    '    resource: "*"',
    "    effect: allow",
    "  - action: edit",
    '    resource: "*"',
    "    effect: deny",
    "  - action: write",
    '    resource: "*"',
    "    effect: deny",
    "  - action: subagent",
    '    resource: "*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*remove-item*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*rm -*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*set-content*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*out-file*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*git commit*"',
    "    effect: deny",
    '  - action: shell',
    '    resource: "*git push*"',
    "    effect: deny",
    "---",
    "",
    "# Ai-Sanity Observer (`@aisanity-observer`)",
    "",
    "You are the read-only health & incident diagnostician for `aisanity`.",
    "",
    "## Diagnostic Protocol (Run Real Commands First — Never Guess)",
    "",
    "1. Run `aisanity watch --once --json` to inspect live hook proof-of-life (`ACTIVE` vs `IDLE` vs `NEVER_SEEN`), HMAC chain integrity, per-agent Sanity scores `(S, x, c, u)`, silent-bypass checks, and active anomalies.",
    "2. Run `aisanity doctor --json` to verify plugin installation, `secret.key`, and self-test assertions.",
    "3. If recent unusual behavior occurred, run `aisanity incidents --json` and `aisanity brief --json`.",
    "",
    "## Response Format",
    "",
    "- **Tool Liveness:** State clearly whether `aisanity` hooks are actively firing, when the last pulse occurred, and how many calls were guarded.",
    "- **Agent & Subagent Sanity:** Report exact `S/100` scores, bands (`HEALTHY` / `STRAINED` / `CRITICAL`), and context `load`.",
    "- **What Happened (if anything unusual):** Explain every anomaly or incident in plain language backed by the JSON evidence.",
    "- **Exact Next Action:** Provide the exact `aisanity` or verification command the user or main agent should run (or confirm no action is needed).",
    "",
  ].join("\n");
}
