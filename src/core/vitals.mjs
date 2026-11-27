import path from "node:path";
import { canonicalizePath, computeFileDigest, loadIgnoreMatcher } from "./digest.mjs";

const LOAD_LOW_MAX_BYTES = 204_800; // 200 KB
const LOAD_MOD_MAX_BYTES = 614_400; // 600 KB
const RACY_STAT_WINDOW_MS = 50;

export function computeRealityPenalty(x) {
  const n = Math.max(0, Number(x) || 0);
  if (n === 0) return 0;
  return 40 * (1 - Math.exp(-n / 3));
}

export function computeThrashPenalty(c) {
  const n = Math.max(0, Number(c) || 0);
  if (n === 0) return 0;
  return (40 * n) / (1 + n);
}

export function computeUnverifiedPenalty(u) {
  const n = Math.max(0, Number(u) || 0);
  if (n === 0) return 0;
  return 20 * (1 - Math.exp(-n / 4));
}

export function classifySanityBand(score) {
  const s = Number(score);
  if (s >= 85) return "HEALTHY";
  if (s >= 70) return "STRAINED";
  return "CRITICAL";
}

export function classifyLoadBand(bytes) {
  const b = Math.max(0, Number(bytes) || 0);
  if (b < LOAD_LOW_MAX_BYTES) return "low";
  if (b <= LOAD_MOD_MAX_BYTES) return "mod";
  return "high";
}

function lookupWorkspaceCanon(ledger, workspaceId) {
  try {
    const row = ledger.db
      .prepare("SELECT canonical_realpath FROM workspaces WHERE workspace_id = ?")
      .get(String(workspaceId));
    return row?.canonical_realpath ? String(row.canonical_realpath) : null;
  } catch {
    return null;
  }
}

export function deriveAgentVitals(ledger, { workspaceId, workspaceCanon, sessionId, agentId }) {
  const wsId = String(workspaceId);
  const sesId = String(sessionId);
  const agId = String(agentId);
  const canon = workspaceCanon
    ? canonicalizePath(workspaceCanon)
    : lookupWorkspaceCanon(ledger, wsId);

  const isIgnored = canon ? loadIgnoreMatcher(canon) : () => false;
  const obsRows = ledger.listObservations(wsId, sesId, agId);
  const staleFiles = [];
  const nowMs = Date.now();

  for (const row of obsRows) {
    const relPath = String(row.rel_path);
    if (isIgnored(relPath)) continue;

    if (!canon) {
      staleFiles.push(relPath);
      continue;
    }

    const absPath = path.join(canon, relPath);
    const cached = ledger.getCachedFile(wsId, relPath);
    const safeCached =
      cached && Math.abs(nowMs - Number(cached.updated_at)) > RACY_STAT_WINDOW_MS ? cached : null;
    const disk = computeFileDigest(absPath, safeCached);

    if (!disk.fromCache) {
      try {
        ledger.upsertCachedFile(wsId, relPath, disk);
      } catch {
        // Best-effort stat cache refresh.
      }
    }

    if (!disk.exists || disk.digest !== row.obs_digest) {
      staleFiles.push(relPath);
    }
  }

  const sessionEvents = ledger.listSessionEvents(wsId, sesId, agId);
  let c = 0;
  let prevCallSig = null;

  for (const ev of sessionEvents) {
    const kind = ev.kind;
    if (
      kind === "gate_block" ||
      kind === "heal_sync" ||
      kind === "session_start" ||
      kind === "compaction_inject" ||
      kind === "internal_fault"
    ) {
      continue;
    }

    let payload = {};
    try {
      payload = JSON.parse(ev.payload_json || "{}");
    } catch {
      payload = {};
    }

    const sig =
      payload.callSig ??
      (ev.tool_name || ev.rel_path ? `${kind}:${ev.tool_name ?? ""}:${ev.rel_path ?? ""}` : null);

    if (kind === "tool_error" || kind === "verify_fail") {
      c += 1;
    } else if (kind === "write_obs" || kind === "verify_pass") {
      c = 0;
    } else if (kind === "read_obs" || kind === "tool_ok") {
      if (sig === null || sig !== prevCallSig) {
        c = Math.max(0, c - 1);
      }
    }

    prevCallSig = sig;
  }

  const workspaceEvents = ledger.listWorkspaceEvents(wsId);
  let latestVerifySeq = 0;
  let loadBytes = 0;

  for (const ev of workspaceEvents) {
    const seq = Number(ev.seq);
    if (ev.kind === "verify_pass" && seq > latestVerifySeq) {
      latestVerifySeq = seq;
    }
    if (ev.session_id === sesId) {
      if (ev.kind === "compaction_inject") {
        loadBytes = 0;
      } else {
        loadBytes += Math.max(0, Number(ev.byte_estimate) || 0);
      }
    }
  }

  const unverifiedSet = new Set();
  for (const ev of sessionEvents) {
    if (ev.kind === "write_obs" && Number(ev.seq) > latestVerifySeq && ev.rel_path) {
      unverifiedSet.add(String(ev.rel_path));
    }
  }
  const unverifiedFiles = Array.from(unverifiedSet);

  const x = staleFiles.length;
  const u = unverifiedFiles.length;
  const dReality = computeRealityPenalty(x);
  const dThrash = computeThrashPenalty(c);
  const dUnverified = computeUnverifiedPenalty(u);
  const rawScore = Math.round(100 - (dReality + dThrash + dUnverified));
  const score = Math.max(0, Math.min(100, rawScore));
  const band = classifySanityBand(score);
  const loadBand = classifyLoadBand(loadBytes);

  return {
    score,
    band,
    x,
    c,
    u,
    dReality,
    dThrash,
    dUnverified,
    staleFiles,
    unverifiedFiles,
    loadBytes,
    loadBand,
  };
}

export function checkWorkspaceHandoff(ledger, workspaceId) {
  const events = ledger.listWorkspaceEvents(String(workspaceId));
  let latestVerifySeq = 0;
  for (const ev of events) {
    const seq = Number(ev.seq);
    if (ev.kind === "verify_pass" && seq > latestVerifySeq) {
      latestVerifySeq = seq;
    }
  }

  const byTuple = new Map();
  for (const ev of events) {
    const seq = Number(ev.seq);
    if (seq <= latestVerifySeq) continue;
    if (ev.kind !== "write_obs" || !ev.rel_path) continue;
    const relPath = String(ev.rel_path);
    const sessionId = String(ev.session_id);
    const agentId = String(ev.agent_id);
    byTuple.set(`${relPath}\0${sessionId}\0${agentId}`, {
      relPath,
      sessionId,
      agentId,
      seq,
    });
  }

  const unverifiedMutations = Array.from(byTuple.values()).sort((a, b) => a.seq - b.seq);
  return {
    ok: unverifiedMutations.length === 0,
    latestVerifySeq,
    unverifiedMutations,
  };
}
