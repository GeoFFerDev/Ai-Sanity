import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { canonicalizePath } from "./digest.mjs";

const GENESIS_PREV_HMAC = "0".repeat(64);

const SCHEMA_SQL = `
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS workspaces (
  workspace_id TEXT PRIMARY KEY,
  canonical_realpath TEXT NOT NULL UNIQUE,
  volume_dev TEXT NOT NULL,
  root_ino TEXT NOT NULL,
  git_root_commit TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_files (
  workspace_id TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime_ns TEXT NOT NULL,
  digest TEXT NOT NULL,
  line_count INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, rel_path)
);

CREATE TABLE IF NOT EXISTS agent_sessions (
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  parent_session_id TEXT,
  parent_agent_id TEXT,
  host TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id, agent_id)
);

CREATE TABLE IF NOT EXISTS agent_observations (
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  obs_size INTEGER NOT NULL,
  obs_mtime_ns TEXT NOT NULL,
  obs_digest TEXT NOT NULL,
  obs_lines INTEGER NOT NULL,
  obs_seq INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id, agent_id, rel_path)
);

CREATE TABLE IF NOT EXISTS pins (
  pin_id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('url', 'rule', 'fact')),
  content TEXT NOT NULL,
  created_by TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE (workspace_id, kind, content)
);

CREATE TABLE IF NOT EXISTS operator_leases (
  lease_id INTEGER PRIMARY KEY CHECK (lease_id = 1),
  unlocked_until_ms INTEGER NOT NULL,
  reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN (
    'session_start',
    'read_obs',
    'write_obs',
    'tool_ok',
    'tool_error',
    'verify_pass',
    'verify_fail',
    'gate_block',
    'heal_sync',
    'compaction_inject',
    'internal_fault'
  )),
  tool_name TEXT,
  rel_path TEXT,
  byte_estimate INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  prev_hmac TEXT NOT NULL,
  hmac TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session_agent
  ON events (workspace_id, session_id, agent_id, seq);

CREATE TABLE IF NOT EXISTS observer_heartbeats (
  workspace_id TEXT NOT NULL,
  host TEXT NOT NULL,
  first_pulse_at INTEGER NOT NULL,
  last_pulse_at INTEGER NOT NULL,
  calls_guarded INTEGER NOT NULL DEFAULT 0,
  blocks_count INTEGER NOT NULL DEFAULT 0,
  faults_count INTEGER NOT NULL DEFAULT 0,
  last_tool TEXT,
  last_session_id TEXT,
  last_agent_id TEXT,
  PRIMARY KEY (workspace_id, host)
);

CREATE TABLE IF NOT EXISTS observer_incidents (
  incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  host TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'critical')),
  code TEXT NOT NULL,
  summary TEXT NOT NULL,
  action TEXT NOT NULL,
  surfaced INTEGER NOT NULL DEFAULT 0,
  detail_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_observer_incidents_ws
  ON observer_incidents (workspace_id, incident_id DESC);
`;

/**
 * The out-of-database high-water mark. Deleting ledger.sqlite recreates an empty
 * chain that validates from GENESIS, so this file is the only witness to
 * whole-file erasure. Every read/write is best-effort: a missing or unreadable
 * anchor must degrade to "unanchored", never to "refuse every tool call".
 */
function readAnchor(anchorPath) {
  try {
    const raw = JSON.parse(fs.readFileSync(anchorPath, "utf8").replace(/^\uFEFF/, ""));
    if (!raw || typeof raw !== "object") return null;
    return { count: Number(raw.count) || 0, firstHmac: raw.firstHmac ? String(raw.firstHmac) : null };
  } catch {
    return null;
  }
}

function writeAnchor(anchorPath, { count, firstHmac }) {
  try {
    const tmp = `${anchorPath}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify({ count, firstHmac }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, anchorPath);
  } catch {
    // A failed anchor write must never block a tool call.
  }
}

function loadOrCreateSecretKey(nativeHome) {
  const keyPath = path.join(nativeHome, "secret.key");
  try {
    const existing = fs.readFileSync(keyPath);
    if (existing.length >= 32) {
      return existing;
    }
  } catch (err) {
    if (err && err.code !== "ENOENT") throw err;
  }

  const generated = crypto.randomBytes(32);
  try {
    fs.writeFileSync(keyPath, generated, { mode: 0o600, flag: "wx" });
    return generated;
  } catch (err) {
    if (err && err.code !== "EEXIST") throw err;
    const reread = fs.readFileSync(keyPath);
    if (reread.length >= 32) {
      return reread;
    }
  }

  const tmpPath = path.join(
    nativeHome,
    `secret.key.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`,
  );
  try {
    fs.writeFileSync(tmpPath, generated, { mode: 0o600 });
    fs.renameSync(tmpPath, keyPath);
    return generated;
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup errors.
    }
    try {
      const afterRace = fs.readFileSync(keyPath);
      if (afterRace.length >= 32) {
        return afterRace;
      }
    } catch {
      // Fall through to rethrow original error.
    }
    throw err;
  }
}

function readGitRootCommit(workspaceCanon) {
  const dotGit = path.join(workspaceCanon, ".git");
  let gitDir;
  try {
    const st = fs.statSync(dotGit);
    if (st.isDirectory()) {
      gitDir = dotGit;
    } else if (st.isFile()) {
      const content = fs.readFileSync(dotGit, "utf8");
      const match = content.match(/^gitdir:\s*(.+)$/m);
      if (!match) return null;
      gitDir = path.resolve(workspaceCanon, match[1].trim());
    } else {
      return null;
    }
  } catch {
    return null;
  }

  let commonDir = gitDir;
  try {
    const commonRaw = fs.readFileSync(path.join(gitDir, "commondir"), "utf8").trim();
    if (commonRaw) {
      commonDir = path.resolve(gitDir, commonRaw);
    }
  } catch {
    // Standard .git directory without separate commondir.
  }

  for (const logCandidate of [path.join(commonDir, "logs", "HEAD"), path.join(gitDir, "logs", "HEAD")]) {
    try {
      const logRaw = fs.readFileSync(logCandidate, "utf8");
      const rootMatch = logRaw.match(/^0{40}\s+([0-9a-f]{40})\b/im);
      if (rootMatch) return rootMatch[1].toLowerCase();
    } catch {
      // Fall back to HEAD / refs.
    }
  }

  try {
    const headRaw = fs.readFileSync(path.join(gitDir, "HEAD"), "utf8").trim();
    if (/^[0-9a-f]{40}$/i.test(headRaw)) {
      return headRaw.toLowerCase();
    }
    const refMatch = headRaw.match(/^ref:\s*(.+)$/);
    if (!refMatch) return null;
    const refName = refMatch[1].trim();

    for (const refPath of [path.join(gitDir, refName), path.join(commonDir, refName)]) {
      try {
        const sha = fs.readFileSync(refPath, "utf8").trim();
        if (/^[0-9a-f]{40}$/i.test(sha)) return sha.toLowerCase();
      } catch {
        // Check packed-refs next.
      }
    }

    try {
      const packed = fs.readFileSync(path.join(commonDir, "packed-refs"), "utf8");
      for (const line of packed.split(/\r?\n/)) {
        if (!line || line.startsWith("#") || line.startsWith("^")) continue;
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 2 && parts[1] === refName && /^[0-9a-f]{40}$/i.test(parts[0])) {
          return parts[0].toLowerCase();
        }
      }
    } catch {
      // No packed-refs.
    }
  } catch {
    return null;
  }

  return null;
}

function computeEventHmac(secretKey, row) {
  const canonicalFrame = JSON.stringify([
    Number(row.seq),
    Number(row.ts),
    String(row.workspace_id),
    String(row.session_id),
    String(row.agent_id),
    String(row.kind),
    row.tool_name ?? null,
    row.rel_path ?? null,
    Number(row.byte_estimate),
    String(row.payload_json),
    String(row.prev_hmac),
  ]);
  return crypto.createHmac("sha256", secretKey).update(canonicalFrame).digest("hex");
}

function safeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== 64 || b.length !== 64) {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function openLedger({ homeDir } = {}) {
  const rawHome = homeDir ?? process.env.AISANITY_HOME ?? path.join(os.homedir(), ".ai-sanity");
  const nativeHome = path.resolve(String(rawHome));
  fs.mkdirSync(nativeHome, { recursive: true, mode: 0o700 });
  const canonHome = canonicalizePath(nativeHome);

  const secretKey = loadOrCreateSecretKey(nativeHome);
  const dbPath = path.join(nativeHome, "ledger.sqlite");
  const anchorPath = path.join(nativeHome, "anchor.json");
  // AISANITY_NO_ANCHOR=1 is the recovery switch: if the anchor itself ever
  // refuses work, the operator can start the process without it instead of
  // having to delete files by hand.
  const theAnchor = process.env.AISANITY_NO_ANCHOR !== "1";
  const db = new DatabaseSync(dbPath);
  db.exec(SCHEMA_SQL);

  let closed = false;

  const stmtWsByCanon = db.prepare("SELECT * FROM workspaces WHERE canonical_realpath = ?");
  const stmtWsByInode = db.prepare(
    "SELECT * FROM workspaces WHERE volume_dev = ? AND root_ino = ? ORDER BY updated_at DESC",
  );
  const stmtWsByGit = db.prepare(
    "SELECT * FROM workspaces WHERE git_root_commit = ? ORDER BY updated_at DESC",
  );
  const stmtUpdateWs = db.prepare(`
    UPDATE workspaces
       SET canonical_realpath = ?,
           volume_dev = ?,
           root_ino = ?,
           git_root_commit = COALESCE(?, git_root_commit),
           updated_at = ?
     WHERE workspace_id = ?
  `);
  const stmtInsertWs = db.prepare(`
    INSERT INTO workspaces (
      workspace_id, canonical_realpath, volume_dev, root_ino, git_root_commit, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  const stmtEnsureSession = db.prepare(`
    INSERT INTO agent_sessions (
      workspace_id, session_id, agent_id, parent_session_id, parent_agent_id, host, created_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (workspace_id, session_id, agent_id) DO UPDATE SET
      parent_session_id = COALESCE(excluded.parent_session_id, agent_sessions.parent_session_id),
      parent_agent_id = COALESCE(excluded.parent_agent_id, agent_sessions.parent_agent_id),
      host = excluded.host,
      last_seen_at = excluded.last_seen_at
  `);
  const stmtListSessionsWs = db.prepare(
    "SELECT * FROM agent_sessions WHERE workspace_id = ? ORDER BY last_seen_at DESC",
  );
  const stmtListSessionsBySession = db.prepare(
    "SELECT * FROM agent_sessions WHERE workspace_id = ? AND (session_id = ? OR parent_session_id = ?) ORDER BY created_at ASC",
  );

  const stmtGetCachedFile = db.prepare(
    "SELECT * FROM workspace_files WHERE workspace_id = ? AND rel_path = ?",
  );
  const stmtUpsertCachedFile = db.prepare(`
    INSERT INTO workspace_files (
      workspace_id, rel_path, size, mtime_ns, digest, line_count, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (workspace_id, rel_path) DO UPDATE SET
      size = excluded.size,
      mtime_ns = excluded.mtime_ns,
      digest = excluded.digest,
      line_count = excluded.line_count,
      updated_at = excluded.updated_at
  `);
  const stmtDeleteCachedFile = db.prepare(
    "DELETE FROM workspace_files WHERE workspace_id = ? AND rel_path = ?",
  );

  const stmtGetObs = db.prepare(
    "SELECT * FROM agent_observations WHERE workspace_id = ? AND session_id = ? AND agent_id = ? AND rel_path = ?",
  );
  const stmtUpsertObs = db.prepare(`
    INSERT INTO agent_observations (
      workspace_id, session_id, agent_id, rel_path, obs_size, obs_mtime_ns, obs_digest, obs_lines, obs_seq, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (workspace_id, session_id, agent_id, rel_path) DO UPDATE SET
      obs_size = excluded.obs_size,
      obs_mtime_ns = excluded.obs_mtime_ns,
      obs_digest = excluded.obs_digest,
      obs_lines = excluded.obs_lines,
      obs_seq = excluded.obs_seq,
      updated_at = excluded.updated_at
  `);
  const stmtListObs = db.prepare(
    "SELECT * FROM agent_observations WHERE workspace_id = ? AND session_id = ? AND agent_id = ? ORDER BY rel_path ASC",
  );
  const stmtDeleteObs = db.prepare(
    "DELETE FROM agent_observations WHERE workspace_id = ? AND session_id = ? AND agent_id = ? AND rel_path = ?",
  );

  const stmtLastEvent = db.prepare("SELECT seq, hmac FROM events ORDER BY seq DESC LIMIT 1");
  const stmtEventSeqMeta = db.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'events'");
  const stmtFirstEvent = db.prepare("SELECT seq, hmac FROM events ORDER BY seq ASC LIMIT 1");
  const stmtInsertEvent = db.prepare(`
    INSERT INTO events (
      seq, ts, workspace_id, session_id, agent_id, kind, tool_name, rel_path, byte_estimate, payload_json, prev_hmac, hmac
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtListSessionEvents = db.prepare(
    "SELECT * FROM events WHERE workspace_id = ? AND session_id = ? AND agent_id = ? ORDER BY seq ASC",
  );
  const stmtListWorkspaceEvents = db.prepare(
    "SELECT * FROM events WHERE workspace_id = ? ORDER BY seq ASC",
  );
  const stmtAllEvents = db.prepare("SELECT * FROM events ORDER BY seq ASC");

  const stmtFindPin = db.prepare(
    "SELECT * FROM pins WHERE workspace_id IS ? AND kind = ? AND content = ? LIMIT 1",
  );
  const stmtReactivatePin = db.prepare(
    "UPDATE pins SET active = 1, created_by = ? WHERE pin_id = ?",
  );
  const stmtInsertPin = db.prepare(`
    INSERT INTO pins (workspace_id, kind, content, created_by, active, created_at)
    VALUES (?, ?, ?, ?, 1, ?)
  `);
  const stmtGetPinById = db.prepare("SELECT * FROM pins WHERE pin_id = ?");
  const stmtListPinsForWs = db.prepare(
    "SELECT * FROM pins WHERE active = 1 AND (workspace_id IS NULL OR workspace_id = ?) ORDER BY pin_id ASC",
  );
  const stmtListGlobalPins = db.prepare(
    "SELECT * FROM pins WHERE active = 1 AND workspace_id IS NULL ORDER BY pin_id ASC",
  );
  const stmtRemovePin = db.prepare("UPDATE pins SET active = 0 WHERE pin_id = ?");
  const stmtLatestVerifySeq = db.prepare(
    "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM events WHERE workspace_id = ? AND kind = 'verify_pass'",
  );
  const stmtVerifiedHotspots = db.prepare(`
    SELECT e.rel_path, MAX(e.seq) AS last_seq
      FROM events e
      JOIN workspace_files wf
        ON wf.workspace_id = e.workspace_id AND wf.rel_path = e.rel_path
     WHERE e.workspace_id = ?
       AND e.kind = 'write_obs'
       AND e.seq <= ?
       AND e.rel_path IS NOT NULL
     GROUP BY e.rel_path
     ORDER BY last_seq DESC, e.rel_path ASC
     LIMIT ?
  `);
  const stmtListWorkspaceFiles = db.prepare(
    "SELECT rel_path, size, line_count, digest, updated_at FROM workspace_files WHERE workspace_id = ? ORDER BY updated_at DESC, rel_path ASC",
  );
  const stmtRecordHeartbeat = db.prepare(`
    INSERT INTO observer_heartbeats (
      workspace_id, host, first_pulse_at, last_pulse_at, calls_guarded, blocks_count, faults_count, last_tool, last_session_id, last_agent_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (workspace_id, host) DO UPDATE SET
      last_pulse_at = excluded.last_pulse_at,
      calls_guarded = observer_heartbeats.calls_guarded + excluded.calls_guarded,
      blocks_count = observer_heartbeats.blocks_count + excluded.blocks_count,
      faults_count = observer_heartbeats.faults_count + excluded.faults_count,
      last_tool = COALESCE(excluded.last_tool, observer_heartbeats.last_tool),
      last_session_id = COALESCE(excluded.last_session_id, observer_heartbeats.last_session_id),
      last_agent_id = COALESCE(excluded.last_agent_id, observer_heartbeats.last_agent_id)
  `);
  const stmtListHeartbeats = db.prepare(
    "SELECT * FROM observer_heartbeats WHERE workspace_id = ? ORDER BY last_pulse_at DESC",
  );
  const stmtInsertIncident = db.prepare(`
    INSERT INTO observer_incidents (
      ts, workspace_id, session_id, agent_id, host, severity, code, summary, action, surfaced, detail_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `);
  const stmtGetIncidentById = db.prepare("SELECT * FROM observer_incidents WHERE incident_id = ?");
  const stmtListIncidentsWs = db.prepare(
    "SELECT * FROM observer_incidents WHERE workspace_id = ? ORDER BY incident_id DESC LIMIT ?",
  );
  const stmtListIncidentsSession = db.prepare(
    "SELECT * FROM observer_incidents WHERE workspace_id = ? AND session_id = ? ORDER BY incident_id DESC LIMIT ?",
  );
  const stmtNextUnsurfacedIncident = db.prepare(`
    SELECT * FROM observer_incidents
     WHERE workspace_id = ?
       AND session_id = ?
       AND surfaced = 0
       AND severity IN ('warn', 'critical')
     ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END ASC, incident_id DESC
     LIMIT 1
  `);
  const stmtMarkSessionIncidentsSurfaced = db.prepare(
    "UPDATE observer_incidents SET surfaced = 1 WHERE workspace_id = ? AND session_id = ? AND surfaced = 0",
  );

  const stmtSetLease = db.prepare(`
    INSERT INTO operator_leases (lease_id, unlocked_until_ms, reason)
    VALUES (1, ?, ?)
    ON CONFLICT (lease_id) DO UPDATE SET
      unlocked_until_ms = excluded.unlocked_until_ms,
      reason = excluded.reason
  `);
  const stmtClearLease = db.prepare("DELETE FROM operator_leases WHERE lease_id = 1");
  const stmtGetLease = db.prepare("SELECT unlocked_until_ms, reason FROM operator_leases WHERE lease_id = 1");

  function withImmediateTx(fn) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const res = fn();
      db.exec("COMMIT");
      return res;
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // Transaction may already have rolled back.
      }
      throw err;
    }
  }

  return {
    db,
    homeDir: canonHome,
    dbPath: canonicalizePath(dbPath),

    resolveWorkspace(cwd) {
      const canonicalRealpath = canonicalizePath(cwd);
      const st = fs.statSync(canonicalRealpath, { bigint: true });
      const volumeDev = String(st.dev);
      const rootIno = String(st.ino);
      const gitRootCommit = readGitRootCommit(canonicalRealpath);
      const now = Date.now();

      const exact = stmtWsByCanon.get(canonicalRealpath) ?? undefined;
      if (exact) {
        stmtUpdateWs.run(
          canonicalRealpath,
          volumeDev,
          rootIno,
          gitRootCommit ?? null,
          now,
          exact.workspace_id,
        );
        return {
          workspaceId: exact.workspace_id,
          canonicalRealpath,
          volumeDev,
          rootIno,
          gitRootCommit: gitRootCommit ?? exact.git_root_commit ?? null,
        };
      }

      if (volumeDev !== "0" && rootIno !== "0") {
        const inodeMatches = stmtWsByInode.all(volumeDev, rootIno);
        const match = inodeMatches[0];
        if (match) {
          stmtUpdateWs.run(
            canonicalRealpath,
            volumeDev,
            rootIno,
            gitRootCommit ?? null,
            now,
            match.workspace_id,
          );
          return {
            workspaceId: match.workspace_id,
            canonicalRealpath,
            volumeDev,
            rootIno,
            gitRootCommit: gitRootCommit ?? match.git_root_commit ?? null,
          };
        }
      }

      if (gitRootCommit) {
        const gitMatches = stmtWsByGit.all(gitRootCommit);
        for (const candidate of gitMatches) {
          if (!fs.existsSync(candidate.canonical_realpath)) {
            stmtUpdateWs.run(
              canonicalRealpath,
              volumeDev,
              rootIno,
              gitRootCommit,
              now,
              candidate.workspace_id,
            );
            return {
              workspaceId: candidate.workspace_id,
              canonicalRealpath,
              volumeDev,
              rootIno,
              gitRootCommit,
            };
          }
        }
      }

      const workspaceId = `ws_${crypto.randomBytes(8).toString("hex")}`;
      stmtInsertWs.run(
        workspaceId,
        canonicalRealpath,
        volumeDev,
        rootIno,
        gitRootCommit ?? null,
        now,
        now,
      );
      return {
        workspaceId,
        canonicalRealpath,
        volumeDev,
        rootIno,
        gitRootCommit: gitRootCommit ?? null,
      };
    },

    ensureAgentSession({
      workspaceId,
      sessionId,
      agentId,
      parentSessionId = null,
      parentAgentId = null,
      host = "cli",
    }) {
      const now = Date.now();
      stmtEnsureSession.run(
        String(workspaceId),
        String(sessionId),
        String(agentId),
        parentSessionId ?? null,
        parentAgentId ?? null,
        String(host ?? "cli"),
        now,
        now,
      );
    },

    listAgentSessions(workspaceId, sessionId = null) {
      if (sessionId) {
        return stmtListSessionsBySession.all(String(workspaceId), String(sessionId), String(sessionId));
      }
      return stmtListSessionsWs.all(String(workspaceId));
    },

    getCachedFile(workspaceId, relPath) {
      return stmtGetCachedFile.get(String(workspaceId), String(relPath)) ?? undefined;
    },

    upsertCachedFile(workspaceId, relPath, digestInfo) {
      if (!digestInfo || digestInfo.exists === false || digestInfo.digest === "missing") {
        stmtDeleteCachedFile.run(String(workspaceId), String(relPath));
        return;
      }
      stmtUpsertCachedFile.run(
        String(workspaceId),
        String(relPath),
        Number(digestInfo.size),
        String(digestInfo.mtimeNs ?? digestInfo.mtime_ns),
        String(digestInfo.digest),
        Number(digestInfo.lineCount ?? digestInfo.line_count ?? 0),
        Date.now(),
      );
    },

    getObservation(workspaceId, sessionId, agentId, relPath) {
      return (
        stmtGetObs.get(String(workspaceId), String(sessionId), String(agentId), String(relPath)) ??
        undefined
      );
    },

    upsertObservation({ workspaceId, sessionId, agentId, relPath, digestInfo, seq }) {
      stmtUpsertObs.run(
        String(workspaceId),
        String(sessionId),
        String(agentId),
        String(relPath),
        Number(digestInfo.size),
        String(digestInfo.mtimeNs ?? digestInfo.mtime_ns),
        String(digestInfo.digest),
        Number(digestInfo.lineCount ?? digestInfo.line_count ?? 0),
        Number(seq),
        Date.now(),
      );
    },

    listObservations(workspaceId, sessionId, agentId) {
      return stmtListObs.all(String(workspaceId), String(sessionId), String(agentId));
    },

    deleteObservation(workspaceId, sessionId, agentId, relPath) {
      stmtDeleteObs.run(String(workspaceId), String(sessionId), String(agentId), String(relPath));
    },

    appendEvent({
      workspaceId,
      sessionId,
      agentId,
      kind,
      toolName = null,
      relPath = null,
      byteEstimate = 0,
      payload = {},
    }) {
      const ts = Date.now();
      const normTool = toolName ?? null;
      const normRelPath = relPath ?? null;
      const normBytes = Math.max(0, Math.trunc(Number(byteEstimate) || 0));
      const payloadJson = typeof payload === "string" ? payload : JSON.stringify(payload ?? {});

      return withImmediateTx(() => {
        const lastRow = stmtLastEvent.get() ?? undefined;
        const seqMeta = stmtEventSeqMeta.get() ?? undefined;
        const baseSeq = Math.max(
          lastRow ? Number(lastRow.seq) : 0,
          seqMeta ? Number(seqMeta.seq) : 0,
        );
        const seq = baseSeq + 1;
        const prevHmac = lastRow ? String(lastRow.hmac) : GENESIS_PREV_HMAC;
        const hmac = computeEventHmac(secretKey, {
          seq,
          ts,
          workspace_id: workspaceId,
          session_id: sessionId,
          agent_id: agentId,
          kind,
          tool_name: normTool,
          rel_path: normRelPath,
          byte_estimate: normBytes,
          payload_json: payloadJson,
          prev_hmac: prevHmac,
        });

        stmtInsertEvent.run(
          seq,
          ts,
          String(workspaceId),
          String(sessionId),
          String(agentId),
          String(kind),
          normTool,
          normRelPath,
          normBytes,
          payloadJson,
          prevHmac,
          hmac,
        );

        // Advance the external high-water mark inside the same transaction, so
        // a crash can lose at most the last event's anchor, never leave the
        // anchor behind the chain.
        if (theAnchor) {
          const anchorNow = readAnchor(anchorPath);
          const firstRow = stmtFirstEvent.get() ?? undefined;
          writeAnchor(anchorPath, {
            count: seq,
            firstHmac: anchorNow?.firstHmac ?? (firstRow ? String(firstRow.hmac) : null),
          });
        }

        return { seq, hmac };
      });
    },

    listSessionEvents(workspaceId, sessionId, agentId) {
      return stmtListSessionEvents.all(String(workspaceId), String(sessionId), String(agentId));
    },

    listWorkspaceEvents(workspaceId) {
      return stmtListWorkspaceEvents.all(String(workspaceId));
    },

    verifyChain() {
      const rows = stmtAllEvents.all();
      const count = rows.length;
      let expectedPrev = GENESIS_PREV_HMAC;

      for (let i = 0; i < count; i++) {
        const expectedSeq = i + 1;
        const row = rows[i];
        if (Number(row.seq) !== expectedSeq) {
          return {
            ok: false,
            count,
            brokenSeq: expectedSeq,
            reason: `sequence gap at expected seq ${expectedSeq} (found ${row.seq})`,
          };
        }
        if (row.prev_hmac !== expectedPrev) {
          return {
            ok: false,
            count,
            brokenSeq: expectedSeq,
            reason: `prev_hmac mismatch at seq ${expectedSeq}`,
          };
        }
        const expectedHmac = computeEventHmac(secretKey, row);
        if (!safeHexEqual(row.hmac, expectedHmac)) {
          return {
            ok: false,
            count,
            brokenSeq: expectedSeq,
            reason: `hmac mismatch at seq ${expectedSeq}`,
          };
        }
        expectedPrev = row.hmac;
      }

      const seqMeta = stmtEventSeqMeta.get() ?? undefined;
      if (seqMeta && Number(seqMeta.seq) > count) {
        return {
          ok: false,
          count,
          brokenSeq: count + 1,
          reason: `events tail truncated (max seq ${seqMeta.seq}, count ${count})`,
        };
      }

      // Whole-file erasure: deleting ledger.sqlite recreates an empty chain that
      // validates from GENESIS. The external anchor is the only witness.
      const anchor = theAnchor ? readAnchor(anchorPath) : null;
      if (anchor && Number(anchor.count) > count) {
        return {
          ok: false,
          count,
          brokenSeq: count + 1,
          reason: `ledger erased or replaced (anchor recorded ${anchor.count} events, found ${count})`,
        };
      }
      if (anchor && anchor.firstHmac && count > 0) {
        if (!safeHexEqual(anchor.firstHmac, String(rows[0].hmac))) {
          return {
            ok: false,
            count,
            brokenSeq: 1,
            reason: "ledger history replaced (first event hmac differs from the anchored one)",
          };
        }
      }

      return { ok: true, count };
    },

    /** Explicit human recovery: forget the anchor so a rebuilt chain is trusted. */
    reanchor() {
      try {
        fs.rmSync(anchorPath, { force: true });
      } catch {
        // Nothing to clear.
      }
      return { ok: true };
    },

    addPin({ workspaceId = null, kind, content, createdBy = "operator" }) {
      const ws = workspaceId ?? null;
      const normKind = String(kind);
      const normContent = String(content);
      const normBy = String(createdBy ?? "operator");
      const now = Date.now();

      return withImmediateTx(() => {
        const existing = stmtFindPin.get(ws, normKind, normContent) ?? undefined;
        if (existing) {
          stmtReactivatePin.run(normBy, existing.pin_id);
          return stmtGetPinById.get(existing.pin_id);
        }
        const info = stmtInsertPin.run(ws, normKind, normContent, normBy, now);
        return stmtGetPinById.get(Number(info.lastInsertRowid));
      });
    },

    listPins(workspaceId = null) {
      if (workspaceId) {
        return stmtListPinsForWs.all(String(workspaceId));
      }
      return stmtListGlobalPins.all();
    },

    removePin(pinId) {
      const res = stmtRemovePin.run(Number(pinId));
      return Number(res.changes) > 0;
    },

    listVerifiedWorkspaceHotspots(workspaceId, limit = 8) {
      const maxRow = stmtLatestVerifySeq.get(String(workspaceId));
      const maxSeq = maxRow ? Number(maxRow.max_seq) : 0;
      if (maxSeq <= 0) return [];
      const cap = Math.max(1, Math.min(32, Math.trunc(Number(limit) || 8)));
      return stmtVerifiedHotspots.all(String(workspaceId), maxSeq, cap).map((r) => String(r.rel_path));
    },

    recallKnowledge({ workspaceId = null, query = "", limit = 12 } = {}) {
      const needle = String(query ?? "").trim().toLowerCase();
      const cap = Math.max(1, Math.min(50, Math.trunc(Number(limit) || 12)));
      const allPins = workspaceId ? stmtListPinsForWs.all(String(workspaceId)) : stmtListGlobalPins.all();
      const matchedPins = allPins
        .filter(
          (p) =>
            !needle ||
            String(p.content).toLowerCase().includes(needle) ||
            String(p.kind).toLowerCase().includes(needle),
        )
        .slice(0, cap)
        .map((p) => ({
          pinId: Number(p.pin_id),
          kind: String(p.kind),
          scope: p.workspace_id ? "workspace" : "global",
          content: String(p.content),
        }));

      const hotspots = workspaceId ? this.listVerifiedWorkspaceHotspots(workspaceId, 16) : [];
      const matchedHotspots = hotspots.filter((rel) => !needle || rel.toLowerCase().includes(needle)).slice(0, cap);

      const wsFiles = workspaceId ? stmtListWorkspaceFiles.all(String(workspaceId)) : [];
      const matchedFiles = wsFiles
        .map((r) => String(r.rel_path))
        .filter((rel) => !needle || rel.toLowerCase().includes(needle))
        .slice(0, cap);

      return {
        query: String(query ?? "").trim(),
        pins: matchedPins,
        verifiedHotspots: matchedHotspots,
        files: matchedFiles,
      };
    },

    setOperatorLease({ durationMs, reason = "operator unlock" }) {
      const unlockedUntilMs = Date.now() + Math.max(0, Math.trunc(Number(durationMs) || 0));
      const normReason = String(reason ?? "operator unlock");
      stmtSetLease.run(unlockedUntilMs, normReason);
      return { unlockedUntilMs, reason: normReason };
    },

    clearOperatorLease() {
      stmtClearLease.run();
    },

    hasActiveOperatorLease(nowMs = Date.now()) {
      const row = stmtGetLease.get() ?? undefined;
      return Boolean(row && Number(row.unlocked_until_ms) > nowMs);
    },

    listWorkspaceFiles(workspaceId) {
      return stmtListWorkspaceFiles.all(String(workspaceId));
    },

    recordHeartbeat({
      workspaceId,
      host = "cli",
      callsDelta = 0,
      blocksDelta = 0,
      faultsDelta = 0,
      toolName = null,
      sessionId = null,
      agentId = null,
    }) {
      const now = Date.now();
      stmtRecordHeartbeat.run(
        String(workspaceId),
        String(host || "cli"),
        now,
        now,
        Math.max(0, Math.trunc(Number(callsDelta) || 0)),
        Math.max(0, Math.trunc(Number(blocksDelta) || 0)),
        Math.max(0, Math.trunc(Number(faultsDelta) || 0)),
        toolName ? String(toolName) : null,
        sessionId ? String(sessionId) : null,
        agentId ? String(agentId) : null,
      );
    },

    listHeartbeats(workspaceId) {
      return stmtListHeartbeats.all(String(workspaceId));
    },

    recordIncident({
      workspaceId,
      sessionId = "default",
      agentId = "main",
      host = "cli",
      severity = "warn",
      code,
      summary,
      action,
      detail = {},
    }) {
      const now = Date.now();
      const normSev = ["info", "warn", "critical"].includes(severity) ? severity : "warn";
      const info = stmtInsertIncident.run(
        now,
        String(workspaceId),
        String(sessionId),
        String(agentId),
        String(host),
        normSev,
        String(code || "ANOMALY"),
        String(summary || ""),
        String(action || ""),
        JSON.stringify(detail ?? {}),
      );
      const row = stmtGetIncidentById.get(Number(info.lastInsertRowid));
      return {
        incidentId: Number(row.incident_id),
        ts: Number(row.ts),
        workspaceId: String(row.workspace_id),
        sessionId: String(row.session_id),
        agentId: String(row.agent_id),
        host: String(row.host),
        severity: String(row.severity),
        code: String(row.code),
        summary: String(row.summary),
        action: String(row.action),
        surfaced: Boolean(row.surfaced),
      };
    },

    listIncidents({ workspaceId, sessionId = null, limit = 20 } = {}) {
      const cap = Math.max(1, Math.min(100, Math.trunc(Number(limit) || 20)));
      const rows = sessionId
        ? stmtListIncidentsSession.all(String(workspaceId), String(sessionId), cap)
        : stmtListIncidentsWs.all(String(workspaceId), cap);
      return rows.map((r) => ({
        incidentId: Number(r.incident_id),
        ts: Number(r.ts),
        workspaceId: String(r.workspace_id),
        sessionId: String(r.session_id),
        agentId: String(r.agent_id),
        host: String(r.host),
        severity: String(r.severity),
        code: String(r.code),
        summary: String(r.summary),
        action: String(r.action),
        surfaced: Boolean(r.surfaced),
        detail: (() => {
          try {
            return JSON.parse(r.detail_json || "{}");
          } catch {
            return {};
          }
        })(),
      }));
    },

    consumeUnsurfacedIncident({ workspaceId, sessionId }) {
      return withImmediateTx(() => {
        const row = stmtNextUnsurfacedIncident.get(String(workspaceId), String(sessionId)) ?? undefined;
        if (!row) return null;
        stmtMarkSessionIncidentsSurfaced.run(String(workspaceId), String(sessionId));
        return {
          incidentId: Number(row.incident_id),
          ts: Number(row.ts),
          severity: String(row.severity),
          code: String(row.code),
          summary: String(row.summary),
          action: String(row.action),
        };
      });
    },

    resetLedger({ keepPins = false, keepWorkspaces = false } = {}) {
      withImmediateTx(() => {
        db.exec("DELETE FROM events;");
        db.exec("DELETE FROM agent_observations;");
        db.exec("DELETE FROM agent_sessions;");
        db.exec("DELETE FROM workspace_files;");
        db.exec("DELETE FROM operator_leases;");
        db.exec("DELETE FROM observer_heartbeats;");
        db.exec("DELETE FROM observer_incidents;");
        db.exec("DELETE FROM sqlite_sequence WHERE name = 'events';");
        db.exec("DELETE FROM sqlite_sequence WHERE name = 'observer_incidents';");
        if (!keepPins) {
          db.exec("DELETE FROM pins;");
          db.exec("DELETE FROM sqlite_sequence WHERE name = 'pins';");
        }
        if (!keepWorkspaces) {
          db.exec("DELETE FROM workspaces;");
        }
      });
      // An intentional reset must also clear the anchor, or the tool would
      // immediately report its own deliberate reset as tampering.
      if (theAnchor) fs.rmSync(anchorPath, { force: true });
    },

    close() {
      if (closed) return;
      closed = true;
      db.close();
    },
  };
}
