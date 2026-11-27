export const GATE_CODES = Object.freeze({
  PROTECTED_PATH: "PROTECTED_PATH",
  TAMPERED: "TAMPERED",
  REPEAT_CALL_BLOCK: "REPEAT_CALL_BLOCK",
  FILE_MISSING: "FILE_MISSING",
  UNREAD_WRITE: "UNREAD_WRITE",
  STALE_READ: "STALE_READ",
  SANITY_BREAKER: "SANITY_BREAKER",
});

export const EXIT_CODES = Object.freeze({
  OK: 0,
  ERROR: 1,
  HOOK_DENY: 2,
  SANITY_LOCK: 77,
  UNVERIFIED_HANDOFF: 78,
});

export class SanityGateError extends Error {
  constructor(code, detail, meta = {}) {
    super(`[AISANITY_GATE:${code}] ${detail}`);
    this.name = "SanityGateError";
    this.code = code;
    this.detail = detail;
    this.meta = meta ?? {};
  }
}
