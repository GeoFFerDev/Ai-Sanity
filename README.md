# Ai-Sanity (`aisanity`)

**Deterministic cognitive vitals and pre-tool reality grounding for AI agents.**

An AI agent's worst failures are not wrong *syntax*. They are: editing a file it
never read, editing a file that changed while it was thinking, retrying the same
dead call, and handing back work it never checked. Those are mechanical, and
mechanisms can be caught mechanically — before the tool call runs, not after the
session is ruined.

`aisanity` watches what an agent actually did to the disk, computes a sanity
score from real failure signals, and refuses the specific calls that cause
hallucinated edits.

- **No LLM in the loop.** No judge model, no prompt, no guessing. The score is a
  closed-form function of observed events.
- **Zero dependencies.** Node ≥ 22.5, `node:sqlite`, `node:crypto`. Nothing to
  `npm install`.
- **Zero pollution.** One directory, `~/.ai-sanity/`, plus a single plugin file
  if you opt into OpenCode. No dotfiles scattered through your projects.
- **Fails open, except when it must not.** Unexpected internal errors never
  crash your session. A real gate violation is refused.

---

## Why it exists

The four failures it targets, each with the mechanism that catches it:

| Failure | Detection |
|---|---|
| Writing a file you never read | `UNREAD_WRITE` — SHA-256 observed-set check |
| Editing a file that changed underneath you | `STALE_READ` — live digest vs. last-read digest |
| Calling the same dead tool three times | `REPEAT_CALL_BLOCK` — identical non-progressing call signature |
| Handing back unverified work | `handoff-check` — exit `78` until a check passes |

Plus two self-defence gates: `TAMPERED` (the ledger's HMAC chain no longer
verifies) and `PROTECTED_PATH` (the tool tried to write its own ledger or your
host hook config).

---

## Install

```bash
npm link                       # puts `aisanity` on PATH
aisanity selftest              # assert the gates actually fire
```

Then pick your host:

```bash
aisanity init --opencode       # writes ~/.config/opencode/plugins/ai-sanity.js
aisanity init --claude         # prints/installs a Claude Code hook snippet
aisanity init --cursor         # prints/installs a Cursor hook snippet
aisanity doctor                # verify what is actually wired up
```

`aisanity init` **never** edits `opencode.json`. It writes a single loader file
that OpenCode auto-discovers. Opt-in host snippets back up the target file first.

---

## The score

Three signals, each bounded, each derived from events on disk:

```
D_reality(x)    = 40 · (1 − e^(−x/3))     x = stale observed files
D_thrash(c)     = 40c / (1 + c)           c = consecutive real errors
D_unverified(u) = 20 · (1 − e^(−u/4))     u = mutated files with no passing check since

S = clamp(0, 100, round(100 − (D_reality + D_thrash + D_unverified)))
```

Weights `(40, 40, 20)` are **frozen and identical for every agent and mode**.
There is no "research mode" that quietly reweights them; a score of 85 means the
same thing everywhere.

| Band | Behaviour |
|---|---|
| **85–100 `HEALTHY`** | Zero nudges, zero stdout mutation, full tool access. Static `<aisanity-knowledge>` capsule stays 100% prompt-prefix cache-identical across turns. |
| **70–84 `STRAINED`** | One bounded `<aisanity-nudge>` (≤ 280 chars) naming the stale files or unverified count. Vanishes once S ≥ 85. |
| **0–69 `CRITICAL`** | `SANITY_BREAKER`. Mutations refused; reads and recovery commands still allowed. |

**Context load** is reported separately and never fakes decay of S:

| `load` | Cumulative bytes since start or last compaction |
|---|---|
| `low` | < 200 KB (~50k tokens) |
| `mod` | 200–600 KB (~50–150k tokens) — emits band-latched `<aisanity-working-memory>` |
| `high` | > 600 KB — emits `<aisanity-working-memory>` and recommends delegating subtasks |

### Recovery is real, not a reset

`aisanity heal` re-syncs acknowledged observations against live disk (`x → 0`).
A passing check (`verify_pass`) clears `u → 0` and `c → 0`. Neither fakes
anything: if the file is still stale, S stays down.

---

## Persistent Context Knowledge (With and Without Compaction)

Agents lose critical context in two ways: **auto-compaction** strips specifics, and **long uncompacted sessions** bury early links and constraints in the middle of the context window. `aisanity` prevents both without churning prompt caches:

1. **Byte-Stable `<aisanity-knowledge>` Capsule (Active Without Compaction):** Pinned `url`, `rule`, and `fact` items plus recently **verified** workspace hotspot files (`updated only on verify_pass`, zero timestamps/turn counters) are injected identically across turns, preserving 100% provider KV prompt-prefix caching while keeping every session and spawned subagent grounded.
2. **Automatic Prompt URL Harvesting:** Links shared by the user in prompts (`https://...`) are automatically extracted (filtering localhost/schema noise and redacting secret query tokens) and pinned to the workspace ledger.
3. **Quantized High-Load Working Memory (`mod` / `high`):** When uncompacted sessions cross 200 KB / 600 KB, a band-latched `<aisanity-working-memory>` block keeps session edits and unverified files visible without per-turn byte-count churn.
4. **Compaction Survival + On-Demand Recall:** On compaction (`compaction` / `PreCompact`), pins, verified hotspots, and active session files are injected together. Anytime, run `aisanity brief` or `aisanity recall <query>` (or call `vitals` with `query` / `brief: true`).

---

## Watchtower & `@aisanity-observer` Subagent

Because `aisanity` stays silent inside prompts when healthy, you need deterministic proof that hooks are actually firing over multi-hour sessions—plus plain-English guidance whenever something unusual happens:

- **Live Watchtower (`aisanity watch`):** Shows real hook proof-of-life (`ACTIVE` with last-pulse age and guarded call count vs. `IDLE` / `NEVER_SEEN`), HMAC chain integrity, multi-agent Sanity scores, `SILENT_BYPASS` detection (files edited on disk while hooks were idle), and translated remedies.
- **Incident Feed (`aisanity incidents`):** Translates `PROTECTED_PATH_ATTEMPT`, `TAMPER_DETECTED`, `BREAKER_TRIP`, `REPEAT_LOOP_CAUGHT`, `GATE_SPIKE` (3+ blocks in 2 min), `INTERNAL_FAULT`, and `UNVERIFIED_SUBAGENT` into plain-English **what happened + exact fix command**, surfacing a one-shot `<aisanity-observer-alert>` card once per incident without idle API burn.
- **Read-Only `@aisanity-observer` Subagent:** `aisanity init --opencode` installs `~/.config/opencode/agents/aisanity-observer.md` (`edit: deny`, `write: deny`, mutating-shell `deny`) so you can ask `@aisanity-observer is everything fine?` anytime after hours of work for an evidence-backed health check.

---

## Commands

```bash
aisanity status [--json] [--session <id>] [--agent <id>]
aisanity watch [--once] [--interval <ms>] [--json] [--session <id>] [--agent <id>]
aisanity incidents [--json] [--limit <n>]
aisanity brief [--json] [--session <id>] [--agent <id>]
aisanity recall [query...] [--json]
aisanity heal [--session <id>] [--agent <id>]
aisanity verify -- <command...>
aisanity handoff-check [--json]
aisanity pin <url|rule|fact> <text...> [--global]
aisanity pins [--json]
aisanity unpin <id>
aisanity exec -- <command...>
aisanity hook <claude|cursor|codex>
aisanity mcp
aisanity init [--global] [--opencode] [--claude] [--cursor]
aisanity doctor [--json]
aisanity selftest [--json]
aisanity repair [--reset-anchor] [--reset-ledger]
aisanity operator <unlock|lock|reset-ledger> [--minutes 5]
```

Exit codes: `0` OK · `1` error · `2` hook deny · `77` sanity lock · `78`
unverified handoff.

`aisanity operator` requires a genuine interactive human TTY and refuses to run
when agent-harness environment markers are present. An agent cannot unlock its
own breaker.

---

## Subagents

Each `(session, agent)` pair keeps its own observations and its own score. A
subagent that drifts cannot pollute its parent, and a parent's stale read is
caught even when a sibling rewrote the file.

`aisanity handoff-check` scans **every** agent's mutations in the workspace since
the last passing check. If a subagent edited files and returned without running
anything, it exits `78` and lists the exact `(path, session, agent)` tuples. It
clears only when someone actually runs a passing check.

---

## Host support

| Host | Integration |
|---|---|
| **OpenCode** | Plugin at `~/.config/opencode/plugins/ai-sanity.js`. Pre-tool gate, post-tool observation, compaction anchors, and `aisanity` tools (`vitals`, `pin`, `heal`, `handoff_check`). |
| **Claude Code** | `aisanity hook claude` — `PreToolUse` (exit `2` to block), `PostToolUse`, `PreCompact`. |
| **Cursor** | `aisanity hook cursor` — `beforeShellExecution`, `beforeFileEdit`, `afterFileEdit`, `beforeReadFile`. |
| **Codex** | `aisanity hook codex` — same JSON contract. |
| **Any MCP IDE** | `aisanity mcp` — stdio JSON-RPC 2.0, schema under 350 tokens. |
| **Anything else** | `aisanity exec -- <cmd>` — cooperative wrapper, exit `77` while the breaker is active. |

---

## Storage

`~/.ai-sanity/` only.

- `ledger.sqlite` (+ `-wal`, `-shm`) — a single global SQLite database with WAL,
  `synchronous = NORMAL`, `busy_timeout = 5000`, `foreign_keys = ON`, so
  concurrent agents and subagents read and write without locking each other out.
- `secret.key` — 32-byte HMAC key for the event chain, generated on first run.

Workspace identity is the canonical realpath **plus volume device and root
inode**, so a folder rename or move on the same filesystem resolves to the same
workspace instead of silently starting a new history. If the path is gone
entirely, the `.git` root commit is used as the fallback key. Path resolution
never spawns `git`; it reads `.git/HEAD` directly.

Every event is HMAC-chained. Truncate or edit the ledger and the next mutation is
refused with `TAMPERED` until a human clears it.

`AISANITY_HOME` exists so tests can run in isolation. In production the ledger
directory is a protected path: an agent cannot write to its own ledger.

---

## Honest limits

- **The gate only protects tools that route through it.** In OpenCode the plugin
  hooks the tool pipeline. In a host with no hooks, `aisanity exec` is
  *cooperative* — an agent that never calls it is not gated.
- **Digest equality is not content equality.** A formatter that rewrites bytes
  without changing meaning still counts as a change. That is deliberate: the
  agent's reading of the file is genuinely out of date.
- **Live-host enforcement is tested against OpenCode 2.4.1 / Bun 1.4.4 and
  Node 24.** Other versions are not claimed.
- **The score is not a model quality metric.** It measures grounding against
  disk, not whether the code is any good.

---

## Development

```bash
node --test tests/*.test.mjs        # Node 24
npm test                            # same, via package script
```

Tests run against real temp files on disk with an isolated `AISANITY_HOME`. They
never touch your real `~/.config/opencode`, `~/.claude`, or `~/.cursor`.

## License

MIT.
