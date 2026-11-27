import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { EXIT_CODES, GATE_CODES, SanityGateError } from "./core/errors.mjs";
import { createEngine, isVerificationCommand } from "./core/guards.mjs";
import { buildObserverAgentMarkdown, formatWatchHumanReport } from "./core/observer.mjs";
import { runSelfTest } from "./core/selftest.mjs";
import { runJsonHook } from "./adapters/hook-runner.mjs";
import { startMcpServer } from "./adapters/mcp-server.mjs";

const VERSION = "0.1.0";
const HARNESS_MARKERS = Object.freeze([
  "OPENCODE",
  "CLAUDECODE",
  "CURSOR_TRACE_ID",
  "CODEX_SANDBOX",
]);

function resolveHomeDir(homeDir, env) {
  return (
    homeDir ||
    env?.AISANITY_HOME ||
    process.env.AISANITY_HOME ||
    path.join(os.homedir(), ".ai-sanity")
  );
}

function makeWriter(target, fallbackStream) {
  if (typeof target === "function") {
    return (text) => target(String(text));
  }
  const stream = target && typeof target.write === "function" ? target : fallbackStream;
  return (text) => stream.write(String(text));
}

async function readStreamText(stream) {
  if (!stream || stream.isTTY) return "";
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8"));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function quoteShellArg(arg) {
  const s = String(arg);
  if (!s) return '""';
  if (/^[A-Za-z0-9_./:\\=-]+$/.test(s)) return s;
  if (process.platform === "win32") {
    return `"${s.replace(/"/g, '\\"')}"`;
  }
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function runChildCommand(cmdArgs, { cwd, env }) {
  if (cmdArgs.length === 1 && /[\s&|;><()]/.test(cmdArgs[0])) {
    return spawnSync(cmdArgs[0], {
      cwd,
      env,
      shell: true,
      encoding: "buffer",
      windowsHide: true,
    });
  }

  let res = spawnSync(cmdArgs[0], cmdArgs.slice(1), {
    cwd,
    env,
    encoding: "buffer",
    windowsHide: true,
  });

  if (res.error && res.error.code === "ENOENT" && process.platform === "win32") {
    if (!/\.[A-Za-z0-9]+$/.test(cmdArgs[0])) {
      const cmdShim = spawnSync(`${cmdArgs[0]}.cmd`, cmdArgs.slice(1), {
        cwd,
        env,
        encoding: "buffer",
        windowsHide: true,
      });
      if (!cmdShim.error || cmdShim.error.code !== "ENOENT") {
        return cmdShim;
      }
    }
    const shellLine = cmdArgs.map(quoteShellArg).join(" ");
    res = spawnSync(shellLine, {
      cwd,
      env,
      shell: true,
      encoding: "buffer",
      windowsHide: true,
    });
  }

  return res;
}

function splitDashDash(args) {
  const ddIdx = args.indexOf("--");
  if (ddIdx !== -1) {
    return {
      head: args.slice(0, ddIdx),
      tail: args.slice(ddIdx + 1),
    };
  }
  const head = [];
  let i = 0;
  while (i < args.length) {
    const t = args[i];
    if ((t === "--session" || t === "--agent") && i + 1 < args.length) {
      head.push(t, args[i + 1]);
      i += 2;
      continue;
    }
    if (t.startsWith("--session=") || t.startsWith("--agent=")) {
      head.push(t);
      i += 1;
      continue;
    }
    break;
  }
  return { head, tail: args.slice(i) };
}

function parseFlags(args) {
  const flags = {
    json: false,
    global: false,
    opencode: false,
    claude: false,
    cursor: false,
    keepPins: false,
    once: false,
    resetAnchor: false,
    resetLedger: false,
    anchor: false,
    ledger: false,
    homeDir: null,
    session: null,
    agent: null,
    configDir: null,
    minutes: 5,
    interval: 1500,
    limit: 20,
    positionals: [],
  };

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--json") {
      flags.json = true;
    } else if (token === "--once") {
      flags.once = true;
    } else if (token === "--reset-anchor") {
      flags.resetAnchor = true;
    } else if (token === "--reset-ledger") {
      flags.resetLedger = true;
    } else if (token === "--home-dir" && i + 1 < args.length) {
      flags.homeDir = args[++i];
    } else if (token.startsWith("--home-dir=")) {
      flags.homeDir = token.slice("--home-dir=".length);
    } else if (token === "--interval" && i + 1 < args.length) {
      flags.interval = Number(args[++i]);
    } else if (token.startsWith("--interval=")) {
      flags.interval = Number(token.slice("--interval=".length));
    } else if (token === "--limit" && i + 1 < args.length) {
      flags.limit = Number(args[++i]);
    } else if (token.startsWith("--limit=")) {
      flags.limit = Number(token.slice("--limit=".length));
    } else if (token === "--global" || token === "-g") {
      flags.global = true;
    } else if (token === "--opencode") {
      flags.opencode = true;
    } else if (token === "--claude") {
      flags.claude = true;
    } else if (token === "--cursor") {
      flags.cursor = true;
    } else if (token === "--keep-pins") {
      flags.keepPins = true;
    } else if (token === "--session" && i + 1 < args.length) {
      flags.session = args[++i];
    } else if (token.startsWith("--session=")) {
      flags.session = token.slice("--session=".length);
    } else if (token === "--agent" && i + 1 < args.length) {
      flags.agent = args[++i];
    } else if (token.startsWith("--agent=")) {
      flags.agent = token.slice("--agent=".length);
    } else if (token === "--config-dir" && i + 1 < args.length) {
      flags.configDir = args[++i];
    } else if (token.startsWith("--config-dir=")) {
      flags.configDir = token.slice("--config-dir=".length);
    } else if (token === "--minutes" && i + 1 < args.length) {
      flags.minutes = Number(args[++i]);
    } else if (token.startsWith("--minutes=")) {
      flags.minutes = Number(token.slice("--minutes=".length));
    } else {
      flags.positionals.push(token);
    }
  }

  return flags;
}

function referencesProtectedVerifyTarget(cmd, homeDir) {
  const lower = cmd.toLowerCase();
  const norm = lower.replace(/\\/g, "/");
  const normHome = String(homeDir).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  if (normHome && norm.includes(normHome)) return true;
  if (/(?:^|[\s"'=/~])\.ai-sanity(?:$|[\s"'/])/.test(norm)) return true;
  if (/\baisanity_home\b/.test(norm)) return true;
  if (/\baisanity(?:\.[a-z0-9]+)?\s+operator\b/.test(norm)) return true;
  if (/(?:\.config[\\/])?\.?opencode[\\/]plugins[\\/]ai-sanity/.test(lower)) return true;
  if (/(?:^|[\s"'=/\\])opencode\.jsonc?\b/.test(lower)) return true;
  if (norm.includes(".claude/settings.json") || norm.includes(".claude/settings.local.json")) return true;
  if (norm.includes(".cursor/hooks.json")) return true;
  return false;
}

function formatHelp() {
  return [
    `aisanity v${VERSION} — Deterministic cognitive vitals & reality grounding for AI agents`,
    "",
    "Usage:",
    "  aisanity status [--json] [--session <id>] [--agent <id>]",
    "  aisanity watch [--once] [--interval <ms>] [--json] [--session <id>] [--agent <id>]",
    "  aisanity incidents [--json] [--limit <n>]",
    "  aisanity brief [--json] [--session <id>] [--agent <id>]",
    "  aisanity recall [query...] [--json]",
    "  aisanity pin <url|rule|fact> <text...> [--global]",
    "  aisanity pins [--json]",
    "  aisanity unpin <id>",
    "  aisanity heal [--json] [--session <id>] [--agent <id>]",
    "  aisanity verify -- <cmd...>",
    "  aisanity handoff-check [--json]",
    "  aisanity exec -- <cmd...>",
    "  aisanity hook <claude|cursor|codex>",
    "  aisanity mcp",
    "  aisanity init [--global] [--opencode] [--claude] [--cursor] [--config-dir <dir>]",
    "  aisanity doctor [--json] [--config-dir <dir>]",
    "  aisanity selftest [--json]",
    "  aisanity repair [--reset-anchor] [--reset-ledger] [--home-dir <dir>]",
    "  aisanity operator <unlock|lock|reset-ledger> [--minutes 5]",
    "",
    "Exit Codes: 0=OK, 1=ERROR, 2=HOOK_DENY, 77=SANITY_LOCK, 78=UNVERIFIED_HANDOFF",
    "",
  ].join("\n");
}

export async function runCli(argv = [], io = {}) {
  const args = Array.isArray(argv) ? argv.map(String) : [];
  const env = io.env ?? process.env;
  const childEnv = io.env ? { ...process.env, ...io.env } : process.env;
  const cwd = io.cwd ?? process.cwd();
  const homeDir = resolveHomeDir(io.homeDir, env);
  const writeOut = makeWriter(io.stdout, process.stdout);
  const writeErr = makeWriter(io.stderr, process.stderr);

  const cmd = args[0] ?? "";
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    writeOut(formatHelp());
    return EXIT_CODES.OK;
  }

  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    writeOut(`${VERSION}\n`);
    return EXIT_CODES.OK;
  }

  const rest = args.slice(1);

  if (cmd === "selftest") {
    const flags = parseFlags(rest);
    try {
      const res = runSelfTest();
      if (flags.json) {
        writeOut(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        writeOut(`Ai-Sanity selftest PASSED (${res.assertions} assertions).\n`);
      }
      return EXIT_CODES.OK;
    } catch (err) {
      writeErr(`${String(err?.message ?? err)}\n`);
      return EXIT_CODES.ERROR;
    }
  }

  if (cmd === "hook") {
    const provider = String(rest[0] ?? "").trim().toLowerCase();
    if (!["claude", "cursor", "codex"].includes(provider)) {
      writeErr("Usage: aisanity hook <claude|cursor|codex>\n");
      return EXIT_CODES.ERROR;
    }
    const stdinText =
      io.stdinText !== undefined
        ? String(io.stdinText)
        : await readStreamText(io.stdin ?? process.stdin);
    const res = runJsonHook({ provider, stdinText, cwd, homeDir });
    if (res.stdout) writeOut(res.stdout);
    if (res.stderr) writeErr(res.stderr);
    return res.exitCode;
  }

  if (cmd === "mcp") {
    const srv = startMcpServer({
      homeDir,
      cwd,
      inputStream: io.stdin ?? process.stdin,
      outputStream:
        io.stdout && typeof io.stdout.write === "function" ? io.stdout : process.stdout,
    });
    await srv.done;
    return EXIT_CODES.OK;
  }

  if (cmd === "init") {
    const flags = parseFlags(rest);
    const anyTarget = flags.opencode || flags.claude || flags.cursor;
    const doOpenCode = anyTarget ? flags.opencode : true;
    const doClaude = anyTarget ? flags.claude : true;
    const doCursor = anyTarget ? flags.cursor : true;

    const writtenFiles = [];
    try {
      const engine = createEngine({ homeDir });
      engine.close();

      const adapterAbs = fileURLToPath(new URL("./adapters/opencode-plugin.mjs", import.meta.url));
      const adapterUrl = pathToFileURL(adapterAbs).href;

      if (doOpenCode) {
        const ocRoot = flags.configDir
          ? path.resolve(cwd, flags.configDir)
          : path.join(os.homedir(), ".config", "opencode");
        const pluginsDir = path.join(ocRoot, "plugins");
        fs.mkdirSync(pluginsDir, { recursive: true });
        const loaderPath = path.join(pluginsDir, "ai-sanity.js");
        const loaderSource = [
          "// Auto-generated by aisanity init — do not edit manually.",
          `import plugin, { createOpenCodePlugin } from ${JSON.stringify(adapterUrl)};`,
          "export { createOpenCodePlugin };",
          "export default plugin;",
          "",
        ].join("\n");
        fs.writeFileSync(loaderPath, loaderSource, "utf8");
        writtenFiles.push(loaderPath);

        const agentsDir = path.join(ocRoot, "agents");
        fs.mkdirSync(agentsDir, { recursive: true });
        const observerAgentPath = path.join(agentsDir, "aisanity-observer.md");
        fs.writeFileSync(observerAgentPath, buildObserverAgentMarkdown(), "utf8");
        writtenFiles.push(observerAgentPath);
      }

      const snippetRoot = flags.configDir
        ? path.resolve(cwd, flags.configDir)
        : path.join(homeDir, "snippets");

      if (doClaude) {
        fs.mkdirSync(snippetRoot, { recursive: true });
        const claudeSnippetPath = path.join(snippetRoot, "claude-settings.snippet.json");
        const claudeSnippet = {
          hooks: {
            SessionStart: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
            SubagentStart: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
            UserPromptSubmit: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
            PreToolUse: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
            PostToolUse: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
            PreCompact: [
              { matcher: "*", hooks: [{ type: "command", command: "aisanity hook claude" }] },
            ],
          },
        };
        fs.writeFileSync(claudeSnippetPath, `${JSON.stringify(claudeSnippet, null, 2)}\n`, "utf8");
        writtenFiles.push(claudeSnippetPath);
      }

      if (doCursor) {
        fs.mkdirSync(snippetRoot, { recursive: true });
        const cursorSnippetPath = path.join(snippetRoot, "cursor-hooks.snippet.json");
        const cursorSnippet = {
          version: 1,
          hooks: {
            sessionStart: [{ command: "aisanity hook cursor" }],
            beforeSubmitPrompt: [{ command: "aisanity hook cursor" }],
            beforeShellExecution: [{ command: "aisanity hook cursor" }],
            afterShellExecution: [{ command: "aisanity hook cursor" }],
            beforeFileEdit: [{ command: "aisanity hook cursor" }],
            afterFileEdit: [{ command: "aisanity hook cursor" }],
          },
        };
        fs.writeFileSync(cursorSnippetPath, `${JSON.stringify(cursorSnippet, null, 2)}\n`, "utf8");
        writtenFiles.push(cursorSnippetPath);
      }

      const selftest = runSelfTest();
      if (flags.json) {
        writeOut(`${JSON.stringify({ ok: true, writtenFiles, selftest }, null, 2)}\n`);
      } else {
        for (const f of writtenFiles) {
          writeOut(`Wrote: ${f}\n`);
        }
        writeOut(`Self-test PASSED (${selftest.assertions} assertions).\n`);
      }
      return EXIT_CODES.OK;
    } catch (err) {
      writeErr(`init failed: ${String(err?.message ?? err)}\n`);
      return EXIT_CODES.ERROR;
    }
  }

  if (cmd === "operator") {
    const flags = parseFlags(rest);
    const isHumanTty = Boolean(
      io.isTTY ?? (Boolean(process.stdin?.isTTY) && Boolean(process.stdout?.isTTY)),
    );
    const detectedMarker = HARNESS_MARKERS.find((k) => Boolean(env?.[k]));
    if (!isHumanTty || detectedMarker) {
      writeErr(
        `[AISANITY_GATE:PROTECTED_PATH] 'aisanity operator' requires an interactive human TTY outside agent harnesses${detectedMarker ? ` (detected ${detectedMarker})` : ""}.\n`,
      );
      return EXIT_CODES.ERROR;
    }

    const sub = flags.positionals[0] ?? "";
    const engine = createEngine({ homeDir });
    try {
      if (sub === "unlock") {
        const mins = Number.isFinite(flags.minutes) && flags.minutes > 0 ? flags.minutes : 5;
        const lease = engine.ledger.setOperatorLease({
          durationMs: Math.round(mins * 60_000),
          reason: "cli operator unlock",
        });
        writeOut(
          flags.json
            ? `${JSON.stringify({ ok: true, ...lease })}\n`
            : `Operator lease unlocked for ${mins} minute(s) (until ${new Date(lease.unlockedUntilMs).toISOString()}).\n`,
        );
        return EXIT_CODES.OK;
      }

      if (sub === "lock") {
        engine.ledger.clearOperatorLease();
        writeOut(
          flags.json ? `${JSON.stringify({ ok: true, locked: true })}\n` : "Operator lease locked.\n",
        );
        return EXIT_CODES.OK;
      }

      if (sub === "reset-ledger") {
        engine.ledger.resetLedger({ keepPins: flags.keepPins });
        writeOut(
          flags.json
            ? `${JSON.stringify({ ok: true, reset: true })}\n`
            : "Ledger reset complete.\n",
        );
        return EXIT_CODES.OK;
      }

      writeErr("Usage: aisanity operator <unlock|lock|reset-ledger> [--minutes 5]\n");
      return EXIT_CODES.ERROR;
    } finally {
      engine.close();
    }
  }

  if (cmd === "repair") {
    // Deliberately the most forgiving command in the CLI: it must work when the
    // ledger chain is broken, when the anchor is ahead of the chain, and when
    // the guard itself is throwing. Exit 0 always, and say what it did.
    const flags = parseFlags(rest);
    const targetHome = path.resolve(flags.homeDir ? String(flags.homeDir) : homeDir);
    const done = [];

    if (flags.resetAnchor || flags.anchor) {
      try {
        fs.rmSync(path.join(targetHome, "anchor.json"), { force: true });
        done.push("cleared anchor.json (chain will be trusted as-is)");
      } catch (err) {
        done.push(`anchor clear failed: ${err?.message ?? err}`);
      }
    }

    if (flags.resetLedger || flags.ledger) {
      let removed = 0;
      for (const suffix of ["", "-wal", "-shm"]) {
        try {
          fs.rmSync(path.join(targetHome, `ledger.sqlite${suffix}`), { force: true });
          removed += 1;
        } catch {
          // Absent files are fine.
        }
      }
      done.push(`removed ${removed} ledger file(s); a fresh chain starts on next use`);
    }

    // Always re-sync the anchor to whatever the chain actually contains, so a
    // stale anchor cannot keep refusing work after a repair.
    try {
      const engine = createEngine({ homeDir: targetHome });
      try {
        const chain = engine.ledger.verifyChain();
        done.push(`chain after repair: ${chain.ok ? "ok" : `NOT ok (${chain.reason})`}`);
        if (chain.ok && typeof engine.ledger.reanchor === "function") engine.ledger.reanchor();
      } finally {
        engine.close();
      }
    } catch (err) {
      done.push(`engine probe failed: ${err?.message ?? err}`);
    }

    writeOut(`Ai-Sanity repair:\n- ${done.join("\n- ")}\n`);
    return EXIT_CODES.OK;
  }

  if (cmd === "doctor") {
    const flags = parseFlags(rest);
    const engine = createEngine({ homeDir });
    try {
      const chain = engine.ledger.verifyChain();
      const secretPath = path.join(path.resolve(homeDir), "secret.key");
      const secretSize = fs.existsSync(secretPath) ? fs.statSync(secretPath).size : 0;
      const secretOk = secretSize >= 32;
      const ocRoot = flags.configDir
        ? path.resolve(cwd, flags.configDir)
        : path.join(os.homedir(), ".config", "opencode");
      const ocLoaderPath = path.join(ocRoot, "plugins", "ai-sanity.js");
      const opencodeInstalled = fs.existsSync(ocLoaderPath);
      const observerAgentPath = path.join(ocRoot, "agents", "aisanity-observer.md");
      const observerInstalled = fs.existsSync(observerAgentPath);
      const selftest = runSelfTest();
      const ok = Boolean(chain.ok && secretOk && selftest.ok);
      const report = {
        ok,
        version: VERSION,
        runtime: {
          node: process.versions.node ?? null,
          bun: process.versions.bun ?? null,
        },
        homeDir: engine.ledger.homeDir,
        chain,
        secretKeyBytes: secretSize,
        opencodePlugin: { path: ocLoaderPath, installed: opencodeInstalled },
        observerAgent: { path: observerAgentPath, installed: observerInstalled },
        selftest,
      };

      if (flags.json) {
        writeOut(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        writeOut(
          `Ai-Sanity Doctor: ${ok ? "HEALTHY" : "FAILED"} | chain=${chain.ok ? "ok" : "broken"} (${chain.count} events) | selftest=${selftest.assertions} assertions | opencodeLoader=${opencodeInstalled ? "installed" : "not-installed"}\n`,
        );
      }
      return ok ? EXIT_CODES.OK : EXIT_CODES.ERROR;
    } catch (err) {
      writeErr(`doctor failed: ${String(err?.message ?? err)}\n`);
      return EXIT_CODES.ERROR;
    } finally {
      engine.close();
    }
  }

  const engine = createEngine({ homeDir });
  try {
    if (cmd === "status") {
      const flags = parseFlags(rest);
      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const st = engine.getStatus({ workspaceCwd: cwd, sessionId, agentId, host: "cli" });
      const payload = { ...st, load: st.loadBand };

      if (flags.json) {
        writeOut(`${JSON.stringify(payload, null, 2)}\n`);
      } else {
        writeOut(
          `Ai-Sanity | S=${st.score}/100 (${st.band}) | x=${st.x} c=${st.c} u=${st.u} | load=${st.loadBand} | pins=${st.pinsCount}\n`,
        );
        if (st.staleFiles.length > 0) {
          writeOut(`  Stale files: ${st.staleFiles.join(", ")}\n`);
        }
        if (st.unverifiedFiles.length > 0) {
          writeOut(`  Unverified files: ${st.unverifiedFiles.join(", ")}\n`);
        }
        if (st.agents.length > 0) {
          writeOut(
            `  Active agents (${st.agents.length}): ${st.agents.map((a) => `${a.sessionId}/${a.agentId}[${a.host}]`).join(", ")}\n`,
          );
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "watch") {
      const flags = parseFlags(rest);
      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const isInteractive = Boolean(
        io.isTTY ?? (Boolean(process.stdin?.isTTY) && Boolean(process.stdout?.isTTY)),
      );

      if (flags.once || flags.json || !isInteractive) {
        const snap = engine.getWatchSnapshot({ workspaceCwd: cwd, sessionId, agentId, host: "cli" });
        if (flags.json) {
          writeOut(`${JSON.stringify(snap, null, 2)}\n`);
        } else {
          writeOut(formatWatchHumanReport(snap));
        }
        return EXIT_CODES.OK;
      }

      const refreshMs = Math.max(500, Math.trunc(Number(flags.interval) || 1500));
      await new Promise((resolve) => {
        const render = () => {
          const snap = engine.getWatchSnapshot({ workspaceCwd: cwd, sessionId, agentId, host: "cli" });
          writeOut(`\x1b[2J\x1b[H${formatWatchHumanReport(snap)}\nPress Ctrl+C to exit Watchtower.\n`);
        };
        render();
        const timer = setInterval(render, refreshMs);
        const stop = () => {
          clearInterval(timer);
          process.off("SIGINT", stop);
          process.off("SIGTERM", stop);
          resolve();
        };
        process.on("SIGINT", stop);
        process.on("SIGTERM", stop);
      });
      return EXIT_CODES.OK;
    }

    if (cmd === "incidents") {
      const flags = parseFlags(rest);
      const rows = engine.listIncidents({
        workspaceCwd: cwd,
        sessionId: flags.session || null,
        limit: flags.limit,
      });
      if (flags.json) {
        writeOut(`${JSON.stringify(rows, null, 2)}\n`);
      } else if (rows.length === 0) {
        writeOut("No observer incidents recorded for this workspace.\n");
      } else {
        for (const inc of rows) {
          writeOut(
            `${new Date(inc.ts).toISOString()} [${inc.severity.toUpperCase()}] ${inc.code} (${inc.sessionId}/${inc.agentId}): ${inc.summary}\n  -> Fix: ${inc.action}\n`,
          );
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "brief") {
      const flags = parseFlags(rest);
      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const brief = engine.getBrief({ workspaceCwd: cwd, sessionId, agentId, host: "cli" });
      if (flags.json) {
        writeOut(`${JSON.stringify(brief, null, 2)}\n`);
      } else {
        writeOut(
          `Ai-Sanity Brief | S=${brief.score}/100 (${brief.band}) | load=${brief.loadBand} | pins=${brief.pins.length} | verifiedFiles=${brief.verifiedHotspots.length}\n`,
        );
        if (brief.capsule) {
          writeOut(`${brief.capsule}\n`);
        }
        if (brief.workingMemory) {
          writeOut(`${brief.workingMemory}\n`);
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "recall") {
      const flags = parseFlags(rest);
      const query = flags.positionals.join(" ").trim();
      const res = engine.recall({ workspaceCwd: cwd, query });
      if (flags.json) {
        writeOut(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        writeOut(
          `Recall${res.query ? ` (${res.query})` : ""}: ${res.pins.length} pin(s), ${res.verifiedHotspots.length} verified hotspot(s), ${res.files.length} file(s)\n`,
        );
        for (const p of res.pins) {
          writeOut(`  [${p.kind}:${p.scope}] ${p.content}\n`);
        }
        if (res.verifiedHotspots.length > 0) {
          writeOut(`  [verified] ${res.verifiedHotspots.join(", ")}\n`);
        }
        if (res.files.length > 0) {
          writeOut(`  [files] ${res.files.join(", ")}\n`);
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "pin") {
      const flags = parseFlags(rest);
      const kind = String(flags.positionals[0] ?? "").trim().toLowerCase();
      const content = flags.positionals.slice(1).join(" ").trim();
      if (!["url", "rule", "fact"].includes(kind) || !content) {
        writeErr("Usage: aisanity pin <url|rule|fact> <text...> [--global]\n");
        return EXIT_CODES.ERROR;
      }
      const workspaceId = flags.global ? null : engine.ledger.resolveWorkspace(cwd).workspaceId;
      const row = engine.ledger.addPin({ workspaceId, kind, content, createdBy: "cli" });
      const scope = row.workspace_id ? "workspace" : "global";
      if (flags.json) {
        writeOut(
          `${JSON.stringify({ ok: true, pinId: row.pin_id, kind: row.kind, scope, content: row.content }, null, 2)}\n`,
        );
      } else {
        writeOut(`Pinned #${row.pin_id} [${row.kind}:${scope}] ${row.content}\n`);
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "pins") {
      const flags = parseFlags(rest);
      const { workspaceId } = engine.ledger.resolveWorkspace(cwd);
      const rows = engine.ledger.listPins(workspaceId).map((r) => ({
        pinId: r.pin_id,
        kind: r.kind,
        scope: r.workspace_id ? "workspace" : "global",
        workspaceId: r.workspace_id ?? null,
        content: r.content,
        createdBy: r.created_by,
        createdAt: r.created_at,
      }));
      if (flags.json) {
        writeOut(`${JSON.stringify(rows, null, 2)}\n`);
      } else if (rows.length === 0) {
        writeOut("No active pins.\n");
      } else {
        for (const r of rows) {
          writeOut(`#${r.pinId} [${r.kind}:${r.scope}] ${r.content}\n`);
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "unpin") {
      const flags = parseFlags(rest);
      const pinId = Number(flags.positionals[0]);
      if (!Number.isInteger(pinId) || pinId <= 0) {
        writeErr("Usage: aisanity unpin <id>\n");
        return EXIT_CODES.ERROR;
      }
      const removed = engine.ledger.removePin(pinId);
      if (!removed) {
        writeErr(`Pin #${pinId} not found.\n`);
        return EXIT_CODES.ERROR;
      }
      writeOut(`Unpinned #${pinId}.\n`);
      return EXIT_CODES.OK;
    }

    if (cmd === "heal") {
      const flags = parseFlags(rest);
      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const { workspaceId } = engine.ledger.resolveWorkspace(cwd);
      const beforeObs = new Map(
        engine.ledger
          .listObservations(workspaceId, sessionId, agentId)
          .map((row) => [
            String(row.rel_path),
            { size: Number(row.obs_size), lines: Number(row.obs_lines) },
          ]),
      );
      const healed = engine.healAgent({ workspaceCwd: cwd, sessionId, agentId, host: "cli" });
      const enrichedFiles = healed.syncedFiles.map((f) => {
        const prev = beforeObs.get(f.relPath) ?? { size: 0, lines: 0 };
        const nextRow = engine.ledger.getObservation(workspaceId, sessionId, agentId, f.relPath);
        return {
          ...f,
          prevSize: prev.size,
          nextSize: nextRow ? Number(nextRow.obs_size) : 0,
          prevLines: prev.lines,
          nextLines: nextRow ? Number(nextRow.obs_lines) : 0,
        };
      });
      const remainingSteps = [];
      if (healed.vitals.c > 0 || healed.vitals.u > 0) {
        remainingSteps.push(
          "Run 'aisanity verify -- <test-cmd>' to clear consecutive errors (c) and unverified mutations (u).",
        );
      }

      if (flags.json) {
        writeOut(
          `${JSON.stringify({ ok: true, syncedFiles: enrichedFiles, vitals: healed.vitals, remainingSteps }, null, 2)}\n`,
        );
      } else {
        writeOut(
          `Healed ${enrichedFiles.length} stale observation(s) | S=${healed.vitals.score}/100 (${healed.vitals.band}) | x=${healed.vitals.x} c=${healed.vitals.c} u=${healed.vitals.u}\n`,
        );
        for (const f of enrichedFiles) {
          writeOut(
            `  [${f.status}] ${f.relPath}: bytes ${f.prevSize}->${f.nextSize}, lines ${f.prevLines}->${f.nextLines}, digest ${f.prevDigest.slice(0, 15)}->${f.nextDigest.slice(0, 15)}\n`,
          );
        }
        for (const step of remainingSteps) {
          writeOut(`  Next: ${step}\n`);
        }
      }
      return EXIT_CODES.OK;
    }

    if (cmd === "handoff-check") {
      const flags = parseFlags(rest);
      const hc = engine.handoffCheck(cwd);
      if (flags.json) {
        writeOut(`${JSON.stringify(hc, null, 2)}\n`);
      } else if (hc.ok) {
        writeOut("Handoff check PASSED (0 unverified mutations).\n");
      } else {
        writeErr(`Handoff check FAILED (${hc.unverifiedMutations.length} unverified mutation(s)):\n`);
        for (const m of hc.unverifiedMutations) {
          writeErr(`  - ${m.relPath} (session=${m.sessionId}, agent=${m.agentId}, seq=${m.seq})\n`);
        }
      }
      return hc.ok ? EXIT_CODES.OK : EXIT_CODES.UNVERIFIED_HANDOFF;
    }

    if (cmd === "verify") {
      const { head, tail } = splitDashDash(rest);
      const flags = parseFlags(head);
      const cmdArgs = tail;
      if (cmdArgs.length === 0) {
        writeErr("Usage: aisanity verify -- <cmd...>\n");
        return EXIT_CODES.ERROR;
      }

      const chain = engine.ledger.verifyChain();
      if (!chain.ok) {
        writeErr(
          `[AISANITY_GATE:${GATE_CODES.TAMPERED}] Ledger integrity verification failed (${chain.reason}).\n`,
        );
        return EXIT_CODES.SANITY_LOCK;
      }

      const cmdDisplay = cmdArgs.join(" ");
      if (
        !engine.ledger.hasActiveOperatorLease() &&
        referencesProtectedVerifyTarget(cmdDisplay, engine.ledger.homeDir)
      ) {
        writeErr(
          `[AISANITY_GATE:${GATE_CODES.PROTECTED_PATH}] Verification command may not access protected Ai-Sanity paths.\n`,
        );
        return EXIT_CODES.SANITY_LOCK;
      }

      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const child = runChildCommand(cmdArgs, { cwd, env: childEnv });
      if (child.stdout && child.stdout.length > 0) writeOut(child.stdout.toString("utf8"));
      if (child.stderr && child.stderr.length > 0) writeErr(child.stderr.toString("utf8"));
      if (child.error) {
        writeErr(`${child.error.message}\n`);
      }

      const exitCode = child.status ?? (child.error ? 1 : 0);
      const byteEstimate = (child.stdout?.length ?? 0) + (child.stderr?.length ?? 0);
      const { workspaceId } = engine.ledger.resolveWorkspace(cwd);
      engine.ledger.ensureAgentSession({ workspaceId, sessionId, agentId, host: "cli" });

      // Only a genuine verification command may certify work. `aisanity verify
      // -- <anything>` must not become a way for an agent to mutate freely and
      // then clear its own unverified debt. A non-verification payload still
      // runs (and still returns its exit code), but is recorded as tool_ok.
      const isVerify = isVerificationCommand(cmdDisplay);
      const kind = isVerify ? (exitCode === 0 ? "verify_pass" : "verify_fail") : "tool_ok";
      if (isVerify) {
        engine.ledger.appendEvent({
          workspaceId,
          sessionId,
          agentId,
          kind,
          toolName: "verify",
          byteEstimate,
          payload: {
            command: cmdDisplay,
            exitCode,
          },
        });
      } else {
        engine.ledger.appendEvent({
          workspaceId,
          sessionId,
          agentId,
          kind,
          toolName: "verify",
          byteEstimate,
          payload: {
            command: cmdDisplay,
            exitCode,
            note: "recorded as tool_ok: payload is not a recognised verification command",
          },
        });
        writeErr(
          "aisanity: command is not a recognised verification command; recorded as tool_ok (unverified debt NOT cleared).\n",
        );
      }
      return exitCode;
    }

    if (cmd === "exec") {
      const { head, tail } = splitDashDash(rest);
      const flags = parseFlags(head);
      const cmdArgs = tail;
      if (cmdArgs.length === 0) {
        writeErr("Usage: aisanity exec -- <cmd...>\n");
        return EXIT_CODES.ERROR;
      }

      const sessionId = flags.session || env?.AISANITY_SESSION || "default";
      const agentId = flags.agent || env?.AISANITY_AGENT || "main";
      const cmdDisplay = cmdArgs.join(" ");

      try {
        engine.beforeTool({
          workspaceCwd: cwd,
          sessionId,
          agentId,
          host: "cli",
          toolName: "bash",
          input: { command: cmdDisplay },
        });
      } catch (err) {
        if (err instanceof SanityGateError) {
          writeErr(`${err.message}\n`);
          return EXIT_CODES.SANITY_LOCK;
        }
        throw err;
      }

      const child = runChildCommand(cmdArgs, { cwd, env: childEnv });
      if (child.stdout && child.stdout.length > 0) writeOut(child.stdout.toString("utf8"));
      if (child.stderr && child.stderr.length > 0) writeErr(child.stderr.toString("utf8"));
      if (child.error) {
        writeErr(`${child.error.message}\n`);
      }

      const exitCode = child.status ?? (child.error ? 1 : 0);
      const byteEstimate = (child.stdout?.length ?? 0) + (child.stderr?.length ?? 0);
      engine.afterTool({
        workspaceCwd: cwd,
        sessionId,
        agentId,
        host: "cli",
        toolName: "bash",
        input: { command: cmdDisplay },
        exitCode,
        status: exitCode === 0 ? "completed" : "error",
        errorText: exitCode !== 0 ? `exit code ${exitCode}` : undefined,
        byteEstimate,
      });
      return exitCode;
    }

    writeErr(`Unknown command '${cmd}'. Run 'aisanity --help' for usage.\n`);
    return EXIT_CODES.ERROR;
  } finally {
    engine.close();
  }
}
