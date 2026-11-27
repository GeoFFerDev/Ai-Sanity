import os from "node:os";
import path from "node:path";
import { stripBom } from "../core/digest.mjs";
import { createEngine } from "../core/guards.mjs";

const MCP_TOOLS = Object.freeze([
  {
    name: "vitals",
    description: "Get agent sanity score (S,x,c,u), pins, and optional recall.",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: { type: "string" },
        agentId: { type: "string" },
        query: { type: "string" },
        brief: { type: "boolean" },
        cwd: { type: "string" },
      },
    },
  },
  {
    name: "pin",
    description: "Pin critical url, rule, or fact against compaction.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["url", "rule", "fact"] },
        content: { type: "string" },
        global: { type: "boolean" },
        cwd: { type: "string" },
      },
      required: ["kind", "content"],
    },
  },
  {
    name: "heal",
    description: "Re-sync stale file observations to disk state.",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: { type: "string" },
        agentId: { type: "string" },
        cwd: { type: "string" },
      },
    },
  },
  {
    name: "handoff_check",
    description: "Check workspace for unverified file mutations.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string" },
      },
    },
  },
]);

function resolveHomeDir(homeDir) {
  return homeDir || process.env.AISANITY_HOME || path.join(os.homedir(), ".ai-sanity");
}

export function handleMcpMessage(engine, msg, defaultCwd = process.cwd()) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }

  const method = String(msg.method ?? "");
  if (msg.id === undefined || method.startsWith("notifications/")) {
    return null;
  }

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: msg.params?.protocolVersion || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "ai-sanity", version: "0.1.0" },
      },
    };
  }

  if (method === "ping") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {},
    };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const toolName = String(msg.params?.name ?? "");
    const args =
      msg.params?.arguments && typeof msg.params.arguments === "object"
        ? msg.params.arguments
        : {};
    const cwd = args.cwd || defaultCwd || process.cwd();
    const sessionId = args.sessionId || "default";
    const agentId = args.agentId || "main";

    try {
      if (toolName === "vitals") {
        const base = args.brief
          ? engine.getBrief({ workspaceCwd: cwd, sessionId, agentId, host: "mcp" })
          : engine.getStatus({ workspaceCwd: cwd, sessionId, agentId, host: "mcp" });
        const st =
          typeof args.query === "string" && args.query.trim().length > 0
            ? { ...base, recall: engine.recall({ workspaceCwd: cwd, query: args.query }) }
            : base;
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: JSON.stringify(st) }] },
        };
      }

      if (toolName === "pin") {
        const kind = String(args.kind ?? "").trim();
        const content = String(args.content ?? "").trim();
        if (!["url", "rule", "fact"].includes(kind) || !content) {
          return {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              isError: true,
              content: [
                {
                  type: "text",
                  text: "Invalid pin arguments: kind (url|rule|fact) and non-empty content required.",
                },
              ],
            },
          };
        }
        const workspaceId = args.global ? null : engine.ledger.resolveWorkspace(cwd).workspaceId;
        const row = engine.ledger.addPin({ workspaceId, kind, content, createdBy: agentId });
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: true,
                  pinId: row.pin_id,
                  kind: row.kind,
                  scope: row.workspace_id ? "workspace" : "global",
                  content: row.content,
                }),
              },
            ],
          },
        };
      }

      if (toolName === "heal") {
        const healed = engine.healAgent({ workspaceCwd: cwd, sessionId, agentId, host: "mcp" });
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: JSON.stringify(healed) }] },
        };
      }

      if (toolName === "handoff_check") {
        const hc = engine.handoffCheck(cwd);
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: JSON.stringify(hc) }] },
        };
      }

      return {
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32602, message: `Unknown tool: ${toolName}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          isError: true,
          content: [{ type: "text", text: String(err?.message ?? err) }],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startMcpServer({
  homeDir,
  cwd = process.cwd(),
  inputStream = process.stdin,
  outputStream = process.stdout,
} = {}) {
  const engine = createEngine({ homeDir: resolveHomeDir(homeDir) });
  let buf = Buffer.alloc(0);
  let closed = false;
  let resolveDone;
  const done = new Promise((resolve) => {
    resolveDone = resolve;
  });

  function sendReply(resp, framing) {
    if (!resp || closed) return;
    const json = JSON.stringify(resp);
    if (framing === "header") {
      const body = Buffer.from(json, "utf8");
      outputStream.write(`Content-Length: ${body.length}\r\n\r\n`);
      outputStream.write(body);
    } else {
      outputStream.write(`${json}\n`);
    }
  }

  function dispatchJsonText(rawText, framing) {
    let parsed;
    try {
      parsed = JSON.parse(stripBom(rawText));
    } catch {
      sendReply(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        framing,
      );
      return;
    }

    if (Array.isArray(parsed)) {
      const batchReplies = [];
      for (const item of parsed) {
        const r = handleMcpMessage(engine, item, cwd);
        if (r) batchReplies.push(r);
      }
      if (batchReplies.length > 0) {
        sendReply(batchReplies, framing);
      }
      return;
    }

    const reply = handleMcpMessage(engine, parsed, cwd);
    if (reply) {
      sendReply(reply, framing);
    }
  }

  function drainBuffer(flushTrailingLine = false) {
    while (buf.length > 0 && !closed) {
      let startIdx = 0;
      while (
        startIdx < buf.length &&
        (buf[startIdx] === 0x20 ||
          buf[startIdx] === 0x09 ||
          buf[startIdx] === 0x0d ||
          buf[startIdx] === 0x0a)
      ) {
        startIdx += 1;
      }
      if (startIdx >= buf.length) {
        buf = Buffer.alloc(0);
        break;
      }
      if (startIdx > 0) {
        buf = buf.subarray(startIdx);
      }

      const first = buf[0];
      // Newline-delimited JSON frame (starts with '{', '[', or UTF-8 BOM EF BB BF)
      if (
        first === 0x7b ||
        first === 0x5b ||
        (buf.length >= 3 && first === 0xef && buf[1] === 0xbb && buf[2] === 0xbf)
      ) {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) {
          if (flushTrailingLine) {
            const tail = buf.toString("utf8").trim();
            buf = Buffer.alloc(0);
            if (tail) dispatchJsonText(tail, "line");
          }
          break;
        }
        const lineText = buf.subarray(0, nlIdx).toString("utf8").trim();
        buf = buf.subarray(nlIdx + 1);
        if (lineText) {
          dispatchJsonText(lineText, "line");
        }
        continue;
      }

      // Content-Length header frame
      const crlfEnd = buf.indexOf("\r\n\r\n");
      const lfEnd = buf.indexOf("\n\n");
      let headerEnd = -1;
      let sepLen = 4;
      if (crlfEnd !== -1 && (lfEnd === -1 || crlfEnd <= lfEnd)) {
        headerEnd = crlfEnd;
        sepLen = 4;
      } else if (lfEnd !== -1) {
        headerEnd = lfEnd;
        sepLen = 2;
      }

      if (headerEnd === -1) {
        break;
      }

      const headerStr = buf.subarray(0, headerEnd).toString("ascii");
      const lenMatch = headerStr.match(/content-length\s*:\s*(\d+)/i);
      if (!lenMatch) {
        buf = buf.subarray(headerEnd + sepLen);
        sendReply(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Missing Content-Length header" },
          },
          "header",
        );
        continue;
      }

      const contentLength = Number(lenMatch[1]);
      const frameEnd = headerEnd + sepLen + contentLength;
      if (buf.length < frameEnd) {
        break;
      }

      const bodyText = buf.subarray(headerEnd + sepLen, frameEnd).toString("utf8");
      buf = buf.subarray(frameEnd);
      dispatchJsonText(bodyText, "header");
    }
  }

  function onData(chunk) {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    buf = buf.length === 0 ? bufChunk : Buffer.concat([buf, bufChunk]);
    drainBuffer(false);
  }

  function closeServer() {
    if (closed) return;
    drainBuffer(true);
    closed = true;
    inputStream.off?.("data", onData);
    inputStream.off?.("end", closeServer);
    inputStream.off?.("close", closeServer);
    inputStream.off?.("error", closeServer);
    engine.close();
    resolveDone();
  }

  inputStream.on("data", onData);
  inputStream.on("end", closeServer);
  inputStream.on("close", closeServer);
  inputStream.on("error", closeServer);
  if (typeof inputStream.resume === "function") {
    inputStream.resume();
  }

  return {
    engine,
    close: closeServer,
    done,
  };
}
