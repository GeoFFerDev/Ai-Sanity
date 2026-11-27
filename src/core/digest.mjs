import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAX_FULL_HASH_BYTES = 8 * 1024 * 1024; // 8,388,608 bytes (8 MB)
const BOUNDARY_CHUNK_BYTES = 65_536; // 64 KB

const ALWAYS_IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  "__pycache__",
]);

export function stripBom(text) {
  if (typeof text !== "string") {
    text = Buffer.isBuffer(text) ? text.toString("utf8") : String(text ?? "");
  }
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function canonicalizePath(inputPath) {
  const resolved = path.resolve(String(inputPath));
  const missingSegments = [];
  let cur = resolved;
  let realBase = cur;

  while (true) {
    try {
      realBase = fs.realpathSync.native(cur);
      break;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) {
        realBase = cur;
        break;
      }
      missingSegments.unshift(path.basename(cur));
      cur = parent;
    }
  }

  const joined = missingSegments.length > 0 ? path.join(realBase, ...missingSegments) : realBase;
  let norm = joined.replace(/\\/g, "/");
  norm = norm.replace(/^\/\/\?\/([A-Za-z]:)/, "$1");
  norm = norm.replace(/^([a-z]):/, (_, drive) => `${drive.toUpperCase()}:`);
  if (!/^(?:\/|[A-Z]:\/)$/.test(norm)) {
    norm = norm.replace(/\/+$/, "");
  }
  return norm;
}

export function toWorkspaceRelPath(workspaceCanon, targetPath) {
  if (!workspaceCanon || !targetPath) return null;
  const ws = canonicalizePath(workspaceCanon);
  const target = canonicalizePath(targetPath);
  if (target === ws) return "";
  const prefix = ws.endsWith("/") ? ws : `${ws}/`;
  if (!target.startsWith(prefix)) {
    return null;
  }
  return target.slice(prefix.length);
}

function globBodyToRegex(pattern) {
  let out = "";
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
          continue;
        }
        out += ".*";
        i += 2;
        continue;
      }
      out += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      out += "[^/]";
      i += 1;
      continue;
    }
    if ("\\^$.|+()[]{}".includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
    i += 1;
  }
  return out;
}

function compileGitignoreRule(rawLine) {
  let line = rawLine.replace(/\r$/, "");
  if (!line || line.trimStart().startsWith("#")) return null;
  line = line.replace(/(?<!\\)\s+$/, "").replace(/\\ /g, " ");
  if (!line) return null;

  let negated = false;
  if (line.startsWith("!")) {
    negated = true;
    line = line.slice(1);
  }
  if (!line) return null;

  let dirOnly = false;
  if (line.endsWith("/")) {
    dirOnly = true;
    line = line.replace(/\/+$/, "");
  }
  if (!line) return null;

  let anchored = false;
  if (line.startsWith("/")) {
    anchored = true;
    line = line.replace(/^\/+/, "");
  }
  if (line.includes("/")) {
    anchored = true;
  }

  const globRegex = globBodyToRegex(line);
  const prefix = anchored ? "^" : "(?:^|/)";
  const suffix = dirOnly ? "(?:/|$)" : "(?:/.*|$)";
  return {
    negated,
    regex: new RegExp(`${prefix}${globRegex}${suffix}`),
  };
}

export function loadIgnoreMatcher(workspaceCanon) {
  const rules = [];
  if (workspaceCanon) {
    const gitignorePath = path.join(workspaceCanon, ".gitignore");
    try {
      const raw = stripBom(fs.readFileSync(gitignorePath, "utf8"));
      for (const line of raw.split(/\r?\n/)) {
        const compiled = compileGitignoreRule(line);
        if (compiled) rules.push(compiled);
      }
    } catch {
      // Missing or unreadable .gitignore falls back to built-in exclusions.
    }
  }

  return function isIgnored(relPath) {
    const norm = String(relPath ?? "")
      .replace(/\\/g, "/")
      .replace(/^(?:\.\/)+/, "")
      .replace(/^\/+/, "")
      .replace(/\/+$/, "");
    if (!norm) return false;

    const segments = norm.split("/");
    for (const seg of segments) {
      if (ALWAYS_IGNORED_DIRS.has(seg)) return true;
    }

    const base = segments[segments.length - 1];
    if (base.startsWith("~$") || base.endsWith(".tmp")) {
      return true;
    }

    let ignored = false;
    for (const rule of rules) {
      if (rule.regex.test(norm)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  };
}

export function computeFileDigest(absPath, cachedRow = null) {
  let st;
  try {
    st = fs.statSync(absPath, { bigint: true });
  } catch (err) {
    if (err && (err.code === "ENOENT" || err.code === "ENOTDIR")) {
      return {
        exists: false,
        size: 0,
        mtimeNs: "0",
        digest: "missing",
        lineCount: 0,
        fromCache: false,
      };
    }
    throw err;
  }

  const size = Number(st.size);
  const mtimeNs = String(st.mtimeNs);

  if (cachedRow && typeof cachedRow === "object") {
    const cachedSize = cachedRow.size;
    const cachedMtimeNs = cachedRow.mtime_ns ?? cachedRow.mtimeNs;
    const cachedDigest = cachedRow.digest;
    const cachedLineCount = cachedRow.line_count ?? cachedRow.lineCount;
    if (
      cachedDigest &&
      cachedDigest !== "missing" &&
      cachedSize !== undefined &&
      cachedMtimeNs !== undefined &&
      cachedLineCount !== undefined &&
      Number(cachedSize) === size &&
      String(cachedMtimeNs) === mtimeNs
    ) {
      return {
        exists: true,
        size,
        mtimeNs,
        digest: String(cachedDigest),
        lineCount: Number(cachedLineCount),
        fromCache: true,
      };
    }
  }

  if (size <= MAX_FULL_HASH_BYTES) {
    const buf = fs.readFileSync(absPath);
    let lineCount = 0;
    for (let i = 0; i < buf.length; i++) {
      if (buf[i] === 0x0a) lineCount++;
    }
    const hex = crypto.createHash("sha256").update(buf).digest("hex");
    return {
      exists: true,
      size: buf.length,
      mtimeNs,
      digest: `sha256:${hex}`,
      lineCount,
      fromCache: false,
    };
  }

  const sizeBuf = Buffer.alloc(8);
  sizeBuf.writeBigUInt64BE(BigInt(size));
  const headBuf = Buffer.allocUnsafe(BOUNDARY_CHUNK_BYTES);
  const tailBuf = Buffer.allocUnsafe(BOUNDARY_CHUNK_BYTES);

  const fd = fs.openSync(absPath, "r");
  try {
    const headRead = fs.readSync(fd, headBuf, 0, BOUNDARY_CHUNK_BYTES, 0);
    const tailRead = fs.readSync(fd, tailBuf, 0, BOUNDARY_CHUNK_BYTES, size - BOUNDARY_CHUNK_BYTES);
    const hash = crypto.createHash("sha256");
    hash.update(sizeBuf);
    hash.update(headBuf.subarray(0, headRead));
    hash.update(tailBuf.subarray(0, tailRead));
    return {
      exists: true,
      size,
      mtimeNs,
      digest: `bound64k:${size}:${hash.digest("hex")}`,
      lineCount: -1,
      fromCache: false,
    };
  } finally {
    fs.closeSync(fd);
  }
}
