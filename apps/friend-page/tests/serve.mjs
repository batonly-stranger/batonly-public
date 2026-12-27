// A small static server for the browser test: it serves a built page from
// 127.0.0.1 over HTTPS with the headers of its `_headers` file, as the host
// does, and answers 404 for anything that is not a file of the build. A page
// other than index.html is served at its name without .html (/terms). HTTPS
// because the policy's upgrade-insecure-requests sends WebKit to https for
// the page's own files. The key is made for each run by Node (P-256 as a
// named curve) and the self-signed certificate by openssl, in a temporary
// folder that is removed at once. Not openssl's own -newkey: the LibreSSL that
// macOS ships as /usr/bin/openssl writes that EC key with explicit curve
// parameters, which browsers refuse in the handshake (ERR_SSL_PROTOCOL_ERROR,
// PR 1564's first CI run on the self-hosted Mac). Tests only.

import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize, sep } from "node:path";
import { parseHeadersFile } from "../deploy/headers.mjs";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

/**
 * @param {string} dist
 * @param {{ https?: boolean, extraHeaders?: [string, string][] }} [options]
 *   https: false serves plain HTTP (the unit tests of deploy/check-live.mjs,
 *   which use Node's fetch); extraHeaders are added to every answer.
 * @returns {Promise<{ origin: string, close: () => Promise<void> }>}
 */
export function serveDist(dist, { https = true, extraHeaders = [] } = {}) {
  const { set } = parseHeadersFile(readFileSync(join(dist, "_headers"), "utf8"));
  /** @type {import("node:http").RequestListener} */
  const handler = (req, res) => {
    let path = decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname);
    if (path === "/") path = "/index.html";
    // As the host does: a page is served without its .html (the terms pages,
    // C75: /terms, /beta-terms, /privacy).
    else if (/^\/[^/.]+$/.test(path)) path = `${path}.html`;
    const file = normalize(join(dist, path));
    const ok = file.startsWith(dist + sep) && !path.includes("/_headers");
    let body = null;
    try {
      if (ok && statSync(file).isFile()) body = readFileSync(file);
    } catch {
      body = null;
    }
    for (const [k, v] of [...set, ...extraHeaders]) res.setHeader(k, v);
    if (body === null) {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      res.end("not found");
      return;
    }
    const ext = file.slice(file.lastIndexOf("."));
    res.writeHead(200, { "content-type": TYPES[/** @type {keyof typeof TYPES} */ (ext)] ?? "application/octet-stream" });
    res.end(body);
  };
  const server = https ? createHttpsServer(selfSigned(), handler) : createHttpServer(handler);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        origin: `${https ? "https" : "http"}://127.0.0.1:${port}`,
        close: () => new Promise((r) => {
          server.closeAllConnections();
          server.close(() => r());
        }),
      });
    });
  });
}

/**
 * A P-256 key (Node) and a one-day certificate for 127.0.0.1 (openssl, either
 * OpenSSL or LibreSSL).
 */
function selfSigned() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const key = privateKey.export({ type: "pkcs8", format: "pem" });
  const dir = mkdtempSync(join(tmpdir(), "friend-page-tls-"));
  try {
    writeFileSync(join(dir, "key.pem"), key, { mode: 0o600 });
    execFileSync("openssl", ["req", "-x509", "-new", "-key", join(dir, "key.pem"), "-sha256", "-days", "1",
      "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
      "-out", join(dir, "cert.pem")], { stdio: "ignore" });
    return { key, cert: readFileSync(join(dir, "cert.pem")) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
