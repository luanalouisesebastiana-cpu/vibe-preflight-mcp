#!/usr/bin/env node
/**
 * Smoke test: boots the built MCP server over stdio, performs the JSON-RPC
 * handshake (initialize + notifications/initialized), lists tools and calls
 * scan_red_flags on the vulnerable fixture. Proves the protocol end to end.
 * Usage: npm run build && npm run smoke
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const server = spawn("node", [path.join(root, "dist", "index.js")], {
  stdio: ["pipe", "pipe", "inherit"],
});

const pending = new Map();
let buffer = "";
server.stdout.on("data", (chunk) => {
  buffer += chunk.toString();
  let idx;
  while ((idx = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    } catch {
      /* non-JSON line on stdout — ignore */
    }
  }
});

function send(obj) {
  server.stdin.write(JSON.stringify(obj) + "\n");
}
function request(id, method, params) {
  return new Promise((resolve, reject) => {
    pending.set(id, resolve);
    send({ jsonrpc: "2.0", id, method, params });
    setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 15_000);
  });
}

try {
  const init = await request(1, "initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "smoke-test", version: "0.0.0" },
  });
  console.log("initialize ->", init.result?.serverInfo?.name, init.result?.serverInfo?.version);

  send({ jsonrpc: "2.0", method: "notifications/initialized" });

  const list = await request(2, "tools/list", {});
  const names = (list.result?.tools ?? []).map((t) => t.name);
  console.log("tools/list ->", names.join(", "));
  const expected = ["scan_secrets", "scan_red_flags", "check_db_policies", "probe_exposure", "generate_report"];
  const missing = expected.filter((n) => !names.includes(n));
  if (missing.length) throw new Error("missing tools: " + missing.join(", "));

  const call = await request(3, "tools/call", {
    name: "scan_red_flags",
    arguments: { target: path.join(root, "fixtures", "vuln-app") },
  });
  const text = call.result?.content?.[0]?.text ?? "";
  const parsed = JSON.parse(text);
  console.log(
    `tools/call scan_red_flags -> ${parsed.findings.length} findings; checks: ` +
      [...new Set(parsed.findings.map((f) => f.check_id))].sort().join(", "),
  );
  if (!parsed.findings.some((f) => f.check_id === 5)) {
    throw new Error("expected a check #5 finding on the vuln fixture");
  }
  console.log("SMOKE PASS");
} catch (err) {
  console.error("SMOKE FAIL:", err.message);
  process.exitCode = 1;
} finally {
  server.kill();
}
