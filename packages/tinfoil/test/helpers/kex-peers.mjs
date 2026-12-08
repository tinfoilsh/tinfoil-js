/**
 * Starts, under Node, the three servers that the key exchange tests run
 * against, for a runtime whose own TLS server can't be limited to a set of
 * groups (Deno's ignores `ecdhCurve`): one that accepts only TLS 1.3 with
 * X25519MLKEM768, one that accepts only TLS 1.2, and one that accepts only
 * TLS 1.3 with classical groups. Each serves HTTP and WebSocket upgrades on
 * the package's test certificate. Prints one JSON line with the ports, then
 * a line `seen <server> <path>` for every request or upgrade that reaches a
 * server. Exits when its stdin closes.
 * Run with: node test/helpers/kex-peers.mjs
 */
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { WebSocketServer } from "ws";

const key = readFileSync(new URL("../fixtures/ws-test-key.pem", import.meta.url));
const cert = readFileSync(new URL("../fixtures/ws-test-cert.pem", import.meta.url));

const peers = {
  hybrid: { minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" },
  tls12: { maxVersion: "TLSv1.2" },
  classical: { minVersion: "TLSv1.3", ecdhCurve: "X25519:P-256:P-384" },
};

const ports = {};
for (const [name, options] of Object.entries(peers)) {
  const server = createServer({ key, cert, ...options }, (req, res) => {
    process.stdout.write(`seen ${name} ${req.url}\n`);
    res.end("ok");
  });
  new WebSocketServer({ server }).on("connection", (socket, req) => {
    process.stdout.write(`seen ${name} ws ${req.url}\n`);
    socket.close();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  server.unref();
  ports[name] = server.address().port;
}
process.stdout.write(`${JSON.stringify(ports)}\n`);
process.stdin.resume();
process.stdin.on("end", () => process.exit(0));
