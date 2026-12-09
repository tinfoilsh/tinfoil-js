/**
 * TLS 1.3 on pinned connections under Deno, against servers that Node runs
 * (Deno's own TLS server can't be limited to a set of groups): a pinned
 * request or WebSocket reaches a server that accepts TLS 1.3 with
 * `X25519MLKEM768`, and fails in the handshake, with nothing sent, against
 * one that accepts only TLS 1.2. Deno doesn't apply the key exchange groups
 * that a connection asks for, so a server that accepts TLS 1.3 with only
 * classical groups is still reached; the last test records that, so that it
 * fails once Deno starts applying them.
 * Run with: deno test -A --no-check --unstable-sloppy-imports test/kex.deno.ts
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { createEnclaveHTTPClient, type EnclaveHTTPClient } from "../src/enclave-client.js";
import { NetworkError } from "../src/errors.js";
import type { Fetch, PinnedWebSocket } from "../src/options.js";
import { createWebSocket } from "../src/websocket.js";
import { verifiedReport } from "./helpers/report.js";
import { TEST_CERT, TEST_PIN } from "./helpers/tls-server.js";

/** The part of Deno's test API that this file uses; the package's type check runs without Deno's types. */
declare const Deno: {
  test(name: string, options: { sanitizeResources: boolean; sanitizeOps: boolean }, fn: (t: { step(name: string, fn: () => Promise<void>): Promise<boolean> }) => Promise<void>): void;
};

type Name = "hybrid" | "tls12" | "classical";

/** The servers that Node runs, and the paths that reached each. */
async function startPeers(): Promise<{ ports: Record<Name, number>; seen: Record<Name, string[]>; stop: () => Promise<void> }> {
  const child = spawn("node", [fileURLToPath(new URL("./helpers/kex-peers.mjs", import.meta.url))], { stdio: ["pipe", "pipe", "inherit"] });
  const seen: Record<Name, string[]> = { hybrid: [], tls12: [], classical: [] };
  const lines = createInterface({ input: child.stdout! });
  const ports = await new Promise<Record<Name, number>>((resolve, reject) => {
    child.once("exit", (code) => reject(new Error(`peer servers exited with ${code}`)));
    lines.on("line", (line) => {
      const match = /^seen (\w+) (.*)$/.exec(line);
      if (match !== null) seen[match[1] as Name].push(match[2]!);
      else resolve(JSON.parse(line) as Record<Name, number>);
    });
  });
  return {
    ports,
    seen,
    stop: () =>
      new Promise((resolve) => {
        child.once("exit", () => resolve());
        child.stdin!.end();
      }),
  };
}

const documentFetch: Fetch = async () => new Response(new Uint8Array([1]));

function client(port: number): Promise<EnclaveHTTPClient> {
  const verifier = {
    checkPinVerifiability: () => {},
    verifyV3At: async () =>
      verifiedReport({
        cryptoMaterial: [{ id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: TEST_PIN }, { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "cd".repeat(32) }],
        tlsPublicKeyFP: TEST_PIN,
        hpkePublicKey: "cd".repeat(32),
        hpkePublicKeyFormat: "https://tinfoil.sh/key/x25519-hpke/v1",
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      }),
  };
  return createEnclaveHTTPClient(`localhost:${port}`, { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "tls" } }, { verifier: verifier as never, documentFetch, tls: { ca: TEST_CERT } });
}

function opened(socket: PinnedWebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.addEventListener("open", () => resolve(), { once: true });
    socket.addEventListener("error", (event) => reject(event.error ?? new Error(event.message ?? "error")), { once: true });
  });
}

/** Lets the line that reports a request that reached a server arrive before the test checks for it. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 200));

Deno.test("pinned connections under Deno", { sanitizeResources: false, sanitizeOps: false }, async (t) => {
  assert.ok(readFileSync(new URL("./fixtures/ws-test-cert.pem", import.meta.url)).length > 0);
  const { ports, seen, stop } = await startPeers();
  try {
    await t.step("a request reaches a server that accepts TLS 1.3 with X25519MLKEM768 only", async () => {
      const c = await client(ports.hybrid);
      const res = await c.fetch(`https://localhost:${ports.hybrid}/v1/models`);
      assert.equal(await res.text(), "ok");
      await c.close();
      await settle();
      assert.ok(seen.hybrid.includes("/v1/models"));
    });

    await t.step("a request to a server that accepts only TLS 1.2 fails with a NetworkError, and sends nothing", async () => {
      const c = await client(ports.tls12);
      const err = await c.fetch(`https://localhost:${ports.tls12}/v1/models`).catch((e: unknown) => e);
      await c.close();
      assert.ok(err instanceof NetworkError, String(err));
      await settle();
      assert.deepEqual(seen.tls12, []);
    });

    await t.step("a WebSocket opens to a server that accepts TLS 1.3 with X25519MLKEM768 only", async () => {
      const c = await client(ports.hybrid);
      const socket = await createWebSocket(c, "/ws");
      await opened(socket);
      socket.close();
      await c.close();
      await settle();
      assert.ok(seen.hybrid.includes("ws /ws"));
    });

    await t.step("a WebSocket to a server that accepts only TLS 1.2 fails in the handshake, and sends nothing", async () => {
      const c = await client(ports.tls12);
      const socket = await createWebSocket(c, "/ws");
      assert.equal(await opened(socket).then(() => "opened", () => "failed"), "failed");
      await c.close();
      await settle();
      assert.deepEqual(seen.tls12, []);
    });

    await t.step("a request still reaches a server that accepts TLS 1.3 with only classical groups, as Deno doesn't apply the groups", async () => {
      const c = await client(ports.classical);
      const res = await c.fetch(`https://localhost:${ports.classical}/v1/models`);
      assert.equal(await res.text(), "ok");
      await c.close();
    });
  } finally {
    await stop();
  }
});
