/**
 * TLS 1.3 and the hybrid post-quantum key exchange on pinned connections
 * under Bun, against local servers that each accept one kind of handshake:
 * a pinned request or WebSocket reaches a server that accepts TLS 1.3 with
 * `X25519MLKEM768`, and fails in the handshake, with nothing sent, against
 * one that accepts only TLS 1.2 or only classical groups; a caller's own
 * `tls` fetch option doesn't weaken the pinned connection; and the
 * attestation fetch, which isn't pinned, still reaches the classical server.
 * Run with: bun test test/kex.bun.ts
 */
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type Server, type ServerOptions } from "node:https";
import type { AddressInfo } from "node:net";
import { WebSocketServer } from "ws";
import { createEnclaveHTTPClient, type EnclaveHTTPClient } from "../src/enclave-client.js";
import { NetworkError } from "../src/errors.js";
import type { Fetch, PinnedWebSocket } from "../src/options.js";
import { createWebSocket } from "../src/websocket.js";
import type { Verifier } from "@tinfoilsh/verifier";
import { verifiedReport } from "./helpers/report.js";

const cert = readFileSync(new URL("./fixtures/ws-test-cert.pem", import.meta.url), "utf8");
const key = readFileSync(new URL("./fixtures/ws-test-key.pem", import.meta.url), "utf8");
const PIN = createHash("sha256").update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).digest("hex");

interface Peer {
  readonly host: string;
  readonly seen: string[];
  close(): Promise<void>;
}

async function startPeer(options: ServerOptions): Promise<Peer> {
  const seen: string[] = [];
  const server: Server = createServer({ key, cert, ...options }, (req, res) => {
    seen.push(req.url ?? "");
    res.end("ok");
  });
  const wss = new WebSocketServer({ server });
  wss.on("connection", (socket, req) => {
    seen.push(`ws ${req.url ?? ""}`);
    socket.close();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    host: `localhost:${(server.address() as AddressInfo).port}`,
    seen,
    close: async () => {
      wss.close();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function verifier(): Verifier {
  return {
    checkPinVerifiability: () => {},
    verifyV3At: async () =>
      verifiedReport({
        cryptoMaterial: [{ id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: PIN }],
        tlsPublicKeyFP: PIN,
        hpkePublicKey: undefined,
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      }),
  } as unknown as Verifier;
}

const documentFetch: Fetch = async () => new Response(new Uint8Array([1]));

function client(host: string, fetchDocuments: Fetch | null = documentFetch): Promise<EnclaveHTTPClient> {
  return createEnclaveHTTPClient(host, { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "tls" } }, { verifier: verifier(), documentFetch: fetchDocuments ?? undefined, tls: { ca: cert } });
}

function opened(socket: PinnedWebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.addEventListener("open", () => resolve(), { once: true });
    socket.addEventListener("error", (event) => reject(event.error ?? new Error(event.message ?? "error")), { once: true });
    socket.addEventListener("close", (event) => reject(new Error(`closed: ${event.code} ${event.reason}`)), { once: true });
  });
}

let hybrid: Peer;
let tls12: Peer;
let classical: Peer;

beforeAll(async () => {
  [hybrid, tls12, classical] = await Promise.all([
    startPeer({ minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" }),
    startPeer({ maxVersion: "TLSv1.2" }),
    startPeer({ minVersion: "TLSv1.3", ecdhCurve: "X25519:P-256:P-384" }),
  ]);
});

afterAll(async () => {
  await Promise.all([hybrid.close(), tls12.close(), classical.close()]);
});

const refusing = [
  ["accepts only TLS 1.2", () => tls12],
  ["accepts TLS 1.3 with only classical groups", () => classical],
] as const;

describe("a pinned request under Bun", () => {
  it("reaches a server that accepts TLS 1.3 with X25519MLKEM768 only", async () => {
    const c = await client(hybrid.host);
    expect(await (await c.fetch(`https://${hybrid.host}/v1/models`)).text()).toBe("ok");
    expect(hybrid.seen).toContain("/v1/models");
  });

  for (const [name, peer] of refusing) {
    it(`to a server that ${name} fails in the handshake with a NetworkError, and sends nothing`, async () => {
      const c = await client(peer().host);
      const before = peer().seen.length;
      expect(await c.fetch(`https://${peer().host}/v1/models`).catch((e: unknown) => e)).toBeInstanceOf(NetworkError);
      expect(peer().seen.length).toBe(before);
    });
  }

  it("ignores a caller's own TLS settings", async () => {
    const c = await client(classical.host);
    const before = classical.seen.length;
    const weak = { tls: { minVersion: 0x0303, maxVersion: 0x0304, ecdhCurve: "X25519:P-256", rejectUnauthorized: false } } as RequestInit;
    expect(await c.fetch(`https://${classical.host}/v1/models`, weak).catch((e: unknown) => e)).toBeInstanceOf(NetworkError);
    expect(classical.seen.length).toBe(before);
  });
});

describe("a connection that isn't pinned under Bun", () => {
  it("fetches the attestation document with the runtime's defaults, from a server that accepts only classical groups", async () => {
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    // The runtime's fetch trusts only its own bundle; the test certificate is accepted through the environment, as the pinned connection never is.
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    try {
      const before = classical.seen.length;
      const c = await client(classical.host, null);
      expect(classical.seen.length).toBe(before + 1);
      expect(await c.fetch(`https://${classical.host}/v1/models`).catch((e: unknown) => e)).toBeInstanceOf(NetworkError);
      expect(classical.seen.length).toBe(before + 1);
    } finally {
      if (previous === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
    }
  });
});

describe("a pinned WebSocket under Bun", () => {
  it("opens to a server that accepts TLS 1.3 with X25519MLKEM768 only", async () => {
    const socket = await createWebSocket(await client(hybrid.host), "/ws");
    await opened(socket);
    socket.close();
    expect(hybrid.seen).toContain("ws /ws");
  });

  for (const [name, peer] of refusing) {
    it(`fails in the handshake to a server that ${name}, and sends nothing`, async () => {
      const before = peer().seen.length;
      const socket = await createWebSocket(await client(peer().host), "/ws");
      expect(await opened(socket).then(() => "opened", () => "failed")).toBe("failed");
      expect(peer().seen.length).toBe(before);
    });
  }
});
