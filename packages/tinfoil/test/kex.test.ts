/**
 * TLS 1.3 and the hybrid post-quantum key exchange on pinned connections,
 * against local servers that each accept one kind of handshake: a pinned
 * request or WebSocket reaches a server that accepts TLS 1.3 with
 * `X25519MLKEM768`, and fails in the handshake, with nothing sent, against
 * one that accepts only TLS 1.2 or only classical groups; the attestation
 * fetch, which isn't pinned, keeps the runtime's defaults and still reaches
 * the classical server; neither the caller's `ws` settings nor a weakened
 * process-wide default weakens a pinned connection; and a runtime whose TLS
 * library lacks `X25519MLKEM768` can't construct a client that pins.
 */
import { constants } from "node:crypto";
import { createServer, type Server, type ServerOptions } from "node:https";
import type { AddressInfo } from "node:net";
import tls from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import { createEnclaveHTTPClient, resolveTransport, type EnclaveHTTPClient } from "../src/enclave-client.js";
import { ConfigurationError, NetworkError } from "../src/errors.js";
import { defaultTransportMode, HYBRID_GROUPS, pinnedGroups, type TLSLibrary } from "../src/internal/platform.js";
import { checkWebSocketCapability } from "../src/internal/websocket.js";
import type { Fetch, PinnedWebSocket, Transport } from "../src/options.js";
import { createWebSocket, pinnedWebSocketOptions } from "../src/websocket.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, type Verifier } from "../../verifier/src/index.js";
import { verifiedReport } from "./helpers/report.js";
import { TEST_CERT, TEST_KEY, TEST_PIN } from "./helpers/tls-server.js";

/** A server that accepts one kind of handshake, and what reached it. */
interface Peer {
  readonly host: string;
  /** The paths of the HTTP requests and WebSocket upgrades that reached the server. */
  readonly seen: string[];
  close(): Promise<void>;
}

async function startPeer(options: ServerOptions): Promise<Peer> {
  const seen: string[] = [];
  const server: Server = createServer({ key: TEST_KEY, cert: TEST_CERT, ...options }, (req, res) => {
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
        cryptoMaterial: [{ id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: TEST_PIN }, { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "cd".repeat(32) }],
        tlsPublicKeyFP: TEST_PIN,
        hpkePublicKey: "cd".repeat(32),
        hpkePublicKeyFormat: "https://tinfoil.sh/key/x25519-hpke/v1",
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      }),
  } as unknown as Verifier;
}

const documentFetch: Fetch = async () => new Response(new Uint8Array([1]));

/** A client of the enclave at `host`, with the platform's default transport for "default"; a `fetchDocuments` of null fetches attestation documents as a caller's client does, with the runtime's fetch. */
async function client(host: string, transport: Transport | "default" = { kind: "tls" }, fetchDocuments: Fetch | null = documentFetch): Promise<EnclaveHTTPClient> {
  return createEnclaveHTTPClient(host, { kind: "repoPin", repo: "tinfoilsh/repo" }, transport === "default" ? {} : { transport }, { verifier: verifier(), documentFetch: fetchDocuments ?? undefined, tls: { ca: TEST_CERT } });
}

/** Resolves on the socket's open event, or rejects with its error. */
function opened(socket: PinnedWebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.addEventListener("open", () => resolve(), { once: true });
    socket.addEventListener("error", (event) => reject(event.error ?? new Error(event.message)), { once: true });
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

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a pinned request", () => {
  it("negotiates TLS 1.3 with X25519MLKEM768", async () => {
    const connect = tls.connect;
    const handshakes: { protocol: string | null; group: string | undefined }[] = [];
    vi.spyOn(tls, "connect").mockImplementation(((...args: Parameters<typeof tls.connect>) => {
      const socket = connect(...args);
      socket.once("secureConnect", () => handshakes.push({ protocol: socket.getProtocol(), group: (socket.getEphemeralKeyInfo() as { name?: string }).name }));
      return socket;
    }) as typeof tls.connect);
    const c = await client(hybrid.host);
    try {
      expect(await (await c.fetch(`https://${hybrid.host}/v1/models`)).text()).toBe("ok");
      expect(hybrid.seen).toContain("/v1/models");
      expect(handshakes).toHaveLength(1);
      expect(handshakes[0]!.protocol).toBe("TLSv1.3");
      // Node 22 reports no name for a hybrid group; the server above accepts no other group, so the handshake used this one.
      expect(handshakes[0]!.group ?? "X25519MLKEM768").toBe("X25519MLKEM768");
    } finally {
      await c.close();
    }
  });

  for (const [name, peer] of [
    ["accepts only TLS 1.2", () => tls12],
    ["accepts TLS 1.3 with only classical groups", () => classical],
  ] as const) {
    it(`to a server that ${name} fails in the handshake with a NetworkError, and sends nothing`, async () => {
      const c = await client(peer().host);
      try {
        const before = peer().seen.length;
        const err = await c.fetch(`https://${peer().host}/v1/models`).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(NetworkError);
        expect(peer().seen.length).toBe(before);
      } finally {
        await c.close();
      }
    });
  }

  it("keeps TLS 1.3 and the hybrid groups when the process-wide defaults are weakened, and leaves those defaults alone", async () => {
    const saved = { min: tls.DEFAULT_MIN_VERSION, max: tls.DEFAULT_MAX_VERSION, curve: tls.DEFAULT_ECDH_CURVE };
    tls.DEFAULT_MIN_VERSION = "TLSv1.2";
    tls.DEFAULT_MAX_VERSION = "TLSv1.2";
    tls.DEFAULT_ECDH_CURVE = "X25519";
    try {
      const [toHybrid, toClassical] = await Promise.all([client(hybrid.host), client(classical.host)]);
      try {
        expect(await (await toHybrid.fetch(`https://${hybrid.host}/weak-defaults`)).text()).toBe("ok");
        const before = classical.seen.length;
        expect(await toClassical.fetch(`https://${classical.host}/weak-defaults`).catch((e: unknown) => e)).toBeInstanceOf(NetworkError);
        expect(classical.seen.length).toBe(before);
      } finally {
        await Promise.all([toHybrid.close(), toClassical.close()]);
      }
      expect([tls.DEFAULT_MIN_VERSION, tls.DEFAULT_MAX_VERSION, tls.DEFAULT_ECDH_CURVE]).toEqual(["TLSv1.2", "TLSv1.2", "X25519"]);
    } finally {
      tls.DEFAULT_MIN_VERSION = saved.min;
      tls.DEFAULT_MAX_VERSION = saved.max;
      tls.DEFAULT_ECDH_CURVE = saved.curve;
    }
  });
});

describe("a connection that isn't pinned", () => {
  it("fetches the attestation document with the runtime's defaults, from a server that accepts only classical groups", async () => {
    // The runtime's fetch trusts only its own bundle; the test certificate is accepted through the environment, as the pinned connection never is.
    vi.stubEnv("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    try {
      const before = classical.seen.length;
      const c = await client(classical.host, { kind: "tls" }, null);
      try {
        expect(classical.seen.length).toBe(before + 1);
        expect(classical.seen[classical.seen.length - 1]).toMatch(/attestation/);
        // The pinned request to the same server is refused in the handshake.
        expect(await c.fetch(`https://${classical.host}/v1/models`).catch((e: unknown) => e)).toBeInstanceOf(NetworkError);
        expect(classical.seen.length).toBe(before + 1);
      } finally {
        await c.close();
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe("a pinned WebSocket", () => {
  it("opens to a server that accepts TLS 1.3 with X25519MLKEM768", async () => {
    const c = await client(hybrid.host);
    try {
      const socket = await createWebSocket(c, "/ws");
      await opened(socket);
      socket.close();
      expect(hybrid.seen).toContain("ws /ws");
    } finally {
      await c.close();
    }
  });

  for (const [name, peer] of [
    ["accepts only TLS 1.2", () => tls12],
    ["accepts TLS 1.3 with only classical groups", () => classical],
  ] as const) {
    it(`fails in the handshake to a server that ${name}, and sends nothing`, async () => {
      const c = await client(peer().host);
      try {
        const before = peer().seen.length;
        const socket = await createWebSocket(c, "/ws");
        await expect(opened(socket)).rejects.toThrow();
        expect(peer().seen.length).toBe(before);
      } finally {
        await c.close();
      }
    });
  }

  it("refuses `ws` settings that would set the TLS version, the key exchange groups or the TLS context", async () => {
    const c = await client(hybrid.host);
    try {
      const settings: Record<string, unknown> = {
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.2",
        ecdhCurve: "X25519",
        secureProtocol: "TLSv1_2_method",
        secureOptions: constants.SSL_OP_NO_TLSv1_3,
        secureContext: tls.createSecureContext({ maxVersion: "TLSv1.2" }),
      };
      for (const [key, value] of Object.entries(settings)) {
        const call = createWebSocket(c, "/ws", { wsOptions: { [key]: value } as never });
        await expect(call, key).rejects.toBeInstanceOf(ConfigurationError);
        await expect(call, key).rejects.toThrow(`wsOptions.${key} is reserved`);
      }
    } finally {
      await c.close();
    }
  });

  it("gives libraries settings that offer TLS 1.3 only and only the hybrid groups", async () => {
    const c = await client(hybrid.host);
    try {
      const options = await pinnedWebSocketOptions(c);
      expect(options.minVersion).toBe("TLSv1.3");
      expect(options.maxVersion).toBe("TLSv1.3");
      expect(options.ecdhCurve).toBe(HYBRID_GROUPS.join(":"));
    } finally {
      await c.close();
    }
  });
});

describe("a TLS library without the hybrid key exchange", () => {
  /** A library that implements only `groups`. */
  const library = (...groups: string[]): TLSLibrary => ({
    createSecureContext: ({ ecdhCurve }) => {
      if (!groups.includes(ecdhCurve)) throw new Error("Failed to set ECDH curve");
      return {};
    },
  });

  it("offers the hybrid groups that the library implements, in order, and refuses one without X25519MLKEM768", () => {
    expect(pinnedGroups(library(...HYBRID_GROUPS, "X25519"))).toBe("X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024");
    // BoringSSL, as Bun has it.
    expect(pinnedGroups(library("X25519MLKEM768", "X25519"))).toBe("X25519MLKEM768");
    expect(() => pinnedGroups(library("SecP256r1MLKEM768", "X25519"))).toThrow(ConfigurationError);
    expect(() => pinnedGroups(library("X25519", "P-256"))).toThrow(/doesn't implement X25519MLKEM768/);
  });

  it("refuses the TLS transport at construction, before anything is fetched, and makes EHBP the default", async () => {
    const real = tls.createSecureContext;
    vi.spyOn(tls, "createSecureContext").mockImplementation((options) => {
      if (options?.ecdhCurve?.includes("MLKEM") === true) throw new Error("Failed to set ECDH curve");
      return real(options);
    });
    let fetched = 0;
    const counting: Fetch = async () => {
      fetched++;
      return new Response(new Uint8Array([1]));
    };
    const call = client(hybrid.host, { kind: "tls" }, counting);
    await expect(call).rejects.toBeInstanceOf(ConfigurationError);
    await expect(call).rejects.toThrow(/requires TLS 1.3 with the hybrid post-quantum key exchange X25519MLKEM768: the runtime's TLS library \(OpenSSL [^)]+\) doesn't implement X25519MLKEM768/);
    expect(fetched).toBe(0);
    expect(defaultTransportMode()).toBe("ehbp");
    expect(resolveTransport(undefined).mode).toBe("ehbp");
    // EHBP pins nothing, so the default passes the construction checks and goes on to fetch the attestation document.
    // The test verifier endorses no HPKE key, so the verification itself fails after that.
    for (const transport of [{ kind: "ehbp" } as const, "default" as const]) {
      const before = fetched;
      const sealed = await client(hybrid.host, transport, counting).catch((e: unknown) => e);
      expect(sealed).not.toBeInstanceOf(ConfigurationError);
      expect(fetched).toBeGreaterThan(before);
    }
    // A pinned WebSocket is refused too.
    expect(() => checkWebSocketCapability()).toThrow(/doesn't implement X25519MLKEM768/);
  });
});
