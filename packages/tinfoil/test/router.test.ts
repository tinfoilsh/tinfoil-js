/**
 * Router discovery with a mocked router endpoint and router fetchers: each
 * candidate comes with its document for a fresh nonce, a rejected candidate
 * is excluded from the next fetch, a failed fetch or the deadline ends
 * discovery with the fallback, and the caller's cancellation ends it with
 * no fallback. Also the fetch from Tinfoil's endpoint, or a relay: its URL,
 * headers, limits and failures.
 */
import { Agent } from "node:https";
import { describe, expect, it, vi } from "vitest";
import { AttestationError, ConfigurationError, NetworkError } from "../src/errors.js";
import {
  DEFAULT_ROUTER_BASE_URL,
  discoverRouter,
  FALLBACK_ROUTER_HOST,
  fetchRouterAttestationFrom,
  isRouterHost,
  routerAttestationURL,
  ROUTER_HOST_HEADER,
  type DiscoveryConfig,
} from "../src/internal/router.js";
import { MAX_ATTESTATION_BYTES } from "../src/internal/fetch.js";
import { ehbpMode } from "../src/internal/transport/ehbp.js";
import { tlsMode } from "../src/internal/transport/tls.js";
import type { AttestationFetcher, Fetch, RouterAttestationFetcher, VerificationAttempt } from "../src/options.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, toHex, UsageError, type Pin, type Verifier } from "../../verifier/src/index.js";
import { lastFacts, verifiedReport } from "./helpers/report.js";

const PIN = "ab".repeat(32);
const NONCE = new Uint8Array(32).fill(0xab);
const ROUTER_PIN = { repo: "tinfoilsh/confidential-model-router", project: "tinfoilsh/confidential-model-router" };

const encode = (s: string): Uint8Array => new TextEncoder().encode(s);

/** A candidate's document: the host it names and the nonce it answers, which {@link verifier} checks. */
const documentFor = (host: string, nonce: Uint8Array): Uint8Array => encode(`${host} ${toHex(nonce)}`);

/**
 * A verifier that accepts a document from {@link documentFor} when it
 * answers the nonce that it is verified against and doesn't name one of
 * `rejected`, recording the pin of each verification. The document
 * endorses an X25519 `hpke` key, and an `hpke-pq` key when `hpkePQ` is set.
 */
function verifier(options: { rejected?: string[]; pins?: Pin[]; hpkePQ?: string } = {}): Verifier {
  return {
    checkPinVerifiability: ({ repo = "" }: { repo?: string }) => {
      if (repo === "") throw new UsageError("repo required");
    },
    verifyV3At: async (doc: Uint8Array, nonce: Uint8Array, pin: Pin) => {
      options.pins?.push(pin);
      const [host, answered] = new TextDecoder().decode(doc).split(" ");
      if (answered !== toHex(nonce)) throw new Error("challenge nonce does not match");
      if (options.rejected?.includes(host!)) throw new Error(`rejected ${host}`);
      const material = [
        { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: PIN },
        { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "cd".repeat(32) },
        ...(options.hpkePQ === undefined ? [] : [{ id: "hpke-pq", format: "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1", data: options.hpkePQ }]),
      ];
      return verifiedReport({
        cryptoMaterial: material.map((m) => ({ ...m })),
        tlsPublicKeyFP: PIN,
        hpkePublicKey: "cd".repeat(32),
        hpkePublicKeyFormat: "https://tinfoil.sh/key/x25519-hpke/v1",
        hpkePQPublicKey: options.hpkePQ,
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      });
    },
  } as unknown as Verifier;
}

/** A router fetcher that records each call and answers with `result`. */
function routerFetcher(result: (call: number, nonce: Uint8Array, exclude: readonly string[], signal: AbortSignal) => Promise<unknown> | unknown) {
  const calls: { nonce: Uint8Array; exclude: readonly string[] }[] = [];
  const fetch: RouterAttestationFetcher = async (nonce, exclude, { signal }) => {
    calls.push({ nonce, exclude });
    return (await result(calls.length - 1, nonce, exclude, signal)) as never;
  };
  return { calls, fetch };
}

/** A router fetcher that proposes `hosts` in turn, each with its document, and then fails. */
function proposing(hosts: string[]) {
  return routerFetcher((call, nonce) => {
    const host = hosts[call];
    if (host === undefined) throw new Error("no router left");
    return { host, document: documentFor(host, nonce) };
  });
}

/** An attestation fetcher that records the hosts that it is asked for and fails. */
function attestationFetcher(): { hosts: string[]; fetch: AttestationFetcher } {
  const hosts: string[] = [];
  return {
    hosts,
    fetch: async (host) => {
      hosts.push(host);
      throw new Error("unreachable");
    },
  };
}

/** A fetch that fails the test if it is called: nothing may be fetched directly. */
const forbidden: Fetch = async (input) => {
  throw new Error(`fetched directly: ${String(input)}`);
};

function config(overrides: Partial<DiscoveryConfig>): DiscoveryConfig {
  return { verifier: verifier(), mode: tlsMode(), sleep: async () => {}, routerFetch: forbidden, documentFetch: forbidden, ...overrides };
}

/** A response from a router endpoint that names `host`, or no router when it is undefined. */
function routerResponse(body: BodyInit | null, host?: string, status = 200): Response {
  return new Response(body, { status, headers: host === undefined ? {} : { [ROUTER_HOST_HEADER]: host } });
}

describe("discoverRouter", () => {
  it("fetches candidates from Tinfoil's endpoint, each with a fresh nonce and the hosts rejected so far, and leaves the fallback unverified when none is left", async () => {
    const requests: Request[] = [];
    const routerFetch: Fetch = async (input, init) => {
      const request = new Request(input, init);
      requests.push(request);
      const url = new URL(request.url);
      if (url.searchParams.has("exclude")) return routerResponse("no router left", undefined, 503);
      return routerResponse(documentFor("a.example", Buffer.from(url.searchParams.get("nonce")!, "hex")) as BodyInit, "a.example");
    };
    const transport = await discoverRouter(config({ verifier: verifier({ rejected: ["a.example"] }), routerFetch }));
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(transport.lastVerificationAttempt()).toBeUndefined();
    const urls = requests.map((r) => new URL(r.url));
    expect(urls.map((u) => `${u.origin}${u.pathname}`)).toEqual([`${DEFAULT_ROUTER_BASE_URL}router-attestation`, `${DEFAULT_ROUTER_BASE_URL}router-attestation`]);
    expect([...urls[0]!.searchParams.keys()]).toEqual(["nonce"]);
    expect(urls[0]!.searchParams.get("nonce")).toMatch(/^[0-9a-f]{64}$/);
    expect(urls[1]!.search).toMatch(/^\?nonce=[0-9a-f]{64}&exclude=a\.example$/);
    expect(urls[1]!.searchParams.get("nonce")).not.toBe(urls[0]!.searchParams.get("nonce"));
    for (const request of requests) {
      expect(request.headers.get("tinfoil-sdk")).toBeTruthy();
      expect(request.headers.get("tinfoil-sdk-version")).toBeTruthy();
      expect(request.headers.has("authorization")).toBe(false);
    }
  });

  it.each([
    ["two different hosts", ["a.example", "b.example"]],
    ["the same host twice", ["a.example", "a.example"]],
  ])("falls back after a response from Tinfoil's endpoint that repeats the router's host header, naming %s", async (_, hosts) => {
    let calls = 0;
    const routerFetch: Fetch = async (input) => {
      calls++;
      const nonce = Buffer.from(new URL(String(input)).searchParams.get("nonce")!, "hex");
      return new Response(documentFor("a.example", nonce) as BodyInit, { headers: new Headers(hosts.map((h): [string, string] => [ROUTER_HOST_HEADER, h])) });
    };
    const verified: string[] = [];
    const transport = await discoverRouter(config({ routerFetch, onVerificationAttempt: (host) => verified.push(host) }));
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(calls).toBe(1);
    expect(verified).toEqual([]);
  });

  it("keeps the first candidate that verifies, already verified from the document that came with it", async () => {
    const pins: Pin[] = [];
    const routers = proposing(["router.example"]);
    const attestation = attestationFetcher();
    const transport = await discoverRouter(config({ verifier: verifier({ pins }), fetchRouterAttestation: routers.fetch, fetchAttestation: attestation.fetch }));
    expect(transport.enclave().host()).toBe("router.example");
    expect(transport.enclave().pin()).toEqual(ROUTER_PIN);
    expect(pins).toEqual([ROUTER_PIN]);
    expect(lastFacts(transport)?.tlsPublicKeyFP).toBe(PIN);
    expect(transport.currentVerification()?.metadata.host).toBe("router.example");
    await transport.ensureVerified();
    expect(pins).toHaveLength(1);
    expect(routers.calls).toHaveLength(1);
    expect(attestation.hosts).toEqual([]);
    // Verifying the chosen router again goes through fetchAttestation, never through the router fetcher.
    await expect(transport.reverify()).rejects.toBeInstanceOf(NetworkError);
    expect(attestation.hosts).toEqual(["router.example", "router.example"]);
    expect(routers.calls).toHaveLength(1);
    transport.close();
  });

  it("excludes each rejected candidate from the next fetch, in the order rejected, verifying each document against the nonce sent for it", async () => {
    const attempts: { host: string; attempt: VerificationAttempt }[] = [];
    const routers = routerFetcher((call, nonce) => {
      if (call === 0) return { host: "a.example", document: documentFor("a.example", nonce) };
      // A document for another nonce.
      if (call === 1) return { host: "b.example:8443", document: documentFor("b.example:8443", new Uint8Array(32).fill(1)) };
      throw new Error("no router left");
    });
    const attestation = attestationFetcher();
    const transport = await discoverRouter(
      config({
        verifier: verifier({ rejected: ["a.example"] }),
        fetchRouterAttestation: routers.fetch,
        fetchAttestation: attestation.fetch,
        onVerificationAttempt: (host, attempt) => attempts.push({ host, attempt }),
      }),
    );
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls.map((c) => c.exclude)).toEqual([[], ["a.example"], ["a.example", "b.example:8443"]]);
    const nonces = routers.calls.map((c) => toHex(c.nonce));
    expect(new Set(nonces).size).toBe(3);
    expect(nonces.every((n) => /^[0-9a-f]{64}$/.test(n))).toBe(true);
    await vi.waitFor(() => expect(attempts).toHaveLength(2));
    expect(attempts.map((a) => a.host)).toEqual(["a.example", "b.example:8443"]);
    expect(attempts[0]!.attempt.error).toBeInstanceOf(AttestationError);
    expect(attempts[0]!.attempt.error?.message).toMatch(/rejected a\.example/);
    expect(attempts[1]!.attempt.error).toBeInstanceOf(AttestationError);
    expect(attempts[1]!.attempt.error?.message).toMatch(/challenge nonce does not match/);
    expect(attestation.hosts).toEqual([]);
  });

  it("excludes a candidate that the verification check rejects, and keeps the next", async () => {
    let checks = 0;
    const routers = proposing(["r1.example", "r2.example"]);
    const transport = await discoverRouter(
      config({
        fetchRouterAttestation: routers.fetch,
        verificationCheck: () => {
          if (checks++ === 0) throw new Error("not this one");
        },
      }),
    );
    expect(transport.enclave().host()).toBe("r2.example");
    expect(routers.calls[1]!.exclude).toEqual(["r1.example"]);
    transport.close();
  });

  it("excludes a candidate whose keys the mode can't use", async () => {
    // EHBP seals to the hpke-pq key, whose ML-KEM part fails the FIPS 203 check, and never falls back to the hpke key.
    const routers = proposing(["router.example"]);
    const transport = await discoverRouter(config({ verifier: verifier({ hpkePQ: "ff".repeat(1216) }), mode: ehbpMode(), fetchRouterAttestation: routers.fetch }));
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls.map((c) => c.exclude)).toEqual([[], ["router.example"]]);
  });

  it.each<[string, (call: number, nonce: Uint8Array) => unknown]>([
    [
      "an error",
      () => {
        throw new Error("unavailable");
      },
    ],
    ["an error with a host", () => Promise.reject(Object.assign(new Error("unavailable"), { host: "a.example" }))],
    ["no result", () => undefined],
    ["no host", (_, nonce) => ({ host: "", document: documentFor("a.example", nonce) })],
    ["a missing host", (_, nonce) => ({ document: documentFor("a.example", nonce) })],
    ["a host that isn't a string", (_, nonce) => ({ host: 7, document: documentFor("a.example", nonce) })],
    ["a URL as the host", (_, nonce) => ({ host: "https://a.example", document: documentFor("a.example", nonce) })],
    ["a host with a path", (_, nonce) => ({ host: "a.example/v1", document: documentFor("a.example", nonce) })],
    ["a host with user information", (_, nonce) => ({ host: "user@a.example", document: documentFor("a.example", nonce) })],
    ["a document that isn't bytes", () => ({ host: "a.example", document: "a document" })],
    ["an oversized document", () => ({ host: "a.example", document: new Uint8Array(MAX_ATTESTATION_BYTES + 1) })],
  ])("falls back after a fetch that returns %s, without obtaining another candidate", async (_, result) => {
    const routers = routerFetcher(result);
    const verified: string[] = [];
    const transport = await discoverRouter(config({ fetchRouterAttestation: routers.fetch, onVerificationAttempt: (host) => verified.push(host) }));
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls).toHaveLength(1);
    expect(verified).toEqual([]);
  });

  it.each([
    ["the same host", "a.example"],
    ["the same host in another case", "A.Example"],
  ])("falls back when the fetcher names a host that was excluded: %s", async (_, again) => {
    const routers = routerFetcher((call, nonce) => {
      const host = call === 0 ? "a.example" : again;
      return { host, document: documentFor(host, nonce) };
    });
    const verified: string[] = [];
    const transport = await discoverRouter(
      config({ verifier: verifier({ rejected: ["a.example", "A.Example"] }), fetchRouterAttestation: routers.fetch, onVerificationAttempt: (host) => verified.push(host) }),
    );
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls).toHaveLength(2);
    await vi.waitFor(() => expect(verified).toEqual(["a.example"]));
  });

  it("passes a copy of the nonce and a frozen copy of the exclusions, so a fetcher can't change what discovery checks", async () => {
    const routers = routerFetcher((call, nonce) => {
      const host = call === 0 ? "a.example" : "b.example";
      const document = documentFor(host, nonce);
      nonce.fill(0);
      return { host, document };
    });
    // The second candidate isn't rejected, so it would be chosen had its document not answered the real nonce.
    const transport = await discoverRouter(config({ verifier: verifier({ rejected: ["a.example"] }), fetchRouterAttestation: routers.fetch }));
    expect(transport.enclave().host()).toBe("b.example");
    expect(Object.isFrozen(routers.calls[1]!.exclude)).toBe(true);
    transport.close();
  });

  it("obtains no further candidate once the deadline passes", async () => {
    let now = Date.parse("2026-11-30T00:00:00Z");
    const routers = routerFetcher((call, nonce) => {
      now += 7_000;
      const host = `router${call}.example`;
      return { host, document: documentFor(host, nonce) };
    });
    const transport = await discoverRouter(
      config({ verifier: verifier({ rejected: Array.from({ length: 10 }, (_, i) => `router${i}.example`) }), fetchRouterAttestation: routers.fetch, clock: () => new Date(now) }),
    );
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls).toHaveLength(5);
  });

  it("stops with a configuration error before fetching anything when the policy is unusable", async () => {
    const routers = proposing(["router.example"]);
    const broken = { ...verifier(), checkPinVerifiability: () => {
      throw new UsageError("unusable policy");
    } } as unknown as Verifier;
    await expect(discoverRouter(config({ verifier: broken, fetchRouterAttestation: routers.fetch }))).rejects.toBeInstanceOf(ConfigurationError);
    expect(routers.calls).toEqual([]);
  });

  it("rejects with the platform's error, unwrapped, when a nonce can't be generated", async () => {
    const failure = new Error("no entropy");
    const routers = proposing(["router.example"]);
    const err = await discoverRouter(
      config({
        fetchRouterAttestation: routers.fetch,
        nonce: () => {
          throw failure;
        },
      }),
    ).catch((e: unknown) => e);
    expect(err).toBe(failure);
    expect(routers.calls).toEqual([]);
  });

  it("ends with the caller's cancellation, not the fallback, while a fetcher runs, even one that ignores its signal", async () => {
    const controller = new AbortController();
    let signalled: AbortSignal | undefined;
    const routers = routerFetcher((_call, _nonce, _exclude, signal) => {
      signalled = signal;
      return new Promise(() => {});
    });
    const pending = discoverRouter(config({ fetchRouterAttestation: routers.fetch, signal: controller.signal }));
    await vi.waitFor(() => expect(routers.calls).toHaveLength(1));
    const reason = new Error("caller gave up");
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
    expect(signalled?.aborted).toBe(true);
  });

  it("ends with the caller's cancellation during a fetch from Tinfoil's endpoint", async () => {
    const controller = new AbortController();
    let fetched = false;
    const routerFetch: Fetch = (_input, init) =>
      new Promise((_, reject) => {
        fetched = true;
        init?.signal?.addEventListener("abort", () => reject(init.signal!.reason));
      });
    const pending = discoverRouter(config({ routerFetch, signal: controller.signal }));
    await vi.waitFor(() => expect(fetched).toBe(true));
    const reason = new Error("caller gave up");
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  it("closes a candidate whose verification the caller's signal cut short, so what that verification binds is released when it finishes", async () => {
    const destroyed = vi.spyOn(Agent.prototype, "destroy");
    try {
      let begun!: () => void;
      let serve!: () => void;
      const started = new Promise<void>((resolve) => (begun = resolve));
      const held = new Promise<void>((resolve) => (serve = resolve));
      const base = verifier();
      const slow = {
        ...base,
        verifyV3At: async (...args: Parameters<Verifier["verifyV3At"]>) => {
          begun();
          await held;
          return base.verifyV3At(...args);
        },
      } as unknown as Verifier;
      const controller = new AbortController();
      const pending = discoverRouter(config({ verifier: slow, fetchRouterAttestation: proposing(["r1.example"]).fetch, signal: controller.signal }));
      await started;
      const reason = new Error("caller gave up");
      controller.abort(reason);
      await expect(pending).rejects.toBe(reason);
      expect(destroyed).not.toHaveBeenCalled();
      // The verification finishes after discovery ended; the pool that it binds is destroyed rather than kept.
      serve();
      await vi.waitFor(() => expect(destroyed).toHaveBeenCalledTimes(1));
    } finally {
      destroyed.mockRestore();
    }
  });
});

describe("isRouterHost", () => {
  it.each(["router.example", "ROUTER.example", "router.example:8443", "a", "192.0.2.1", "192.0.2.1:8443", "[2001:db8::1]", "[2001:DB8::1]:8443", "[::1]", "a.example:444", "a.example:4430", "0.0.0.0", "255.255.255.255", "1x.example", "a.0b"])("accepts %s", (host) => {
    expect(isRouterHost(host)).toBe(true);
  });

  it.each([
    "",
    "router-%61.example",
    "a.example%3A443",
    "a.example,b.example",
    "a.example, b.example",
    "a.example.",
    "a..example",
    ".a.example",
    "a_b.example",
    "router .example",
    "https://a.example",
    "a.example/path",
    "user@a.example",
    "a.example?q",
    "a.example#f",
    "[fe80::1%25en0]",
    "[fe80::1%en0]",
    "[2001:0db8::1]",
    "[2001:db8:0:0:0:0:0:1]",
    "[192.0.2.1]",
    "[::1",
    "[::1]x",
    "[::1]:0",
    "a.example:",
    "a.example:0",
    "a.example:0443",
    "a.example:65536",
    "a.example:+443",
    "a:b:c",
    "a.example:443",
    "[::1]:443",
    "192.0.2.1:443",
    "[2001:DB8::1]:443",
    "[::ffff:192.0.2.1]",
    "[::ffff:c000:201]",
    "[::FFFF:192.0.2.1]:8443",
    "127.1",
    "127.000.0.1",
    "256.0.0.1",
    "1.2.3.4.5",
    "0x7f.0.0.1",
    "a.0x7f",
    "a.0X7F",
    "a.123",
    "01.2.3.4",
    `${"a".repeat(64)}.example`,
    `${"a".repeat(63)}.`.repeat(4) + "a",
  ])("rejects %j, so that each router has one spelling", (host) => {
    expect(isRouterHost(host)).toBe(false);
  });

  it("accepts labels of 63 characters and a name of 253", () => {
    const name = [..."abc".split("").map((c) => c.repeat(63)), "d".repeat(61)].join(".");
    expect(name).toHaveLength(253);
    expect(isRouterHost(name)).toBe(true);
    expect(isRouterHost(`${name}a`)).toBe(false);
  });

  it("falls back when a fetcher names a router under another spelling than its own, even after excluding it", async () => {
    const routers = routerFetcher((call, nonce) => {
      const host = call === 0 ? "router-a.example" : "router-%61.example";
      return { host, document: documentFor(host, nonce) };
    });
    const transport = await discoverRouter(config({ verifier: verifier({ rejected: ["router-a.example"] }), fetchRouterAttestation: routers.fetch }));
    expect(transport.enclave().host()).toBe(FALLBACK_ROUTER_HOST);
    expect(routers.calls).toHaveLength(2);
  });
});

describe("routerAttestationURL", () => {
  it("joins the path under the base and encodes each excluded host, joined by commas", () => {
    expect(routerAttestationURL("https://atc.tinfoil.sh/", NONCE, [])).toBe(`https://atc.tinfoil.sh/router-attestation?nonce=${toHex(NONCE)}`);
    expect(routerAttestationURL("https://app.example/tinfoil/", NONCE, ["a.example", "b.example:8443", "[::1]:8443"])).toBe(
      `https://app.example/tinfoil/router-attestation?nonce=${toHex(NONCE)}&exclude=a.example,b.example%3A8443,%5B%3A%3A1%5D%3A8443`,
    );
  });
});

describe("fetchRouterAttestationFrom", () => {
  it("reads the router's host from the header and the document from the body", async () => {
    const fetched = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => routerResponse("doc", "router.example:8443"));
    expect(fetched).toEqual({ host: "router.example:8443", document: encode("doc") });
  });

  it.each<[string, () => Response]>([
    ["no router left", () => routerResponse("none", undefined, 503)],
    ["no document", () => routerResponse("bad gateway", undefined, 502)],
    ["a malformed query", () => routerResponse("bad request", undefined, 400)],
    ["an error status that names a router", () => routerResponse("err", "router.example", 500)],
    ["a missing host", () => routerResponse("doc")],
    ["an empty host", () => routerResponse("doc", "")],
    ["a URL as the host", () => routerResponse("doc", "https://router.example")],
    ["a host with a path", () => routerResponse("doc", "router.example/v1")],
    ["a host with a query", () => routerResponse("doc", "router.example?a=1")],
    ["an oversized body", () => routerResponse(new Uint8Array(MAX_ATTESTATION_BYTES + 1), "router.example")],
    ["a redirect to plaintext", () => new Response(null, { status: 302, headers: { location: "http://atc.tinfoil.sh/router-attestation" } })],
  ])("reports %s as a network error", async (_, respond) => {
    const err = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => respond()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect((err as Error).cause).toBeDefined();
  });

  it("quotes only the start of an invalid host in its error", async () => {
    const host = `${"a".repeat(1 << 20)}/`;
    const err = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => routerResponse("doc", host)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    const message = (err as Error).message;
    expect(message).toContain(`invalid router host "${"a".repeat(256)}…"`);
    expect(message.length).toBeLessThan(1024);
  });

  it.each([
    ["two different hosts", ["a.example", "b.example"]],
    ["the same host twice", ["a.example", "a.example"]],
  ])("reports a response that repeats the router's host header, naming %s, as a network error", async (_, hosts) => {
    const headers = new Headers(hosts.map((h): [string, string] => [ROUTER_HOST_HEADER, h]));
    const err = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => new Response("doc", { headers })).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
  });

  it("releases the body of a response that names no valid router", async () => {
    for (const host of [undefined, "https://router.example"]) {
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({ cancel: () => void (cancelled = true) });
      await expect(fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => routerResponse(body, host))).rejects.toBeInstanceOf(NetworkError);
      expect(cancelled).toBe(true);
    }
  });

  it("reports an unreachable endpoint as a network error with the cause in the chain", async () => {
    const cause = new TypeError("fetch failed");
    const err = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async () => Promise.reject(cause)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect((err as Error).cause).toBe(cause);
  });

  it("follows an HTTPS redirect", async () => {
    const calls: string[] = [];
    const fetched = await fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], async (input) => {
      calls.push(String(input));
      return calls.length === 1 ? new Response(null, { status: 307, headers: { location: "https://atc2.tinfoil.sh/router-attestation" } }) : routerResponse("doc", "router.example");
    });
    expect(fetched.host).toBe("router.example");
    expect(calls).toEqual([`${DEFAULT_ROUTER_BASE_URL}router-attestation?nonce=${toHex(NONCE)}`, "https://atc2.tinfoil.sh/router-attestation"]);
  });

  it("rejects with the caller's cancellation, with no category", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gave up");
    const pending = fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, NONCE, [], (_input, init) => new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason))), controller.signal);
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  it("refuses a nonce that isn't a challenge before any network I/O", async () => {
    await expect(fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, new Uint8Array(16), [], forbidden)).rejects.toBeInstanceOf(ConfigurationError);
  });
});
