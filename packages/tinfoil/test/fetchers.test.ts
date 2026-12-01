/**
 * The attestation and router attestation fetchers: the relay protocol's
 * URLs, headers, responses and URL checks, and the clients' use of a
 * caller's fetchers for every verification and for discovery, with their
 * errors in the client's categories.
 */
import { describe, expect, it, vi } from "vitest";
import { createEnclaveHTTPClient } from "../src/enclave-client.js";
import { AttestationError, ConfigurationError, findTinfoilError, NetworkError } from "../src/errors.js";
import { attestationRelay, routerAttestationRelay } from "../src/fetchers.js";
import type { AttestationFetcher, Fetch, RouterAttestationFetcher } from "../src/options.js";
import { createRouterHTTPClient } from "../src/router-client.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, type Verifier } from "../../verifier/src/index.js";
import { verifiedReport } from "./helpers/report.js";

const NONCE = new Uint8Array(32).fill(0xab);
const NONCE_HEX = "ab".repeat(32);
const TLS_KEY = "cd".repeat(32);

/** A fetch that records each request and answers with `respond`. */
function recording(respond: (url: string) => Response = () => new Response(new Uint8Array([1]))): { fetch: Fetch; seen: Request[] } {
  const seen: Request[] = [];
  return {
    seen,
    fetch: async (input, init) => {
      const request = new Request(input, init);
      seen.push(request);
      return respond(request.url);
    },
  };
}

/** A verifier that endorses a TLS key for every document except one that starts with "bad", recording the documents in `seenDocs`. */
function verifier(seenDocs: string[] = [], expiresAt: () => Date = () => new Date(Date.now() + 60_000)): Verifier {
  return {
    checkPinVerifiability: () => undefined,
    verifyV3At: async (doc: Uint8Array) => {
      const text = new TextDecoder().decode(doc);
      seenDocs.push(text);
      if (text.startsWith("bad")) throw new Error("rejected document");
      return verifiedReport({
        cryptoMaterial: [{ id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: TLS_KEY }],
        tlsPublicKeyFP: TLS_KEY,
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: expiresAt(),
      });
    },
  } as unknown as Verifier;
}

/** A fetch that fails the test if it is called: nothing may be fetched directly. */
const forbidden: Fetch = async (input) => {
  throw new Error(`fetched directly: ${String(input)}`);
};

describe("attestationRelay", () => {
  it.each([
    ["https://app.example/tinfoil", "https://app.example/tinfoil/.well-known/tinfoil-attestation"],
    ["https://app.example/tinfoil/", "https://app.example/tinfoil/.well-known/tinfoil-attestation"],
    ["https://app.example", "https://app.example/.well-known/tinfoil-attestation"],
    ["https://app.example:8443/a/b", "https://app.example:8443/a/b/.well-known/tinfoil-attestation"],
    ["http://localhost:8080/tinfoil", "http://localhost:8080/tinfoil/.well-known/tinfoil-attestation"],
  ])("joins the request path under %s", async (url, want) => {
    const net = recording();
    const doc = await attestationRelay(url, { fetch: net.fetch })("enclave.example", NONCE, { signal: new AbortController().signal });
    expect(doc).toEqual(new Uint8Array([1]));
    expect(net.seen[0]!.url).toBe(`${want}?nonce=${NONCE_HEX}&enclave=enclave.example`);
  });

  it("encodes a host with a port, sends the SDK identity headers and nothing that identifies the caller", async () => {
    const net = recording();
    await attestationRelay("https://app.example", { fetch: net.fetch })("enclave.example:8443", NONCE, { signal: new AbortController().signal });
    const request = net.seen[0]!;
    expect(new URL(request.url).search).toBe(`?nonce=${NONCE_HEX}&enclave=enclave.example%3A8443`);
    expect(request.method).toBe("GET");
    expect(request.headers.get("tinfoil-sdk")).toBeTruthy();
    expect(request.headers.get("tinfoil-sdk-version")).toBeTruthy();
    expect(request.headers.has("authorization")).toBe(false);
  });

  it("reports an error status, an unreachable relay and a redirect to plaintext as a network error", async () => {
    const signal = new AbortController().signal;
    const failing = [
      recording(() => new Response("nope", { status: 502 })).fetch,
      (async () => {
        throw new TypeError("fetch failed");
      }) as Fetch,
      recording(() => new Response(null, { status: 302, headers: { location: "http://app.example/doc" } })).fetch,
    ];
    for (const fetch of failing) {
      const err = await attestationRelay("https://app.example", { fetch })("enclave.example", NONCE, { signal }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NetworkError);
      expect((err as Error).cause).toBeDefined();
    }
  });

  it("rejects with the caller's cancellation when the caller calls it directly and cancels", async () => {
    const controller = new AbortController();
    const reason = new Error("gave up");
    const hanging: Fetch = (_input, init) => new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    const pending = attestationRelay("https://app.example", { fetch: hanging })("enclave.example", NONCE, { signal: controller.signal });
    controller.abort(reason);
    const err = await pending.catch((e: unknown) => e);
    expect(err).toBe(reason);
    expect(findTinfoilError(err)).toBeUndefined();
  });

  it("reports the SDK's own timeout as a network error when the caller's signal hasn't aborted", async () => {
    const timer = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(timer.signal);
    try {
      const hanging: Fetch = (_input, init) => new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
      const pending = attestationRelay("https://app.example", { fetch: hanging })("enclave.example", NONCE, { signal: new AbortController().signal });
      timer.abort(new DOMException("The operation timed out.", "TimeoutError"));
      await expect(pending).rejects.toBeInstanceOf(NetworkError);
    } finally {
      timeout.mockRestore();
    }
  });

  it("refuses a URL that breaks the route URL rules when it is built, before any network I/O", () => {
    for (const url of [
      "http://app.example/tinfoil",
      "http://0.0.0.0/tinfoil",
      "/tinfoil",
      "app.example",
      "ftp://app.example/",
      "https://user:pw@app.example/",
      "https://app.example/?",
      "https://app.example/?a=1",
      "https://app.example/#",
      "https://app.example/#f",
      "",
      7 as unknown as string,
    ]) {
      expect(() => attestationRelay(url), String(url)).toThrow(ConfigurationError);
      expect(() => routerAttestationRelay(url), String(url)).toThrow(ConfigurationError);
    }
    expect(() => attestationRelay("http://127.0.0.1:8080/tinfoil")).not.toThrow();
    expect(() => routerAttestationRelay("http://[::1]:8080/tinfoil")).not.toThrow();
    expect(() => routerAttestationRelay("http://localhost:8080/tinfoil")).not.toThrow();
  });
});

describe("routerAttestationRelay", () => {
  const signal = new AbortController().signal;
  /** A relay response that names `host`. */
  const named = (host = "router.example") => new Response("good", { headers: { "Tinfoil-Router-Host": host } });

  it.each([
    ["https://app.example/tinfoil", "https://app.example/tinfoil/router-attestation"],
    ["https://app.example/tinfoil/", "https://app.example/tinfoil/router-attestation"],
    ["https://app.example", "https://app.example/router-attestation"],
    ["http://localhost:8080/tinfoil", "http://localhost:8080/tinfoil/router-attestation"],
  ])("fetches candidates from under %s, sending only the nonce when nothing is excluded", async (url, want) => {
    const net = recording(() => named());
    const fetched = await routerAttestationRelay(url, { fetch: net.fetch })(NONCE, [], { signal });
    expect(fetched).toEqual({ host: "router.example", document: new TextEncoder().encode("good") });
    expect(net.seen[0]!.url).toBe(`${want}?nonce=${NONCE_HEX}`);
  });

  it("sends the excluded hosts, each encoded and joined by commas, with the SDK identity headers and nothing that identifies the caller", async () => {
    const net = recording(() => named("c.example"));
    await routerAttestationRelay("https://app.example/tinfoil", { fetch: net.fetch })(NONCE, ["a.example", "b.example:8443"], { signal });
    const request = net.seen[0]!;
    expect(request.url).toBe(`https://app.example/tinfoil/router-attestation?nonce=${NONCE_HEX}&exclude=a.example,b.example%3A8443`);
    expect(request.method).toBe("GET");
    expect(request.headers.get("tinfoil-sdk")).toBeTruthy();
    expect(request.headers.get("tinfoil-sdk-version")).toBeTruthy();
    expect(request.headers.has("authorization")).toBe(false);
    expect(request.headers.has("cookie")).toBe(false);
  });

  it("reports an error status, a body over the size limit, a missing or invalid host, an unreachable relay and a redirect to plaintext as a network error", async () => {
    const failing = [
      recording(() => new Response("no router left", { status: 503 })).fetch,
      recording(() => new Response(new Uint8Array((32 << 20) + 1), { headers: { "Tinfoil-Router-Host": "router.example" } })).fetch,
      recording(() => new Response("good")).fetch,
      recording(() => named("https://router.example/")).fetch,
      (async () => {
        throw new TypeError("fetch failed");
      }) as Fetch,
      recording(() => new Response(null, { status: 302, headers: { location: "http://app.example/router-attestation" } })).fetch,
    ];
    for (const fetch of failing) {
      const err = await routerAttestationRelay("https://app.example", { fetch })(NONCE, [], { signal }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NetworkError);
      expect((err as Error).cause).toBeDefined();
    }
  });

  it("rejects with the caller's cancellation when the caller calls it directly and cancels", async () => {
    const controller = new AbortController();
    const reason = new Error("gave up");
    const hanging: Fetch = (_input, init) => new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    const pending = routerAttestationRelay("https://app.example", { fetch: hanging })(NONCE, [], { signal: controller.signal });
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });
});

describe("an enclave client with fetchAttestation", () => {
  it("obtains every document through it, nothing directly, and verifies each one", async () => {
    const calls: { host: string; nonce: Uint8Array }[] = [];
    const fetchAttestation: AttestationFetcher = async (host, nonce, { signal }) => {
      expect(signal).toBeInstanceOf(AbortSignal);
      calls.push({ host, nonce });
      return new TextEncoder().encode(`doc ${calls.length}`);
    };
    const docs: string[] = [];
    const client = await createEnclaveHTTPClient("enclave.example", { kind: "repoPin", repo: "o/r" }, { transport: { kind: "tls" }, fetchAttestation }, { documentFetch: forbidden, verifier: verifier(docs) });
    await client.reverify();
    expect(calls.map((c) => c.host)).toEqual(["enclave.example", "enclave.example"]);
    expect(calls.every((c) => c.nonce.length === 32)).toBe(true);
    expect(docs).toEqual(["doc 1", "doc 2"]);
    await client.close();
  });

  it("works through a relay helper", async () => {
    const net = recording(() => new Response("doc"));
    const client = await createEnclaveHTTPClient(
      "enclave.example:8443",
      { kind: "repoPin", repo: "o/r" },
      { transport: { kind: "tls" }, fetchAttestation: attestationRelay("https://app.example/tinfoil", { fetch: net.fetch }) },
      { documentFetch: forbidden, verifier: verifier() },
    );
    expect(net.seen[0]!.url).toMatch(/^https:\/\/app\.example\/tinfoil\/\.well-known\/tinfoil-attestation\?nonce=[0-9a-f]{64}&enclave=enclave\.example%3A8443$/);
    await client.close();
  });

  it("reports a callback's error as a network error, keeps an SDK error's category, and doesn't retry a configuration error", async () => {
    const create = (fetchAttestation: AttestationFetcher) =>
      createEnclaveHTTPClient("enclave.example", { kind: "repoPin", repo: "o/r" }, { transport: { kind: "tls" }, fetchAttestation }, { documentFetch: forbidden, verifier: verifier(), sleep: async () => {} });
    const plain = new Error("relay down");
    const err = await create(async () => {
      throw plain;
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect((err as Error).cause).toBe(plain);
    await expect(create(async () => Promise.reject(new AttestationError("refused")))).rejects.toBeInstanceOf(AttestationError);
    let configurationCalls = 0;
    await expect(
      create(async () => {
        configurationCalls++;
        throw new ConfigurationError("misconfigured relay");
      }),
    ).rejects.toBeInstanceOf(ConfigurationError);
    expect(configurationCalls).toBe(1);
    await expect(create(async () => "not bytes" as unknown as Uint8Array)).rejects.toThrow(/must resolve to a Uint8Array/);
  });

  it("reports a document that fails verification as an attestation error", async () => {
    await expect(
      createEnclaveHTTPClient("enclave.example", { kind: "repoPin", repo: "o/r" }, { transport: { kind: "tls" }, fetchAttestation: async () => new TextEncoder().encode("bad doc") }, { documentFetch: forbidden, verifier: verifier(), sleep: async () => {} }),
    ).rejects.toBeInstanceOf(AttestationError);
    // The real verifier refuses a document that doesn't answer the nonce.
    await expect(
      createEnclaveHTTPClient("enclave.example", { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "tls" }, fetchAttestation: async () => new TextEncoder().encode("{}") }, { documentFetch: forbidden, sleep: async () => {} }),
    ).rejects.toBeInstanceOf(AttestationError);
  });

  it("passes the caller's cancellation through, even from a callback that ignores its signal", async () => {
    const controller = new AbortController();
    const reason = new Error("gave up");
    const pending = createEnclaveHTTPClient(
      "enclave.example",
      { kind: "repoPin", repo: "o/r" },
      { transport: { kind: "tls" }, signal: controller.signal, fetchAttestation: () => new Promise<Uint8Array>(() => {}) },
      { documentFetch: forbidden, verifier: verifier() },
    );
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  it("refuses a fetcher that isn't a function before any network I/O", async () => {
    await expect(createEnclaveHTTPClient("enclave.example", { kind: "repoPin", repo: "o/r" }, { fetchAttestation: "https://app.example" as never }, { documentFetch: forbidden })).rejects.toBeInstanceOf(ConfigurationError);
    await expect(createRouterHTTPClient({ fetchRouterAttestation: "https://app.example" as never }, { documentFetch: forbidden, routerFetch: forbidden })).rejects.toBeInstanceOf(ConfigurationError);
  });
});

describe("a router client with fetchAttestation and fetchRouterAttestation", () => {
  /** A router fetcher that proposes `hosts` in turn, each with a document that {@link verifier} accepts unless the host starts with "bad", and then fails. */
  function proposing(hosts: string[]) {
    const calls: { nonce: Uint8Array; exclude: readonly string[] }[] = [];
    const fetch: RouterAttestationFetcher = async (nonce, exclude) => {
      calls.push({ nonce, exclude });
      const host = hosts[calls.length - 1];
      if (host === undefined) throw new Error("no router left");
      return { host, document: new TextEncoder().encode(host.startsWith("bad") ? "bad" : "good") };
    };
    return { calls, fetch };
  }

  it("obtains candidates only through the caller's fetcher, and the fallback's document only through fetchAttestation, fetching nothing directly", async () => {
    const hosts: string[] = [];
    const fetchAttestation: AttestationFetcher = async (host) => (hosts.push(host), new TextEncoder().encode("good"));
    const routers = proposing(["bad-a.example", "bad-b.example:8443"]);
    const client = await createRouterHTTPClient({ transport: { kind: "tls" }, fetchAttestation, fetchRouterAttestation: routers.fetch }, { documentFetch: forbidden, routerFetch: forbidden, verifier: verifier() });
    expect(client.enclave).toBe("inference.tinfoil.sh");
    // Each rejected candidate is excluded from the next call, which has a fresh nonce.
    expect(routers.calls.map((c) => c.exclude)).toEqual([[], ["bad-a.example"], ["bad-a.example", "bad-b.example:8443"]]);
    expect(new Set(routers.calls.map((c) => c.nonce.join())).size).toBe(3);
    expect(hosts).toEqual(["inference.tinfoil.sh"]);
    await client.close();
  });

  it("verifies the chosen router again through fetchAttestation, never through the router fetcher", async () => {
    const hosts: string[] = [];
    const fetchAttestation: AttestationFetcher = async (host) => (hosts.push(host), new TextEncoder().encode("good"));
    const routers = proposing(["router.example"]);
    const client = await createRouterHTTPClient({ transport: { kind: "tls" }, fetchAttestation, fetchRouterAttestation: routers.fetch }, { documentFetch: forbidden, routerFetch: forbidden, verifier: verifier() });
    expect(client.enclave).toBe("router.example");
    expect(hosts).toEqual([]);
    await client.reverify();
    expect(hosts).toEqual(["router.example"]);
    expect(routers.calls).toHaveLength(1);
    await client.close();
  });

  it("falls back after a fetcher's error, or a host that it was asked to exclude, without contacting Tinfoil's endpoint", async () => {
    const failing: RouterAttestationFetcher[] = [
      async () => {
        throw new ConfigurationError("even an SDK error is a failed fetch");
      },
      async () => {
        throw new Error("relay down");
      },
      // The second call names the host that the first returned and that discovery excluded.
      proposing(["bad.example", "BAD.example"]).fetch,
    ];
    for (const fetchRouterAttestation of failing) {
      const hosts: string[] = [];
      const client = await createRouterHTTPClient(
        { transport: { kind: "tls" }, fetchRouterAttestation, fetchAttestation: async (host) => (hosts.push(host), new TextEncoder().encode("good")) },
        { documentFetch: forbidden, routerFetch: forbidden, verifier: verifier() },
      );
      expect(client.enclave).toBe("inference.tinfoil.sh");
      expect(hosts).toEqual(["inference.tinfoil.sh"]);
      await client.close();
    }
  });

  it("passes the caller's cancellation through while the fetcher runs, without falling back", async () => {
    const controller = new AbortController();
    const reason = new Error("gave up");
    let attested = 0;
    const pending = createRouterHTTPClient(
      { transport: { kind: "tls" }, signal: controller.signal, fetchRouterAttestation: () => new Promise(() => {}), fetchAttestation: async () => (attested++, new TextEncoder().encode("good")) },
      { documentFetch: forbidden, routerFetch: forbidden, verifier: verifier() },
    );
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
    expect(attested).toBe(0);
  });

  it("passes the caller's cancellation through while a relay fetch runs, without falling back", async () => {
    const controller = new AbortController();
    const reason = new Error("gave up");
    let started!: () => void;
    const fetching = new Promise<void>((resolve) => (started = resolve));
    const hanging: Fetch = (_input, init) =>
      new Promise((_, reject) => {
        started();
        init?.signal?.addEventListener("abort", () => reject(init.signal!.reason));
      });
    const pending = createRouterHTTPClient(
      { transport: { kind: "tls" }, signal: controller.signal, fetchRouterAttestation: routerAttestationRelay("https://app.example", { fetch: hanging }) },
      { documentFetch: forbidden, routerFetch: forbidden, verifier: verifier() },
    );
    await fetching;
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  it("relays both through helpers on one origin with an EHBP proxy, with discovery still running", async () => {
    const net = recording((url) => (new URL(url).pathname.endsWith("/router-attestation") ? new Response("good", { headers: { "Tinfoil-Router-Host": "router.example" } }) : new Response("good")));
    const client = await createRouterHTTPClient(
      {
        transport: { kind: "ehbp", proxyURL: "https://app.example/proxy" },
        fetchAttestation: attestationRelay("https://app.example/tinfoil", { fetch: net.fetch }),
        fetchRouterAttestation: routerAttestationRelay("https://app.example/tinfoil", { fetch: net.fetch }),
      },
      { documentFetch: forbidden, routerFetch: forbidden, verifier: verifierWithHPKE() },
    );
    expect(client.enclave).toBe("router.example");
    expect(client.baseURL).toBe("https://app.example/proxy/");
    // The candidate's document came with it, so it isn't fetched again until the client verifies again.
    expect(net.seen.map((r) => new URL(r.url).pathname)).toEqual(["/tinfoil/router-attestation"]);
    await client.reverify();
    expect(net.seen.map((r) => new URL(r.url).pathname)).toEqual(["/tinfoil/router-attestation", "/tinfoil/.well-known/tinfoil-attestation"]);
    expect(new URL(net.seen[1]!.url).searchParams.get("enclave")).toBe("router.example");
    await client.close();
  });
});

/** As {@link verifier}, with an HPKE key, which the EHBP transport needs. */
function verifierWithHPKE(): Verifier {
  const base = verifier();
  return {
    ...base,
    verifyV3At: async (...args: Parameters<Verifier["verifyV3At"]>) => {
      const v = (await base.verifyV3At(...args)).verifiedFacts as unknown as Record<string, unknown>;
      const hpke = "ef".repeat(32);
      return verifiedReport({ ...v, hpkePublicKey: hpke, cryptoMaterial: [...(v.cryptoMaterial as object[]), { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: hpke }] });
    },
  } as unknown as Verifier;
}
