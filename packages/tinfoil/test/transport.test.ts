/**
 * The transport layers above a mode: origin restriction, the proxy header,
 * the single replay, and the keyed transport that ties requests to the
 * current verification and turns a peer's key rejection into a replayable
 * rejection after invalidating that verification.
 */
import { describe, expect, it } from "vitest";
import { AttestationError, ConfigurationError, NetworkError } from "../src/errors.js";
import { Enclave } from "../src/internal/enclave.js";
import { ENCLAVE_URL_HEADER, enclaveURLHeaderValue, withEnclaveURL } from "../src/internal/transport/header.js";
import { allowedOrigins, normalizedOrigin, originOf, requestURL, withOriginRestriction } from "../src/internal/transport/origin.js";
import { withReplay } from "../src/internal/transport/replay.js";
import { openClientWebSocket } from "../src/internal/websocket.js";
import { isKeyRejection, KeyedTransport, KeyRejectionError, PeerLacksKeyError, type Mode } from "../src/internal/transport/transport.js";
import type { Fetch } from "../src/options.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, type VerificationReport, type Verifier } from "../../verifier/src/index.js";
import { lastFacts, verifiedReport } from "./helpers/report.js";

const HOST = "enclave.example";

/** A fetch that records its calls and answers 200. */
function recording(): { fetch: Fetch; calls: { url: string; init: RequestInit | undefined }[] } {
  const calls: { url: string; init: RequestInit | undefined }[] = [];
  return {
    calls,
    fetch: async (input, init) => {
      calls.push({ url: input instanceof Request ? input.url : String(input), init });
      return new Response("ok");
    },
  };
}

describe("origins", () => {
  it("normalizes scheme, host and default ports", () => {
    expect(originOf("HTTPS://Enclave.Example:443/v1/")).toBe("https://enclave.example");
    expect(originOf("https://enclave.example:8443/x")).toBe("https://enclave.example:8443");
    expect(originOf("http://localhost:80/")).toBe("http://localhost");
    expect(normalizedOrigin(new URL("https://[::1]:8443/"))).toBe("https://[::1]:8443");
    for (const bad of ["/relative", "ftp://x/", "enclave.example"]) expect(() => originOf(bad), bad).toThrow();
    expect(() => requestURL("/relative")).toThrow(ConfigurationError);
  });

  it("allows the enclave's origin and the base URL's, either of which may be absent", () => {
    expect([...allowedOrigins(HOST, "")]).toEqual([`https://${HOST}`]);
    expect([...allowedOrigins(HOST, "https://proxy.example/v1/")]).toEqual([`https://${HOST}`, "https://proxy.example"]);
    expect([...allowedOrigins("", "https://gateway.example/v1/")]).toEqual(["https://gateway.example"]);
    expect(() => allowedOrigins(HOST, "not a url")).toThrow(ConfigurationError);
  });

  it("refuses a request to any other origin before it is sent", async () => {
    const { fetch, calls } = recording();
    const guarded = withOriginRestriction(fetch, HOST, "https://proxy.example/v1/");
    await guarded(`https://${HOST}/v1/models`);
    await guarded(new URL("https://proxy.example:443/v1/chat"));
    await guarded(new Request("https://PROXY.example/v1/chat"));
    await expect(guarded("https://other.example/v1/models")).rejects.toThrow(ConfigurationError);
    await expect(guarded(`http://${HOST}/v1/models`)).rejects.toThrow(/refusing to send request to "http:\/\/enclave.example": client is bound to enclave "enclave.example"/);
    expect(calls).toHaveLength(3);
  });
});

describe("the enclave URL header", () => {
  it("is set only when the base URL is a proxy on another origin", () => {
    expect(enclaveURLHeaderValue(HOST, "")).toBeUndefined();
    expect(enclaveURLHeaderValue(HOST, `https://${HOST}/v1/`)).toBeUndefined();
    expect(enclaveURLHeaderValue(HOST, `https://${HOST}:443/`)).toBeUndefined();
    expect(enclaveURLHeaderValue(HOST, "https://proxy.example/")).toBe(`https://${HOST}`);
    expect(enclaveURLHeaderValue("", "https://proxy.example/")).toBeUndefined();
  });

  it("adds the header to every proxied request, keeping the caller's headers", async () => {
    const { fetch, calls } = recording();
    const direct = withEnclaveURL(fetch, HOST, "");
    expect(direct).toBe(fetch);
    const proxied = withEnclaveURL(fetch, HOST, "https://proxy.example/");
    await proxied("https://proxy.example/v1/chat", { headers: { Authorization: "Bearer k" } });
    await proxied(new Request("https://proxy.example/v1/chat", { headers: { "x-custom": "1" } }));
    const sent = calls.map((c) => new Headers(c.init?.headers));
    expect(sent[0]!.get(ENCLAVE_URL_HEADER)).toBe(`https://${HOST}`);
    expect(sent[0]!.get("authorization")).toBe("Bearer k");
    expect(sent[1]!.get(ENCLAVE_URL_HEADER)).toBe(`https://${HOST}`);
    expect(sent[1]!.get("x-custom")).toBe("1");
  });
});

describe("replay", () => {
  const rejected = (): PeerLacksKeyError => new PeerLacksKeyError("stale key");
  const retryable = (err: unknown): boolean => err instanceof PeerLacksKeyError;

  /** A fetch that fails `failures` times, then answers with the body it received. */
  function flaky(failures: number): { fetch: Fetch; bodies: string[] } {
    const bodies: string[] = [];
    let remaining = failures;
    return {
      bodies,
      fetch: async (input, init) => {
        const body = init?.body !== undefined && init.body !== null ? await new Response(init.body as BodyInit).text() : input instanceof Request ? await input.text() : "";
        bodies.push(body);
        if (remaining-- > 0) throw rejected();
        return new Response("ok");
      },
    };
  }

  it("sends a request again once after a retryable failure, with the same body", async () => {
    const { fetch, bodies } = flaky(1);
    const replayed = withReplay(fetch, retryable);
    expect(await (await replayed("https://x.example/", { method: "POST", body: "payload" })).text()).toBe("ok");
    expect(bodies).toEqual(["payload", "payload"]);
    const viaRequest = flaky(1);
    expect(await (await withReplay(viaRequest.fetch, retryable)(new Request("https://x.example/", { method: "POST", body: "again" }))).text()).toBe("ok");
    expect(viaRequest.bodies).toEqual(["again", "again"]);
  });

  it("does not replay a non-retryable failure, a streaming body, or an aborted request, and reports a failed replay with both failures", async () => {
    const network = withReplay(async () => {
      throw new NetworkError("down");
    }, retryable);
    await expect(network("https://x.example/")).rejects.toThrow(/^network error: down$/);

    const streaming = withReplay(flaky(1).fetch, retryable);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode("s"));
        c.close();
      },
    });
    const err = await streaming("https://x.example/", { method: "POST", body: stream }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AttestationError);
    expect(err).not.toBeInstanceOf(PeerLacksKeyError);
    expect((err as Error).message).toBe("attestation error: stale key; cannot replay the request after key rotation: body is not replayable");

    const controller = new AbortController();
    const aborted = withReplay(async () => {
      controller.abort();
      throw rejected();
    }, retryable);
    await expect(aborted("https://x.example/", { signal: controller.signal })).rejects.toThrow(/request aborted before it could be replayed/);

    const twice = withReplay(flaky(2).fetch, retryable);
    await expect(twice("https://x.example/")).rejects.toThrow(/^attestation error: stale key; the replay failed too; first attempt: attestation error: stale key$/);
  });

  it("takes a Request input's own signal, none when the init says null, and hands an abort during the replay back as its own reason", async () => {
    const controller = new AbortController();
    const viaRequest = withReplay(async () => {
      controller.abort();
      throw rejected();
    }, retryable);
    await expect(viaRequest(new Request("https://x.example/", { signal: controller.signal }))).rejects.toThrow(/request aborted before it could be replayed/);

    const detached = withReplay(flaky(1).fetch, retryable);
    expect(await (await detached(new Request("https://x.example/", { signal: AbortSignal.abort() }), { signal: null })).text()).toBe("ok");

    const reason = new Error("gave up");
    const during = new AbortController();
    let attempts = 0;
    const abortedReplay = withReplay(async () => {
      if (attempts++ === 0) throw rejected();
      during.abort(reason);
      // The replay's own failure, as a fetch reports an abort, is not what the caller gets back.
      throw new TypeError("fetch failed");
    }, retryable);
    await expect(abortedReplay("https://x.example/", { signal: during.signal })).rejects.toBe(reason);
  });

  it("reports a replay that fails outside the client as a network error carrying both failures", async () => {
    let attempts = 0;
    const raw = withReplay(async () => {
      if (attempts++ === 0) throw rejected();
      throw new TypeError("fetch failed");
    }, retryable);
    const err = await raw("https://x.example/").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect((err as Error).message).toBe("network error: fetch failed; the replay failed too; first attempt: attestation error: stale key");
    expect((err as Error).cause).toBeInstanceOf(TypeError);
  });
});

describe("KeyedTransport", () => {
  /** A verifier whose verifications carry the TLS fingerprint `keys` yields, one per verification. */
  function keyedVerifier(keys: () => string, expiresAt: Date): Verifier {
    return {
      checkPinVerifiability: () => {},
      verifyV3At: async () => {
        const key = keys();
        return verifiedReport({
          cryptoMaterial: [{ id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: key }, { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "cd".repeat(32) }],
          cryptoMaterialData: (id: string) => (id === "tls" ? key : undefined),
          tlsPublicKeyFP: key,
          hpkePublicKey: "cd".repeat(32),
          hpkePublicKeyFormat: "https://tinfoil.sh/key/x25519-hpke/v1",
          freshnessExpiresAt: new Date(expiresAt.getTime()),
        });
      },
    } as unknown as Verifier;
  }

  /** A mode whose bound fetch answers with the key it was bound to, or rejects the peer when `peerKey` differs. */
  function fakeMode(peerKey: () => string, closed: string[]): Mode {
    return {
      name: "tls",
      validateRequest(request) {
        if (request.url.protocol !== "https:") throw new ConfigurationError("needs https");
      },
      bind(v) {
        const key = v.tlsPublicKeyFP!;
        return {
          fetch: async () => {
            if (peerKey() !== key) throw new PeerLacksKeyError("peer changed key");
            return new Response(key);
          },
          close: () => void closed.push(key),
        };
      },
    };
  }

  async function transport(keys: () => string, peerKey: () => string, closed: string[] = []): Promise<KeyedTransport> {
    const now = new Date("2026-01-01T00:00:00Z");
    const enclave = await Enclave.create({
      host: HOST,
      pin: {},
      verifier: keyedVerifier(keys, new Date(now.getTime() + 60_000)),
      fetch: async () => new Response(new Uint8Array([1])),
      clock: () => now,
      sleep: async () => {},
    });
    return new KeyedTransport(enclave, fakeMode(peerKey, closed), () => now);
  }

  it("verifies on the first request, binds the mode to the verification's key, and validates before verifying", async () => {
    const t = await transport(
      () => "k1",
      () => "k1",
    );
    expect(t.lastVerificationAttempt()).toBeUndefined();
    expect(t.mode()).toBe("tls");
    await expect(t.fetch(`http://${HOST}/`)).rejects.toThrow(ConfigurationError);
    expect(t.lastVerificationAttempt()).toBeUndefined();
    expect(await (await t.fetch(`https://${HOST}/v1/models`)).text()).toBe("k1");
    expect(lastFacts(t)?.tlsPublicKeyFP).toBe("k1");
    expect((await t.ensureVerified()).verifiedFacts?.tlsPublicKeyFP).toBe("k1");
  });

  it("takes a Request input's own signal for the verification, and none when the init says null", async () => {
    let verified = 0;
    const t = await transport(
      () => {
        verified++;
        return "k1";
      },
      () => "k1",
    );
    const reason = new Error("gave up");
    await expect(t.fetch(new Request(`https://${HOST}/v1/models`, { signal: AbortSignal.abort(reason) }))).rejects.toBe(reason);
    expect(verified).toBe(0);
    expect(await (await t.fetch(new Request(`https://${HOST}/v1/models`, { signal: AbortSignal.abort(reason) }), { signal: null })).text()).toBe("k1");
    expect(verified).toBe(1);
  });

  it("turns a peer's key rejection into a replayable rejection after invalidating the verification, so the replay goes out under a fresh one", async () => {
    let verified = 0;
    const peer = { key: "k2" };
    const closed: string[] = [];
    const t = await transport(
      () => (verified++ === 0 ? "k1" : "k2"),
      () => peer.key,
      closed,
    );
    const err = await t.fetch(`https://${HOST}/v1/chat`).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyRejectionError);
    expect(err).toBeInstanceOf(AttestationError);
    expect(isKeyRejection(err)).toBe(true);
    expect((err as Error).message).toBe("attestation error: peer changed key");
    expect(isKeyRejection(new PeerLacksKeyError("alone"))).toBe(false);

    const replayed = withReplay(t.fetch, isKeyRejection);
    expect(await (await replayed(`https://${HOST}/v1/chat`)).text()).toBe("k2");
    expect(verified).toBe(2);
    expect(closed).toEqual(["k1"]);
    expect((await t.reverify()).verifiedFacts?.tlsPublicKeyFP).toBe("k2");
    expect(closed).toEqual(["k1", "k2"]);
  });

  it("retires a binding a newer verification replaces, so a request still in flight on it finishes, and closes every binding, the retired one included, only when it closes", async () => {
    const released: string[] = [];
    let verified = 0;
    const now = new Date("2026-01-01T00:00:00Z");
    const enclave = await Enclave.create({
      host: HOST,
      pin: {},
      verifier: keyedVerifier(() => `k${++verified}`, new Date(now.getTime() + 60_000)),
      fetch: async () => new Response(new Uint8Array([1])),
      clock: () => now,
      sleep: async () => {},
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const mode: Mode = {
      name: "tls",
      validateRequest: () => {},
      bind(v) {
        const key = v.tlsPublicKeyFP!;
        return {
          fetch: async () => {
            await gate;
            return new Response(key);
          },
          close: () => void released.push(`closed ${key}`),
          retire: () => void released.push(`retired ${key}`),
        };
      },
    };
    const t = new KeyedTransport(enclave, mode, () => now);
    const inFlight = t.fetch(`https://${HOST}/v1/chat`);
    await t.ensureVerified();
    await t.reverify();
    expect(released).toEqual(["retired k1"]);
    release();
    expect(await (await inFlight).text()).toBe("k1");
    t.close();
    expect(released).toEqual(["retired k1", "closed k2", "closed k1"]);
  });

  it("refuses a pinned WebSocket on a Bun too old to run the check, before any verification I/O", async () => {
    const fetched: string[] = [];
    const enclave = await Enclave.create({
      host: HOST,
      pin: {},
      verifier: keyedVerifier(() => "k1", new Date(Date.now() + 60_000)),
      fetch: async (input) => {
        fetched.push(String(input));
        return new Response(new Uint8Array([1]));
      },
    });
    const t = new KeyedTransport(enclave, fakeMode(() => "k1", []));
    // The runtime's own version record names the Bun that the check reads.
    Object.defineProperty(process.versions, "bun", { value: "1.4.3", configurable: true, enumerable: true });
    try {
      await expect(openClientWebSocket(t, "/v1/realtime", {}, {})).rejects.toThrow(/a pinned WebSocket needs Bun 1.4.4 or later: Bun 1.4.3/);
    } finally {
      delete (process.versions as { bun?: string }).bun;
    }
    expect(fetched).toEqual([]);
  });

  it("closes: releases the current binding, refuses further use, keeps the last verification, and closes again without effect", async () => {
    const closed: string[] = [];
    const t = await transport(
      () => "k1",
      () => "k1",
      closed,
    );
    expect(await (await t.fetch(`https://${HOST}/v1/models`)).text()).toBe("k1");
    t.close();
    t.close();
    expect(closed).toEqual(["k1"]);
    expect(lastFacts(t)?.tlsPublicKeyFP).toBe("k1");
    for (const call of [t.fetch(`https://${HOST}/v1/models`), t.ensureVerified(), t.reverify(), t.verifyDocument(new Uint8Array([1]), new Uint8Array(32)), t.state()]) {
      await expect(call).rejects.toBeInstanceOf(ConfigurationError);
      await expect(call).rejects.toThrow(/client is closed/);
    }
    // A request the mode can't carry is still refused as such.
    await expect(t.fetch(`http://${HOST}/`)).rejects.toThrow(/needs https/);
  });

  it("releases the binding of a verification that was in flight when it closed, and reports the close to its callers only", async () => {
    const closed: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const now = new Date("2026-01-01T00:00:00Z");
    const enclave = await Enclave.create({
      host: HOST,
      pin: {},
      verifier: keyedVerifier(() => "k1", new Date(now.getTime() + 60_000)),
      fetch: async () => {
        await gate;
        return new Response(new Uint8Array([1]));
      },
      clock: () => now,
      sleep: async () => {},
      onVerificationAttempt: (host) => void reported.push(host),
    });
    const reported: string[] = [];
    const t = new KeyedTransport(enclave, fakeMode(() => "k1", closed), () => now);
    const waiting = t.ensureVerified();
    t.close();
    release();
    await expect(waiting).rejects.toThrow(/client is closed/);
    expect(closed).toEqual(["k1"]);
    // The close abandoned the attempt before its outcome was decided, so it has none.
    expect(t.lastVerificationAttempt()).toBeUndefined();
    expect(reported).toEqual([]);
  });

  describe("after a failed re-verification", () => {
    /**
     * A transport whose verifications carry the key `k<n>` for the n-th
     * verification, and whose next verification fails as `fail.next` says:
     * an attestation failure, where the verifier rejects the document, or a
     * network failure, where the document can't be fetched. Each request
     * the bound fetch sends is recorded with the key it went out under.
     */
    async function failing() {
      const fail: { next: "attestation" | "network" | undefined; gate?: Promise<void>; fetched?: () => void } = { next: undefined };
      const sent: string[] = [];
      const released: string[] = [];
      const peer = { key: "" };
      let verified = 0;
      const now = new Date("2026-01-01T00:00:00Z");
      const enclave = await Enclave.create({
        host: HOST,
        pin: {},
        verifier: {
          checkPinVerifiability: () => {},
          verifyV3At: async (...args: unknown[]) => {
            if (fail.next === "attestation") throw new Error("nonce mismatch");
            return (keyedVerifier(() => `k${++verified}`, new Date(now.getTime() + 60_000)).verifyV3At as (...a: unknown[]) => Promise<VerificationReport>)(...args);
          },
        } as unknown as Verifier,
        fetch: async () => {
          fail.fetched?.();
          if (fail.gate !== undefined) await fail.gate;
          if (fail.next === "network") throw new TypeError("fetch failed");
          return new Response(new Uint8Array([1]));
        },
        clock: () => now,
        sleep: async () => {},
      });
      const mode: Mode = {
        name: "tls",
        validateRequest: () => {},
        bind(v) {
          const key = v.tlsPublicKeyFP!;
          return {
            fetch: async () => {
              if (peer.key !== "" && peer.key !== key) throw new PeerLacksKeyError("peer changed key");
              sent.push(key);
              return new Response(key);
            },
            close: () => void released.push(`closed ${key}`),
            retire: () => void released.push(`retired ${key}`),
          };
        },
      };
      const t = new KeyedTransport(enclave, mode, () => now);
      return { t, fail, sent, released, peer, verifications: () => verified };
    }

    it("discards a fresh verification when the failure is an attestation failure, so the next request verifies again and sends nothing until one succeeds", async () => {
      const { t, fail, sent, released } = await failing();
      expect(await (await t.fetch(`https://${HOST}/v1/chat`)).text()).toBe("k1");

      fail.next = "attestation";
      await expect(t.reverify()).rejects.toThrow(AttestationError);
      // The binding's idle connections are released at once, not when a newer verification replaces it.
      expect(released).toEqual(["retired k1"]);
      // The last attempt is the failure, not the earlier success, and no request goes out under that success.
      expect(t.lastVerificationAttempt()?.error).toBeInstanceOf(AttestationError);
      await expect(t.fetch(`https://${HOST}/v1/chat`)).rejects.toThrow(AttestationError);
      await expect(t.ensureVerified()).rejects.toThrow(AttestationError);
      expect(sent).toEqual(["k1"]);

      fail.next = undefined;
      expect(await (await t.fetch(`https://${HOST}/v1/chat`)).text()).toBe("k2");
      expect(sent).toEqual(["k1", "k2"]);
      // The discarded binding is released once, and closed with the rest when the transport closes.
      expect(released).toEqual(["retired k1"]);
      t.close();
      expect(released).toEqual(["retired k1", "closed k2", "closed k1"]);
    });

    it("discards it after the attestation failure of a given document's verification as well", async () => {
      const { t, fail, sent } = await failing();
      await t.ensureVerified();
      fail.next = "attestation";
      await expect(t.verifyDocument(new Uint8Array([1]), new Uint8Array(32))).rejects.toThrow(AttestationError);
      fail.next = undefined;
      expect(await (await t.fetch(`https://${HOST}/v1/chat`)).text()).toBe("k2");
      expect(sent).toEqual(["k2"]);
    });

    it("keeps a fresh verification after a network failure or the caller's abort, so the next request goes out under it without verifying again", async () => {
      const { t, fail, sent, released, verifications } = await failing();
      await t.ensureVerified();
      fail.next = "network";
      await expect(t.reverify()).rejects.toThrow(NetworkError);

      // An abort while the re-verification is under way stops the caller
      // waiting; the verification goes on, and its network failure keeps
      // the cached one too.
      let open!: () => void;
      fail.gate = new Promise<void>((resolve) => (open = resolve));
      const started = new Promise<void>((resolve) => (fail.fetched = resolve));
      const controller = new AbortController();
      const reason = new Error("gave up");
      const aborted = t.reverify(controller.signal);
      await started;
      controller.abort(reason);
      await expect(aborted).rejects.toBe(reason);
      // The abandoned verification has no outcome yet, so the last attempt is still the earlier network failure.
      expect(t.lastVerificationAttempt()?.error).toBeInstanceOf(NetworkError);
      // Another call joins the verification still under way and sees its failure.
      const joined = t.reverify();
      open();
      fail.gate = undefined;
      fail.fetched = undefined;
      await expect(joined).rejects.toThrow(NetworkError);
      expect(await (await t.fetch(`https://${HOST}/v1/chat`)).text()).toBe("k1");
      expect(sent).toEqual(["k1"]);
      expect(released).toEqual([]);
      expect(verifications()).toBe(1);
    });

    it("discards the verification after a key rejection whose recovery fails attestation, and recovers on a later request once attestation succeeds", async () => {
      const { t, fail, sent, peer } = await failing();
      await t.ensureVerified();
      peer.key = "k2";
      fail.next = "attestation";
      const replayed = withReplay(t.fetch, isKeyRejection);
      await expect(replayed(`https://${HOST}/v1/chat`, { method: "POST", body: "payload" })).rejects.toThrow(AttestationError);
      await expect(t.fetch(`https://${HOST}/v1/chat`)).rejects.toThrow(AttestationError);
      expect(sent).toEqual([]);
      fail.next = undefined;
      expect(await (await t.fetch(`https://${HOST}/v1/chat`)).text()).toBe("k2");
      expect(sent).toEqual(["k2"]);
    });
  });

  it("reports a key rejection it cannot replay, because the body is a stream, as an attestation error that is no longer replayable", async () => {
    const t = await transport(
      () => "k1",
      () => "k2",
    );
    const replayed = withReplay(t.fetch, isKeyRejection);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode("s"));
        c.close();
      },
    });
    const err = await replayed(`https://${HOST}/v1/chat`, { method: "POST", body: stream }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AttestationError);
    expect(err).not.toBeInstanceOf(KeyRejectionError);
    expect(isKeyRejection(err)).toBe(false);
    expect((err as Error).message).toBe("attestation error: peer changed key; cannot replay the request after key rotation: body is not replayable");
    expect((err as Error).cause).toBeInstanceOf(PeerLacksKeyError);
    expect(((err as Error).cause as Error).message).toBe("attestation error: peer changed key");
  });

  it("reports a replay the peer rejects again as an attestation error carrying both rejections", async () => {
    let verified = 0;
    const t = await transport(
      () => `k${++verified}`,
      () => "other",
    );
    const replayed = withReplay(t.fetch, isKeyRejection);
    const err = await replayed(`https://${HOST}/v1/chat`, { method: "POST", body: "payload" }).catch((e: unknown) => e);
    expect(verified).toBe(2);
    expect(err).toBeInstanceOf(AttestationError);
    expect(err).not.toBeInstanceOf(KeyRejectionError);
    expect(isKeyRejection(err)).toBe(false);
    expect((err as Error).message).toBe("attestation error: peer changed key; the replay failed too; first attempt: attestation error: peer changed key");
    expect((err as Error).cause).toBeInstanceOf(PeerLacksKeyError);
  });
});
