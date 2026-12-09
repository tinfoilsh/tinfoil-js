/**
 * The clients in a browser: EHBP is the only transport and the default, TLS
 * is refused with the browser limitation named, the cache secret lives in
 * memory, OpenAI clients take a bearer token, and a sealed streamed response
 * is observed chunk by chunk. The enclave is an EHBP peer behind a mocked
 * fetch, since a page can't start a server.
 */
import { KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, UsageError, type VerificationReport, type Verifier } from "@tinfoilsh/verifier";
import { Identity, PROTOCOL } from "ehbp";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createEnclaveHTTPClient, EnclaveHTTPClient, resolveTransport, type EnclaveClientSeams } from "../src/enclave-client.js";
import { ConfigurationError } from "../src/errors.js";
import { resetProcessUserCacheSecretForTests, resolveUserCacheSecret } from "../src/internal/cachesecret.js";
import { PLATFORM } from "../src/internal/platform.js";
import { isRouterHost } from "../src/internal/router.js";
import { isCertificateError } from "../src/internal/transport/pin-errors.js";
import { tlsMode } from "../src/internal/transport/tls.js";
import { WS_PLATFORM } from "../src/internal/transport/ws.js";
import { checkWebSocketCapability } from "../src/internal/websocket.js";
import { createGatewayHTTPClient, GatewayHTTPClient } from "../src/gateway-client.js";
import { createTinfoilClient, OpenAIClient } from "../src/openai-client.js";
import type { Fetch } from "../src/options.js";
import { createRouterHTTPClient, RouterHTTPClient, type RouterClientSeams } from "../src/router-client.js";
import * as browserEntry from "../src/index.browser.js";
import * as openaiEntry from "../src/openai.js";
import { createRealtimeWebSocket } from "../src/realtime.js";
import { createWebSocket, pinnedWebSocketOptions } from "../src/websocket.js";
import { createEhbpPeer, fetchOf, paced, type EhbpPeer } from "./helpers/ehbp-peer.js";
import { recordingFetch } from "./helpers/network.js";
import { openAIOver } from "./helpers/openai.js";
import { lastFacts, verifiedReport } from "./helpers/report.js";

const ENCLAVE = "enclave.example";
let peer: EhbpPeer;
let sseEnded = false;

/** A verifier whose documents endorse `hpke` in `hpkeFormat`, if set, and an `hpke-pq` key, if `hpkePQ` is set. */
function verifier(hpke: string | undefined, hpkeFormat: string = KEY_X25519_HPKE_V1_FORMAT, hpkePQ?: string): Verifier {
  return {
    checkPinVerifiability: ({ repo = "" }: { repo?: string }) => {
      if (repo === "") throw new UsageError("repo required");
    },
    verifyV3At: async () => {
      const material = [
        { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: "ab".repeat(32) },
        ...(hpke === undefined ? [] : [{ id: "hpke", format: hpkeFormat, data: hpke }]),
        ...(hpkePQ === undefined ? [] : [{ id: "hpke-pq", format: KEY_MLKEM768_X25519_HPKE_V1_FORMAT, data: hpkePQ }]),
      ];
      return verifiedReport({
        cryptoMaterial: material.map((m) => ({ ...m })),
        tlsPublicKeyFP: "ab".repeat(32),
        hpkePublicKey: hpke,
        hpkePQPublicKey: hpkePQ,
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      });
    },
  } as unknown as Verifier;
}

const documentFetch: Fetch = async () => new Response(new Uint8Array([1]));

function completion(content: string): unknown {
  return { id: "c", object: "chat.completion", created: 1, model: "test", choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }] };
}

function seams(): EnclaveClientSeams & RouterClientSeams {
  return {
    documentFetch,
    sleep: async () => {},
    ehbp: { fetch: fetchOf(peer) },
    routerFetch: async () => new Response(new Uint8Array([1]), { headers: { "Tinfoil-Router-Host": ENCLAVE } }),
  };
}

beforeAll(async () => {
  peer = await createEhbpPeer((seen) => {
    if (seen.path === "/sse") {
      sseEnded = false;
      return { headers: { "content-type": "text/event-stream" }, body: paced(["data: a\n\n", "data: b\n\n", "data: c\n\n"], 80, () => (sseEnded = true)) };
    }
    if (seen.path === "/catalog") {
      return { headers: { "content-type": "application/json" }, body: JSON.stringify({ "test-model": { repo: "tinfoilsh/test", hosts: ["replica.example"] } }) };
    }
    if (seen.path.endsWith("/chat/completions")) {
      return { headers: { "content-type": "application/json" }, body: JSON.stringify(completion(seen.sealed ? "sealed" : "plain")) };
    }
    return { headers: { "content-type": "application/json" }, body: JSON.stringify({ path: seen.path, sealed: seen.sealed, text: new TextDecoder().decode(seen.body) }) };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the browser entry", () => {
  it("runs the browser variants of the platform-specific modules", () => {
    expect(PLATFORM).toBe("browser");
    expect(WS_PLATFORM).toBe("browser");
    expect(() => tlsMode()).toThrow(/not available in browsers/);
  });

  it("resolves the WebSocket modules without the runtime's TLS support", () => {
    // The pin's error classification is all the browser-safe WebSocket module reaches; it runs here as is.
    expect(isCertificateError({ code: "CERT_HAS_EXPIRED" })).toBe(true);
    expect(isCertificateError({ code: "ECONNRESET" })).toBe(false);
    expect(() => checkWebSocketCapability()).toThrow(/browsers don't expose/);
  });

  it("exports the same surface as the Node entry", async () => {
    const node = await import("../src/index.js");
    expect(Object.keys(browserEntry).sort()).toEqual(Object.keys(node).sort());
  });

  it("defaults to the EHBP transport and refuses TLS, naming the browser limitation", async () => {
    expect(resolveTransport(undefined).mode).toBe("ehbp");
    expect(() => resolveTransport({ kind: "tls" })).toThrow(/browsers don't expose/);
    const rejected = browserEntry.EnclaveHTTPClient.create(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "tls" } });
    await expect(rejected).rejects.toBeInstanceOf(browserEntry.ConfigurationError);
    await expect(rejected).rejects.toThrow(/TLS transport \(\{ kind: "tls" \}\) pins the server certificate, which browsers don't expose/);
    await expect(browserEntry.RouterHTTPClient.create({ transport: { kind: "tls" } })).rejects.toThrow(/browsers don't expose/);
  });

  it("keeps one in-memory cache secret for the page, without warning", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    resetProcessUserCacheSecretForTests();
    const first = resolveUserCacheSecret(undefined);
    expect(first).toMatch(/^[0-9a-f]{64}$/);
    expect(resolveUserCacheSecret(undefined)).toBe(first);
    expect(resolveUserCacheSecret("mine")).toBe("mine");
    expect(warn).not.toHaveBeenCalled();
  });
});

describe("EnclaveHTTPClient in a browser", () => {
  it("verifies, seals requests to the enclave's key, and restricts the origin", async () => {
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) });
    expect(client).toBeInstanceOf(EnclaveHTTPClient);
    expect(client.enclave).toBe(ENCLAVE);
    expect(client.baseURL).toBe(`https://${ENCLAVE}/`);
    expect(lastFacts(client)?.hpkePublicKey).toBe(peer.publicKeyHex);
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "prompt" });
    expect(await res.json()).toEqual({ path: "/echo", sealed: true, text: "prompt" });
    await expect(client.fetch("https://other.example/echo")).rejects.toThrow(/client is bound to enclave/);
  });

  it("seals requests to a key in the MLKEM768-X25519 format with that KEM, and opens the responses", async () => {
    const hybrid = await createEhbpPeer((seen) => ({ body: JSON.stringify({ sealed: seen.sealed, text: new TextDecoder().decode(seen.body) }) }), 0x647a);
    const network = recordingFetch(fetchOf(hybrid));
    const client = await createEnclaveHTTPClient(
      ENCLAVE,
      { kind: "repoPin", repo: "tinfoilsh/repo" },
      {},
      { ...seams(), ehbp: { fetch: network.fetch }, verifier: verifier(hybrid.publicKeyHex, KEY_MLKEM768_X25519_HPKE_V1_FORMAT) },
    );
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "a post-quantum prompt" });
    expect(await res.json()).toEqual({ sealed: true, text: "a post-quantum prompt" });
    expect(network.seen[0]!.headers.get(PROTOCOL.ENCAPSULATED_KEY_HEADER)).toMatch(/^[0-9a-f]{2240}$/);
  });

  it("seals to the hpke-pq key with MLKEM768-X25519 when the document also endorses an X25519 hpke key", async () => {
    const hybrid = await createEhbpPeer((seen) => ({ body: JSON.stringify({ sealed: seen.sealed, text: new TextDecoder().decode(seen.body) }) }), 0x647a);
    const network = recordingFetch(fetchOf(hybrid));
    const client = await createEnclaveHTTPClient(
      ENCLAVE,
      { kind: "repoPin", repo: "tinfoilsh/repo" },
      {},
      { ...seams(), ehbp: { fetch: network.fetch }, verifier: verifier(peer.publicKeyHex, KEY_X25519_HPKE_V1_FORMAT, hybrid.publicKeyHex) },
    );
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "a post-quantum prompt" });
    expect(await res.json()).toEqual({ sealed: true, text: "a post-quantum prompt" });
    expect(network.seen[0]!.headers.get(PROTOCOL.ENCAPSULATED_KEY_HEADER)).toMatch(/^[0-9a-f]{2240}$/);
  });

  it("sends sealed requests through the fetch option under the default mode, and refuses it with the TLS mode before any I/O", async () => {
    const network = recordingFetch(fetchOf(peer));
    const documents = { count: 0 };
    const counting: Fetch = async () => {
      documents.count++;
      return new Response(new Uint8Array([1]));
    };
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "ehbp", fetch: network.fetch } }, { verifier: verifier(peer.publicKeyHex), documentFetch: counting, sleep: async () => {} });
    expect(documents.count).toBe(1);
    expect(network.seen).toHaveLength(0);
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "prompt", headers: { authorization: "Bearer t" } });
    expect(await res.json()).toEqual({ path: "/echo", sealed: true, text: "prompt" });
    expect(network.seen).toHaveLength(1);
    expect(network.seen[0]!.headers.has(PROTOCOL.ENCAPSULATED_KEY_HEADER)).toBe(true);
    expect(network.seen[0]!.headers.get("authorization")).toBe("Bearer t");
    expect(network.seen[0]!.body).not.toContain("prompt");
    const bodiless = await (await client.fetch(`https://${ENCLAVE}/echo`)).json();
    expect(bodiless).toEqual({ path: "/echo", sealed: false, text: "" });
    expect(network.seen).toHaveLength(2);
    expect(documents.count).toBe(1);

    // The factory refuses the TLS transport for the browser's reason.
    const before = peer.seen.length;
    await expect(createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, { transport: { kind: "tls" } }, { verifier: verifier(peer.publicKeyHex), documentFetch: counting })).rejects.toThrow(/browsers don't expose/);
    expect(documents.count).toBe(1);
    expect(peer.seen.length).toBe(before);
    expect(network.seen).toHaveLength(2);
  });

  it("closes, refusing further use while keeping the last verification, and disposes with the async-dispose symbol", async () => {
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) });
    await client.close();
    await client.close();
    expect(lastFacts(client)?.hpkePublicKey).toBe(peer.publicKeyHex);
    await expect(client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "x" })).rejects.toThrow(/client is closed/);
    await expect(client.ensureVerified()).rejects.toBeInstanceOf(ConfigurationError);
    const disposed = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) });
    const dispose = (disposed as unknown as Record<symbol, () => Promise<void>>)[Symbol.asyncDispose ?? Symbol.for("Symbol.asyncDispose")];
    expect(typeof dispose).toBe("function");
    await dispose.call(disposed);
    await expect(disposed.reverify()).rejects.toThrow(/client is closed/);
  });

  it("reports an enclave without an EHBP key as an attestation failure", async () => {
    await expect(createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(undefined) })).rejects.toBeInstanceOf(browserEntry.AttestationError);
  });

  it("replays once after the enclave rotates its key", async () => {
    const stale = await (await Identity.generate()).getPublicKeyHex();
    let verifications = 0;
    const rotating = { ...verifier(peer.publicKeyHex), verifyV3At: (...args: unknown[]) => (verifier(verifications++ === 0 ? stale : peer.publicKeyHex).verifyV3At as (...a: unknown[]) => Promise<VerificationReport>)(...args) } as Verifier;
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: rotating });
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "again" });
    expect((await res.json()).text).toBe("again");
    expect(verifications).toBe(2);
  });

  it("delivers a sealed streamed response chunk by chunk", async () => {
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) });
    const res = await client.fetch(`https://${ENCLAVE}/sse`, { method: "POST", body: "{}" });
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    expect(decoder.decode(first.value)).toBe("data: a\n\n");
    expect(sseEnded).toBe(false);
    const second = await reader.read();
    expect(decoder.decode(second.value)).toBe("data: b\n\n");
    expect(sseEnded).toBe(false);
    const third = await reader.read();
    expect(decoder.decode(third.value)).toBe("data: c\n\n");
    expect((await reader.read()).done).toBe(true);
    expect(sseEnded).toBe(true);
  });

  it("gives a sealed response a session recovery token that opens its sealed form in another page", async () => {
    // The relay keeps the sealed form of the response, as a server handing a stream to a page would.
    const sealedForms: Response[] = [];
    const relay: Fetch = async (input, init) => {
      const response = await fetchOf(peer)(input, init);
      const [forClient, forRelay] = response.body!.tee();
      sealedForms.push(new Response(forRelay, { status: response.status, headers: response.headers }));
      return new Response(forClient, { status: response.status, headers: response.headers });
    };
    const client = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { verifier: verifier(peer.publicKeyHex), ...seams(), ehbp: { fetch: relay } });
    const res = await client.fetch(`https://${ENCLAVE}/echo`, { method: "POST", body: "resume me" });
    const token = browserEntry.serializeSessionRecoveryToken(await browserEntry.sessionRecoveryToken(res));
    expect(await res.json()).toEqual({ path: "/echo", sealed: true, text: "resume me" });

    const opened = await browserEntry.decryptResponseWithToken(sealedForms[sealedForms.length - 1]!, browserEntry.deserializeSessionRecoveryToken(token));
    expect(await opened.json()).toEqual({ path: "/echo", sealed: true, text: "resume me" });
    await expect(browserEntry.sessionRecoveryToken(new Response("plain"))).rejects.toBeInstanceOf(ConfigurationError);
  });
});

describe("OpenAI clients in a browser", () => {
  it("refuses an API key, even with dangerouslyAllowBrowser, naming the bearer token, before any I/O of its own", async () => {
    const documents = { count: 0 };
    const counting: Fetch = async () => {
      documents.count++;
      return new Response(new Uint8Array([1]));
    };
    const before = peer.seen.length;
    // The recommended client checks its OpenAI options before it discovers a router.
    for (const options of [{ apiKey: "k" }, { apiKey: "k", dangerouslyAllowBrowser: true }]) {
      const failure = createTinfoilClient(options, { ...seams(), routerFetch: counting, documentFetch: counting }, {});
      await expect(failure).rejects.toBeInstanceOf(ConfigurationError);
      await expect(failure).rejects.toThrow(/belongs on a server; in a browser, give a bearerToken/);
    }
    await expect(openaiEntry.createClient({ apiKey: "k" })).rejects.toThrow(/belongs on a server; in a browser, give a bearerToken/);
    expect(documents.count).toBe(0);
    expect(peer.seen.length).toBe(before);
    // The OpenAI client over an HTTP client that was already created refuses it synchronously, sending nothing.
    const http = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) });
    const verified = peer.seen.length;
    for (const options of [{ apiKey: "k" }, { apiKey: "k", dangerouslyAllowBrowser: true }]) {
      expect(() => new OpenAIClient(http, options)).toThrow(/belongs on a server; in a browser, give a bearerToken/);
    }
    expect(peer.seen.length).toBe(verified);
  });

  it("refuses an API key given to a clone in a page", async () => {
    const ai = await openAIOver(createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) }), { bearerToken: "jwt" });
    expect(() => ai.withOptions({ apiKey: "k" })).toThrow(ConfigurationError);
    expect(ai.withOptions({ bearerToken: "jwt2" }).apiKey).toBe("jwt2");
  });

  it("allows a bearer token and sends it as the credential", async () => {
    const ai = await openAIOver(createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { ...seams(), verifier: verifier(peer.publicKeyHex) }), { bearerToken: "jwt" });
    expect(ai).toBeInstanceOf(OpenAIClient);
    expect(ai.apiKey).toBe("jwt");
    const reply = await ai.chat.completions.create({ model: "test", messages: [{ role: "user", content: "hi" }] });
    expect(reply.choices[0]!.message.content).toBe("sealed");
    const last = peer.seen[peer.seen.length - 1]!;
    expect(last.headers.authorization).toBe("Bearer jwt");
    expect(last.sealed).toBe(true);
  });

  it("creates the recommended client over the discovered router with the cache secret spliced in", async () => {
    const ai = await createTinfoilClient({ bearerToken: "jwt" }, { ...seams(), verifier: verifier(peer.publicKeyHex) }, {});
    expect(ai).toBeInstanceOf(OpenAIClient);
    expect(ai.httpClient).toBeInstanceOf(RouterHTTPClient);
    expect(ai.httpClient.enclave).toBe(ENCLAVE);
    expect(ai.baseURL).toBe(`https://${ENCLAVE}/v1/`);
    const reply = await ai.chat.completions.create({ model: "test", messages: [{ role: "user", content: "hi" }] });
    expect(reply.choices[0]!.message.content).toBe("sealed");
    const body = JSON.parse(new TextDecoder().decode(peer.seen[peer.seen.length - 1]!.body));
    expect(body.user_cache_secret).toBe(resolveUserCacheSecret(undefined));
    expect(body.model).toBe("test");
  });
});

describe("RouterHTTPClient in a browser", () => {
  it("discovers a router through the browser entry's relay helper, reading its host from the response header through the Headers API", async () => {
    const relayed: string[] = [];
    const relayFetch: Fetch = async (input) => {
      relayed.push(String(input));
      return new Response(new Uint8Array([1]), { headers: { "Tinfoil-Router-Host": ENCLAVE } });
    };
    const documents = { count: 0 };
    const client = await createRouterHTTPClient(
      { fetchRouterAttestation: browserEntry.routerAttestationRelay("https://app.example/tinfoil", { fetch: relayFetch }) },
      { ...seams(), routerFetch: undefined, documentFetch: async () => (documents.count++, new Response(new Uint8Array([1]))), verifier: verifier(peer.publicKeyHex) },
    );
    expect(client.enclave).toBe(ENCLAVE);
    expect(relayed).toHaveLength(1);
    expect(relayed[0]).toMatch(/^https:\/\/app\.example\/tinfoil\/router-attestation\?nonce=[0-9a-f]{64}$/);
    // The candidate's document came with it.
    expect(documents.count).toBe(0);
    const res = await client.fetch(`https://${ENCLAVE}/v1/chat/completions`, { method: "POST", body: '{"model":"test"}', headers: { "content-type": "application/json" } });
    expect(((await res.json()) as { choices: { message: { content: string } }[] }).choices[0]!.message.content).toBe("sealed");
    await client.close();
  });

  it("accepts only the canonical spelling of a bracketed IPv6 router host, as the URL parser here serializes it", () => {
    for (const host of ["[2001:db8::1]", "[2001:DB8::1]:8443", "[::1]"]) expect(isRouterHost(host), host).toBe(true);
    for (const host of ["[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]", "[fe80::1%25en0]", "[192.0.2.1]", "[::1]:0", "[::1]:443", "[::ffff:192.0.2.1]", "[::ffff:c000:201]"]) expect(isRouterHost(host), host).toBe(false);
  });

  it("falls back when the relay's response doesn't expose the router's host to the page, or repeats it", async () => {
    const responses: (() => Response)[] = [
      () => new Response(new Uint8Array([1])),
      () => new Response(new Uint8Array([1]), { headers: [["Tinfoil-Router-Host", ENCLAVE], ["Tinfoil-Router-Host", "other.example"]] }),
      () => new Response(new Uint8Array([1]), { headers: [["Tinfoil-Router-Host", ENCLAVE], ["Tinfoil-Router-Host", ENCLAVE]] }),
    ];
    for (const respond of responses) {
      const client = await createRouterHTTPClient(
        { fetchRouterAttestation: browserEntry.routerAttestationRelay("https://app.example/tinfoil", { fetch: async () => respond() }) },
        { ...seams(), routerFetch: undefined, verifier: verifier(peer.publicKeyHex) },
      );
      expect(client.enclave).toBe("inference.tinfoil.sh");
      await client.close();
    }
  });
});

describe("the gateway in a browser", () => {
  it("fetches the catalog, verifies a replica through the gateway, and seals a completion to it", async () => {
    const peerFetch = fetchOf(peer);
    const gatewaySeams = { ...seams(), catalogFetch: peerFetch, documentFetch: peerFetch };
    const modelPins = new Map([["test-model", { repo: "tinfoilsh/test" }]]);
    const http = await createGatewayHTTPClient({ modelPins, url: "https://gateway.example/" }, { ...gatewaySeams, verifier: verifier(peer.publicKeyHex) });
    expect(http).toBeInstanceOf(GatewayHTTPClient);
    expect(await http.models()).toEqual(["test-model"]);
    const ai = await openAIOver(createGatewayHTTPClient({ modelPins, url: "https://gateway.example/" }, { ...gatewaySeams, verifier: verifier(peer.publicKeyHex) }), { bearerToken: "jwt" });
    const reply = await ai.chat.completions.create({ model: "test-model", messages: [{ role: "user", content: "hi" }] });
    expect(reply.choices[0]!.message.content).toBe("sealed");
    const last = peer.seen[peer.seen.length - 1]!;
    expect(last.headers["x-tinfoil-enclave-url"]).toBe("https://replica.example");
    expect(last.headers["x-tinfoil-model"]).toBe("test-model");
    const sent = JSON.parse(new TextDecoder().decode(last.body)) as Record<string, unknown>;
    expect(sent.cache_salt).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(ai.httpClient.replicas().map((r) => r.host)).toEqual(["replica.example"]);
  });
});

describe("WebSockets in a browser", () => {
  it("refuses a pinned WebSocket, its ws settings and a realtime session, naming the browser limitation, without any I/O", async () => {
    const calls = { documents: 0 };
    const counting: Fetch = async () => {
      calls.documents++;
      return new Response(new Uint8Array([1]));
    };
    const http = await createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { verifier: verifier(peer.publicKeyHex), ...seams(), documentFetch: counting });
    const before = calls.documents;
    await expect(createWebSocket(http, "/v1/realtime")).rejects.toThrow(/browsers don't expose/);
    await expect(pinnedWebSocketOptions(http)).rejects.toBeInstanceOf(ConfigurationError);
    expect(calls.documents).toBe(before);
    const ai = await openAIOver(createEnclaveHTTPClient(ENCLAVE, { kind: "repoPin", repo: "tinfoilsh/repo" }, {}, { verifier: verifier(peer.publicKeyHex), ...seams(), documentFetch: counting }), { bearerToken: "jwt" });
    const beforeRealtime = calls.documents;
    await expect(createRealtimeWebSocket(ai, { model: "m" })).rejects.toBeInstanceOf(ConfigurationError);
    expect(calls.documents).toBe(beforeRealtime);
    expect(typeof browserEntry.createWebSocket).toBe("function");
  });
});
