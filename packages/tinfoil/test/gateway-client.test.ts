/**
 * The gateway clients end to end against the local EHBP server standing in
 * for the gateway: option checks and a factory without network I/O, a
 * replica picked by the gateway or taken from a catalog, requests sealed to
 * the verified replica with the cache scope and hints applied, the replica
 * that a conversation is kept on, the replica listing, and the OpenAI client
 * over it.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AttestationError, ConfigurationError, findTinfoilError, NetworkError, TinfoilError } from "../src/errors.js";
import { createGatewayHTTPClient, DEFAULT_GATEWAY_URL, fetchCatalog, GatewayHTTPClient, type GatewayClientSeams } from "../src/gateway-client.js";
import { InternalServerError, NotFoundError } from "../src/openai.js";
import { OpenAIClient } from "../src/openai-client.js";
import type { Catalog, Fetch, GatewayOptions } from "../src/options.js";
import { SDK_VERSION } from "../src/version.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, SEV_SNP_REPORT_V1_FORMAT, UsageError, VerificationError, Verifier } from "../../verifier/src/index.js";
import { FORMAT_V2, FORMAT_V3 } from "../../verifier/src/document/collateral/collateral.js";
import { buildDocument } from "../../verifier/test/helpers/builder.js";
import { startEhbpServer, type EhbpServer, type Reply, type Seen } from "./helpers/ehbp-server.js";
import { recordingFetch } from "./helpers/network.js";
import { expectWithOptionsRefusesTransportOptions } from "./helpers/transport-options.js";
import { openAIOver } from "./helpers/openai.js";
import { verifiedReport } from "./helpers/report.js";
import { sentFor } from "./helpers/cache-scope.js";

const GATEWAY_URL = "https://gateway.example/";
/** Where an OpenAI client over the gateway sends its requests: the default API path under the gateway's URL. */
const API_URL = `${GATEWAY_URL}v1/`;
/** The models that the local gateway serves: the repository that it names for each, and the replicas that it picks among. */
const CATALOG: Record<string, { repo: string; hosts: string[] }> = { "test-model": { repo: "tinfoilsh/test", hosts: ["replica-a.example", "replica-b.example"] }, other: { repo: "tinfoilsh/other", hosts: ["o.example"] } };
/** Pins both of the gateway's models to the repositories that it names. */
const PINS = new Map([["test-model", { repo: "tinfoilsh/test" }], ["other", { repo: "tinfoilsh/other" }]]);
/** A model that the local gateway serves and has no healthy replica of. */
const DRAINED = "drained-model";
/** The local gateway's error answers to a request for a replica: for a model that it doesn't serve, and for one without a healthy replica. */
const NOT_SERVED = { status: 404, headers: { "content-type": "application/json" }, body: '{"error":{"message":"model not found","type":"invalid_request_error","code":"model_not_found"}}' };
const NO_REPLICA = { status: 503, headers: { "content-type": "application/json", "retry-after": "7" }, body: '{"error":{"message":"no healthy replica","type":"service_unavailable"}}' };
let gateway: EhbpServer;

/** The local gateway's answer to a request for a replica: the first of the model's replicas that the request doesn't exclude. */
function pickReplica(seen: Seen): Reply {
  const model = String(seen.headers["x-tinfoil-model"]);
  if (model === DRAINED) return NO_REPLICA;
  const entry = CATALOG[model];
  if (entry === undefined) return NOT_SERVED;
  const excluded = (new URL(seen.path, GATEWAY_URL).searchParams.get("exclude") ?? "").split(",");
  const label = entry.hosts.find((host) => !excluded.includes(host));
  if (label === undefined) return NO_REPLICA;
  return { headers: { "content-type": "application/octet-stream", "x-tinfoil-seal": label, "x-tinfoil-repo": entry.repo }, body: new Uint8Array([1]) };
}

/** The model list that the local gateway answers with. */
const MODEL_LIST = { object: "list", data: Object.keys(CATALOG).map((id) => ({ id, object: "model", created: 0, owned_by: "tinfoil" })) };

/** The SDK's name and version, as every request to the gateway carries them. */
const SDK_IDENTITY = { "tinfoil-sdk": "tinfoil-js", "tinfoil-sdk-version": SDK_VERSION };
/** The requests for a replica among `calls`. */
const picksIn = (calls: readonly string[]): string[] => calls.filter((call) => call.includes("/replica-attestation?"));
/** The attestation fetches that the gateway relayed among `calls`. */
const relayedIn = (calls: readonly string[]): string[] => calls.filter((call) => call.includes("/.well-known/tinfoil-attestation?"));

function verifier(hpke: string): Verifier {
  return {
    checkPinVerifiability: ({ repo = "" }: { repo?: string }) => {
      if (repo === "") throw new UsageError("repo required");
    },
    verifyV3At: async () => {
      const material = [
        { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: "ab".repeat(32) },
        { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: hpke },
      ];
      return verifiedReport({
        cryptoMaterial: material.map((m) => ({ ...m })),
        tlsPublicKeyFP: "ab".repeat(32),
        hpkePublicKey: hpke,
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      });
    },
  } as unknown as Verifier;
}

/** A fetch that sends requests addressed to the gateway's name to `server`, the local server standing in for it. */
function toLocal(calls?: string[], server: EhbpServer = gateway): Fetch {
  return (input, init) => {
    const request = new Request(input, init);
    calls?.push(request.url);
    const url = new URL(request.url);
    const local = new URL(server.origin);
    url.protocol = local.protocol;
    url.host = local.host;
    return fetch(new Request(url, request));
  };
}

function seams(extra: Partial<GatewayClientSeams> = {}): GatewayClientSeams & { calls: string[] } {
  const calls: string[] = [];
  return { calls, documentFetch: toLocal(calls), sleep: async () => {}, ehbp: { fetch: toLocal() }, resolveSecret: (s) => s || "resolved-secret", ...extra };
}

function completion(content: string): unknown {
  return { id: "c", object: "chat.completion", created: 1, model: "test", choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }] };
}

beforeAll(async () => {
  gateway = await startEhbpServer((seen) => {
    // A gateway mounted under /mount serves the same endpoints under that path.
    const path = seen.path.replace(/^\/mount(?=\/)/, "");
    if (path === "/catalog") return { headers: { "content-type": "application/json" }, body: JSON.stringify(CATALOG) };
    if (path.startsWith("/replica-attestation?")) return pickReplica(seen);
    if (seen.method === "GET" && path.split("?")[0] === "/v1/models") {
      // The local gateway redirects a request for its model list where the request says.
      const location = new URL(seen.path, GATEWAY_URL).searchParams.get("redirect");
      if (location !== null) return { status: 302, headers: { location } };
      return { headers: { "content-type": "application/json" }, body: JSON.stringify(MODEL_LIST) };
    }
    if (path.startsWith("/.well-known/tinfoil-attestation")) return { headers: { "content-type": "application/octet-stream" }, body: new Uint8Array([1]) };
    if (path === "/v1/chat/completions" && seen.headers["x-raw"] === undefined) {
      return { headers: { "content-type": "application/json" }, body: JSON.stringify(completion(seen.sealed ? "sealed" : "plain")) };
    }
    return { headers: { "content-type": "text/plain" }, body: new TextDecoder().decode(seen.body) };
  });
});

afterAll(async () => {
  await gateway.close();
});

describe("GatewayHTTPClient.create", () => {
  it("checks its options before fetching anything", async () => {
    const s = seams();
    const v = verifier(gateway.publicKeyHex);
    const cases: GatewayOptions[] = [
      { modelPins: PINS, url: "http://gateway.example/v1/" },
      { modelPins: PINS, url: "not a url" },
      { modelPins: PINS, url: "ftp://gateway.example/v1/" },
      { modelPins: PINS, url: "https://user:pw@gateway.example/v1/" },
      { modelPins: PINS, url: "https://gateway.example/v1/?key=1" },
      { modelPins: PINS, url: "https://gateway.example/v1/#frag" },
      { modelPins: new Map([["m", { repo: "other/m" }]]) },
    ];
    for (const options of cases) {
      await expect(createGatewayHTTPClient(options, { ...s, verifier: v }), JSON.stringify(options.url)).rejects.toBeInstanceOf(ConfigurationError);
    }
    expect(s.calls).toEqual([]);
    expect(DEFAULT_GATEWAY_URL).toBe("https://inference-gateway.tinfoil.sh/");
  });

  it("does no network I/O, and reports an unreachable gateway as a network error on a model's first request", async () => {
    const unreachable = seams({
      documentFetch: async () => {
        throw new TypeError("fetch failed");
      },
    });
    const cut = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { ...unreachable, verifier: verifier(gateway.publicKeyHex) });
    await expect(cut.ensureVerified("test-model")).rejects.toBeInstanceOf(NetworkError);
    // Every fetch that a client can make is recorded: for attestation, and with a request.
    const sent: string[] = [];
    const s = seams({ ehbp: { fetch: toLocal(sent) } });
    const client = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { ...s, verifier: verifier(gateway.publicKeyHex) });
    expect([...s.calls, ...sent]).toEqual([]);
    expect(Object.keys(client)).toEqual(["fetch", "baseURL"]);
    expect(() => ((client as { baseURL: string }).baseURL = "https://evil.example/")).toThrow(TypeError);
    expect(client.baseURL).toBe(GATEWAY_URL);
    expect(client.replicas()).toEqual([]);
    // Without a pin, a model that the gateway names by repository alone is not served.
    for (const modelPins of [undefined, new Map()]) {
      const unpinned = await createGatewayHTTPClient({ modelPins, url: GATEWAY_URL }, { ...seams(), verifier: verifier(gateway.publicKeyHex) });
      await expect(unpinned.ensureVerified("test-model")).rejects.toThrow(/model "test-model" is not pinned/);
      expect(unpinned.replicas()).toEqual([]);
    }
    // With a catalog, the client is built without network I/O as well, and never asks the gateway for a replica.
    const counted = seams({ ehbp: { fetch: toLocal(sent) } });
    const supplied = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL, catalog: () => new Map() as Catalog }, { ...counted, verifier: verifier(gateway.publicKeyHex) });
    expect([...counted.calls, ...sent]).toEqual([]);
    await expect(supplied.ensureVerified("test-model")).rejects.toBeInstanceOf(ConfigurationError);
    expect([...counted.calls, ...sent]).toEqual([]);
    const bare = await createGatewayHTTPClient({ modelPins: PINS, url: "https://gateway.example" }, { ...seams(), verifier: verifier(gateway.publicKeyHex) });
    expect(bare.baseURL).toBe(GATEWAY_URL);
    const padded = await createGatewayHTTPClient({ modelPins: PINS, url: "  https://gateway.example  " }, { ...seams(), verifier: verifier(gateway.publicKeyHex) });
    expect(padded.baseURL).toBe(GATEWAY_URL);
    await expect(bare.fetch("https://other.example/v1/models")).rejects.toThrow(/client is bound/);
  });
});

describe("GatewayHTTPClient.create when no cache secret can be generated", () => {
  it("fails with the error unchanged before any network I/O", async () => {
    const failure = new Error("no secure randomness");
    const s = seams({
      resolveSecret: () => {
        throw failure;
      },
    });
    await expect(createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { ...s, verifier: verifier(gateway.publicKeyHex) })).rejects.toBe(failure);
    expect(s.calls).toEqual([]);
  });
});

describe("GatewayHTTPClient", () => {
  let client: GatewayHTTPClient;
  let s: ReturnType<typeof seams>;

  beforeAll(async () => {
    s = seams();
    client = await createGatewayHTTPClient({ url: GATEWAY_URL, modelPins: new Map([["test-model", { repo: "tinfoilsh/test" }]]) }, { ...s, verifier: verifier(gateway.publicKeyHex) });
  });

  it("asks the gateway for a replica on a model's first request, verifies it and seals the request to it, with the cache scope applied", async () => {
    const body = '{"model":"test-model","prompt_cache_key":"conversation","messages":[{"role":"user","content":"hi"}],"seed":9223372036854775807}';
    const res = await client.fetch(`${API_URL}chat/completions`, { method: "POST", body, headers: { "content-type": "application/json", "x-raw": "1", authorization: "Bearer k" } });
    expect(res.status).toBe(200);
    const received = await res.text();
    // The body carries the two values derived from the client's secret, behind the caller's own bytes.
    const scope = await sentFor("resolved-secret");
    expect(received).toBe(`${body.slice(0, -1)},"user_cache_secret":"${scope.user_cache_secret}","cache_salt":"${scope.cache_salt}"}`);
    // One request for a replica, whose answer carries the replica's attestation: nothing more is fetched to verify it.
    expect(s.calls).toHaveLength(1);
    expect(s.calls[0]).toMatch(/^https:\/\/gateway\.example\/replica-attestation\?nonce=[0-9a-f]{64}$/);
    const last = gateway.seen[gateway.seen.length - 1]!;
    expect(last.sealed).toBe(true);
    expect(last.headers["x-tinfoil-enclave-url"]).toBe("https://replica-a.example");
    expect(last.headers["x-tinfoil-seal"]).toBe("replica-a.example");
    expect(last.headers["x-tinfoil-model"]).toBe("test-model");
    // The hints: the partition, the prompt_cache_key and the first user message, and the size of the body as the caller gave it.
    const hints = String(last.headers["x-tinfoil-cache-hints"]);
    expect(hints).toMatch(new RegExp(`^v=1; p=[0-9a-f]{32}; k=[0-9a-f]{32}; u=[0-9a-f]{32}; c=[0-9a-f]{32}; n=${body.length}$`));
    expect(last.headers).toMatchObject(SDK_IDENTITY);
    // The gateway was asked with the model, the credential and the hints of the request, and the SDK's identity.
    const asked = gateway.seen[gateway.seen.length - 2]!;
    expect(asked.path).toMatch(/^\/replica-attestation\?/);
    expect(asked.headers).toMatchObject({ "x-tinfoil-model": "test-model", authorization: "Bearer k", "x-tinfoil-cache-hints": hints, ...SDK_IDENTITY });
    // No header of either request holds the secret or a value that the body carries for it.
    for (const sent of [last, asked]) {
      for (const kept of ["resolved-secret", ...Object.values(scope)]) expect(JSON.stringify(sent.headers)).not.toContain(kept);
    }
    const current = client.replicas();
    expect(current).toHaveLength(1);
    expect(current[0]).toMatchObject({ host: "replica-a.example", reference: "tinfoilsh/test", pinnedModel: "test-model", models: ["test-model"] });
    expect(current[0]!.lastAttempt.report!.verifiedFacts!.hpkePublicKey).toBe(gateway.publicKeyHex);
    expect(current[0]!.current?.toJSON()).toEqual(current[0]!.lastAttempt.report!.toJSON());
    expect(current[0]!.current?.toJSON().metadata.host).toBe(current[0]!.host);
    expect((await client.ensureVerified("test-model")).verifiedFacts?.hpkePublicKey).toBe(gateway.publicKeyHex);
    // A verification that no request started asks without a credential or hints, and finds the replica already verified.
    expect(picksIn(s.calls)).toHaveLength(2);
    const unprompted = gateway.seen[gateway.seen.length - 1]!;
    expect(unprompted.headers["x-tinfoil-model"]).toBe("test-model");
    expect(unprompted.headers).not.toHaveProperty("authorization");
    expect(unprompted.headers).not.toHaveProperty("x-tinfoil-cache-hints");
    expect(relayedIn(s.calls)).toEqual([]);
    // A later turn of the conversation has the same hints and a larger body: it is sealed to the remembered replica
    // without asking again, under any credential.
    const later = body.replace('"hi"}', '"hi"},{"role":"assistant","content":"hello"},{"role":"user","content":"and then?"}');
    await client.fetch(`${API_URL}chat/completions`, { method: "POST", body: later, headers: { "content-type": "application/json", "x-raw": "1", authorization: "Bearer other" } });
    expect(picksIn(s.calls)).toHaveLength(2);
    const turn = gateway.seen[gateway.seen.length - 1]!;
    expect([turn.sealed, turn.headers["x-tinfoil-seal"], turn.headers["x-tinfoil-cache-hints"]]).toEqual([true, "replica-a.example", hints.replace(`n=${body.length}`, `n=${later.length}`)]);
    // Another first user message has other hints, and so asks the gateway for its replica.
    await client.fetch(`${API_URL}chat/completions`, { method: "POST", body: body.replace('"hi"', '"bye"'), headers: { "content-type": "application/json", "x-raw": "1", authorization: "Bearer k" } });
    expect(picksIn(s.calls)).toHaveLength(3);
    expect(gateway.seen[gateway.seen.length - 2]!.headers["x-tinfoil-cache-hints"]).not.toBe(hints);
    // Verifying the replica again fetches its document through the gateway's relay, with its label.
    await client.reverify("test-model");
    expect(relayedIn(s.calls)).toHaveLength(1);
    expect(relayedIn(s.calls)[0]).toMatch(/^https:\/\/gateway\.example\/\.well-known\/tinfoil-attestation\?nonce=[0-9a-f]{64}&enclave=replica-a\.example$/);
  });

  it("stops a call waiting when its signal aborts, rejecting with the signal's own reason", async () => {
    const reason = new Error("gave up");
    const signal = AbortSignal.abort(reason);
    const before = s.calls.length;
    await expect(client.ensureVerified("test-model", { signal })).rejects.toBe(reason);
    await expect(fetchCatalog("gateway.example", { signal })).rejects.toBe(reason);
    expect(s.calls).toHaveLength(before);
  });

  it("closes: refuses further use, keeps the replicas' last verifications, and closes again without effect", async () => {
    const own = seams();
    const c = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { ...own, verifier: verifier(gateway.publicKeyHex) });
    await c.ensureVerified("test-model");
    const fetched = own.calls.length;
    await c.close();
    await c.close();
    expect(c.replicas()).toHaveLength(1);
    await expect(c.ensureVerified("test-model")).rejects.toThrow(/client is closed/);
    await expect(c.reverify("test-model")).rejects.toBeInstanceOf(ConfigurationError);
    await expect(c.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } })).rejects.toThrow(/client is closed/);
    expect(own.calls).toHaveLength(fetched);
  });

  it("refuses other origins, upgrades, and models that the policy doesn't serve, and returns the gateway's answer for one that the gateway doesn't", async () => {
    await expect(client.fetch("https://other.example/v1/models")).rejects.toThrow(/client is bound/);
    await expect(client.fetch(`${API_URL}realtime`, { headers: { upgrade: "websocket" } })).rejects.toThrow(/protocol upgrade/);
    const sealed = (): number => gateway.seen.filter((seen) => seen.sealed).length;
    const before = sealed();
    // The gateway's error answer to a request for a replica, of a model that it doesn't serve or that has no healthy
    // replica, is the answer to the request that asked: its status, headers and body, and no error of the client's.
    for (const [model, answer] of [["unknown", NOT_SERVED], [DRAINED, NO_REPLICA]] as const) {
      const fetched = relayedIn(s.calls).length + picksIn(s.calls).length;
      const res = await client.fetch(`${API_URL}chat/completions`, { method: "POST", body: JSON.stringify({ model, messages: [{ role: "user", content: "hi" }] }), headers: { "content-type": "application/json", authorization: "Bearer k" } });
      expect([res.status, res.headers.get("content-type"), res.headers.get("retry-after"), await res.text()], model).toEqual([answer.status, "application/json", (answer.headers as Record<string, string>)["retry-after"] ?? null, answer.body]);
      // One request for a replica, and no replica contacted: nothing is fetched for a verification, and nothing is sealed.
      expect([picksIn(s.calls).length + relayedIn(s.calls).length, sealed()], model).toEqual([fetched + 1, before]);
      expect(gateway.seen[gateway.seen.length - 1]!.path, model).toMatch(/^\/replica-attestation\?/);
    }
    // A verification that no request started has no response to return that answer as, and fails.
    for (const verify of [() => client.ensureVerified("unknown"), () => client.reverify("unknown")]) {
      const unknown = verify();
      await expect(unknown).rejects.toBeInstanceOf(ConfigurationError);
      await expect(unknown).rejects.toThrow(/model "unknown" is not served by the gateway/);
    }
    for (const verify of [() => client.ensureVerified(DRAINED), () => client.reverify(DRAINED)]) await expect(verify()).rejects.toBeInstanceOf(NetworkError);
    // The gateway serves "other", but this client has no pin for it: nothing is verified or sealed.
    const relayed = relayedIn(s.calls).length;
    await expect(client.ensureVerified("other")).rejects.toThrow(/model "other" is not pinned/);
    await expect(client.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"other"}', headers: { "content-type": "application/json" } })).rejects.toThrow(/model "other" is not pinned/);
    expect(relayedIn(s.calls)).toHaveLength(relayed);
    expect(sealed()).toBe(before);
    expect(client.replicas().every((r) => r.pinnedModel === "test-model")).toBe(true);
    // A request that names no model, other than the one for the model list, has no replica to go to: the gateway is asked nothing.
    const received = gateway.seen.length;
    const nameless = [() => client.fetch(`${API_URL}files`), () => client.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"messages":[]}', headers: { "content-type": "application/json" } })];
    for (const send of nameless) {
      const refused = send();
      await expect(refused).rejects.toBeInstanceOf(ConfigurationError);
      await expect(refused).rejects.toThrow(/request names no model/);
    }
    expect(gateway.seen).toHaveLength(received);
    const swapped = await createGatewayHTTPClient(
      { url: GATEWAY_URL, modelPins: new Map([["other", { repo: "tinfoilsh/pinned-elsewhere" }]]) },
      { ...seams(), verifier: verifier(gateway.publicKeyHex) });
    await expect(swapped.ensureVerified("other")).rejects.toBeInstanceOf(AttestationError);
  });

  it("asks the gateway for another replica when the caller's check rejects the first", async () => {
    const checked: string[] = [];
    const own = seams();
    const c = await createGatewayHTTPClient(
      { modelPins: PINS, url: GATEWAY_URL, verificationCheck: (v) => {
          checked.push(v.hpkePublicKey!);
          if (checked.length === 1) throw new Error("not this replica");
        } },
      { ...own, verifier: verifier(gateway.publicKeyHex) });
    const res = await c.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json", "x-raw": "1" } });
    expect(res.status).toBe(200);
    expect(checked).toHaveLength(2);
    // The second request for a replica leaves the rejected one out, with a nonce of its own.
    expect(own.calls.map((call) => new URL(call).searchParams.get("exclude"))).toEqual([null, "replica-a.example"]);
    expect(new Set(own.calls.map((call) => new URL(call).searchParams.get("nonce"))).size).toBe(2);
    // Both replicas were tried: the rejected one keeps its check's error, and the one sealed to its report.
    const attempts = c.replicas();
    expect(attempts).toHaveLength(2);
    const passed = attempts.filter((r) => r.lastAttempt.report !== undefined);
    expect(passed).toHaveLength(1);
    const rejected = attempts.find((r) => r.lastAttempt.error !== undefined);
    expect(rejected?.lastAttempt.error?.message).toMatch(/not this replica/);
    expect(rejected?.current).toBeUndefined();
    expect(gateway.seen[gateway.seen.length - 1]!.headers["x-tinfoil-seal"]).toBe(passed[0]!.host);
  });

  it("with a catalog, falls over to a replica that verifies and runs the caller's check, without asking the gateway for a replica", async () => {
    const checked: string[] = [];
    const calls: string[] = [];
    const failing = seams({
      documentFetch: async (input, init) => {
        calls.push(String(input));
        const enclave = new URL(String(input)).searchParams.get("enclave");
        return enclave === "replica-a.example" ? new Response("no", { status: 503 }) : toLocal()(input, init);
      },
    });
    const catalog: Catalog = new Map(Object.entries(CATALOG));
    const c = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL, catalog: () => catalog, verificationCheck: (v) => void checked.push(v.hpkePublicKey!) }, { ...failing, verifier: verifier(gateway.publicKeyHex) });
    const res = await c.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json", "x-raw": "1", authorization: "Bearer k" } });
    expect(res.status).toBe(200);
    // Replicas are selected among the entry's hosts for every credential, each verified through the gateway's relay.
    expect(picksIn(calls)).toEqual([]);
    expect(relayedIn(calls).length).toBeGreaterThan(0);
    expect(c.replicas().filter((r) => r.lastAttempt.report !== undefined).map((r) => r.host)).toEqual(["replica-b.example"]);
    // replica-a, if it was tried first, keeps the failure of its attestation fetch.
    for (const failed of c.replicas().filter((r) => r.lastAttempt.report === undefined)) {
      expect(failed.host).toBe("replica-a.example");
      expect(failed.lastAttempt.error).toBeInstanceOf(NetworkError);
      expect(failed.current).toBeUndefined();
    }
    expect(checked).toEqual([gateway.publicKeyHex]);
    expect(() => new (GatewayHTTPClient as any)(Symbol("x"))).toThrow(ConfigurationError);
  });
});

describe("GatewayHTTPClient verifying a pinned model's replicas", () => {
  /**
   * Seams whose replicas serve a document with `collateralFormat` and no
   * collateral entries, bound to the request's nonce, which the public
   * registry's verifier appraises up to the collateral that it lacks.
   */
  function serving(collateralFormat: string): GatewayClientSeams & { calls: string[] } {
    return seams({
      documentFetch: async (input) => {
        const nonce = Uint8Array.from(Buffer.from(new URL(String(input)).searchParams.get("nonce")!, "hex"));
        const doc = await buildDocument({ nonce, collateralFormat }, () => ({ format: SEV_SNP_REPORT_V1_FORMAT, report: new TextEncoder().encode("quote") }));
        return new Response(doc.bytes.slice(), { headers: { "content-type": "application/octet-stream" } });
      },
    });
  }

  /** A catalog that serves "test-model" from both the repository and the project of the same name. */
  const BOTH = new Map([["test-model", { repo: "tinfoilsh/test", project: "tinfoil-inference/test", hosts: ["replica-a.example", "replica-b.example"] }]]) as Catalog;

  async function failure(collateralFormat: string, modelPins: GatewayOptions["modelPins"] = PINS): Promise<{ err: unknown; sent: boolean }> {
    const client = await createGatewayHTTPClient({ modelPins, url: GATEWAY_URL, catalog: () => BOTH }, { ...serving(collateralFormat), verifier: await Verifier.create() });
    const seen = gateway.seen.length;
    const err = await client
      .fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } })
      .then(() => undefined, (e: unknown) => e);
    return { err, sent: gateway.seen.length !== seen };
  }

  it("refuses a replica that attests through a registry project named like the pinned repository, before the body is sent", async () => {
    const { err, sent } = await failure(FORMAT_V3);
    expect(err).toBeInstanceOf(AttestationError);
    expect(sent).toBe(false);
    const cause = (err as AttestationError).cause;
    expect(cause).toBeInstanceOf(VerificationError);
    expect((cause as VerificationError).layer).toBe("provenance");
    expect((cause as Error).message).toMatch(/only a GitHub repository is pinned/);
  });

  it("appraises a replica that attests through the pinned repository against that repository", async () => {
    // The document carries no code entry, so it fails, but past the namespace check, at the repository's missing collateral.
    const { err, sent } = await failure(FORMAT_V2);
    expect(err).toBeInstanceOf(AttestationError);
    expect(sent).toBe(false);
    const cause = (err as AttestationError).cause as VerificationError;
    expect(cause).toBeInstanceOf(VerificationError);
    expect(cause.layer).toBe("provenance");
    expect(cause.message).toMatch(/no \S*sigstore-code\S* reference-values entry/);
  });

  it("refuses a replica of a model pinned to a project that attests through a repository of the same name, before the body is sent", async () => {
    const { err, sent } = await failure(FORMAT_V2, new Map([["test-model", { project: "tinfoil-inference/test" }]]));
    expect(err).toBeInstanceOf(AttestationError);
    expect(sent).toBe(false);
    const cause = (err as AttestationError).cause as VerificationError;
    expect(cause).toBeInstanceOf(VerificationError);
    expect(cause.layer).toBe("provenance");
    expect(cause.message).toMatch(/only a registry project is pinned/);
  });

  it("appraises a replica of a model pinned to a project through its config registry collateral", async () => {
    // The document carries no config, so it fails, but past the namespace check, at the missing config. That the
    // verifier is given the complete pinned reference is checked in the transport's tests.
    const { err, sent } = await failure(FORMAT_V3, new Map([["test-model", { project: "tinfoil-inference/test@r1" }]]));
    expect(err).toBeInstanceOf(AttestationError);
    expect(sent).toBe(false);
    const cause = (err as AttestationError).cause as VerificationError;
    expect(cause).toBeInstanceOf(VerificationError);
    expect(cause.layer).toBe("provenance");
    expect(cause.message).toMatch(/no "tinfoil-config" reference-values entry/);
  });
});

describe("GatewayHTTPClient with a network fetch", () => {
  it("sends sealed requests through the fetch option, while the request for a replica and its attestation keep their own fetch", async () => {
    const network = recordingFetch(toLocal());
    const s = seams({ ehbp: undefined });
    const client = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL, fetch: network.fetch }, { ...s, verifier: verifier(gateway.publicKeyHex) });
    expect(s.calls).toEqual([]);
    expect(network.seen).toHaveLength(0);

    const res = await client.fetch(`${API_URL}chat/completions`, { method: "POST", body: '{"model":"test-model","messages":[{"role":"user","content":"hi"}]}', headers: { "content-type": "application/json", "x-raw": "1", authorization: "Bearer k" } });
    expect(JSON.parse(await res.text())).toMatchObject({ model: "test-model", cache_salt: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
    expect(picksIn(s.calls)).toHaveLength(1);
    expect(s.calls).toHaveLength(1);
    expect(network.seen).toHaveLength(1);
    const sealed = network.seen[0]!;
    expect(sealed.url).toBe(`${API_URL}chat/completions`);
    expect(sealed.headers.get("x-tinfoil-model")).toBe("test-model");
    expect(sealed.headers.get("authorization")).toBe("Bearer k");
    expect(sealed.body).not.toContain("messages");
    expect(gateway.seen[gateway.seen.length - 1]!.sealed).toBe(true);
  });
});

describe("GatewayHTTPClient asked for the model list", () => {
  /** A network fetch that records each request as the client hands it over, redirect mode included, and sends it to the local gateway. */
  function network(): { fetch: Fetch; sent: Request[] } {
    const sent: Request[] = [];
    const local = toLocal();
    return {
      sent,
      fetch: (input, init) => {
        const request = new Request(input, init);
        sent.push(request);
        return local(request);
      },
    };
  }

  it("sends the request to the gateway as it is, without asking for a replica or verifying one", async () => {
    const s = seams();
    const net = network();
    const client = await createGatewayHTTPClient({ url: GATEWAY_URL, fetch: net.fetch }, { ...s, ehbp: undefined, verifier: verifier(gateway.publicKeyHex) });
    const res = await client.fetch(`${API_URL}models`, { headers: { authorization: "Bearer k", "tinfoil-sdk": "a caller's own" } });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(MODEL_LIST);
    expect(net.sent.map((request) => [request.method, request.url, request.headers.get("authorization")])).toEqual([["GET", `${API_URL}models`, "Bearer k"]]);
    for (const header of ["x-tinfoil-seal", "x-tinfoil-model", "x-tinfoil-cache-hints", "x-tinfoil-enclave-url"]) expect(net.sent[0]!.headers.has(header), header).toBe(false);
    // The request names the SDK and its version, as every request to the gateway does, whatever the caller set.
    expect(gateway.seen[gateway.seen.length - 1]).toMatchObject({ path: "/v1/models", sealed: false, headers: SDK_IDENTITY });
    // An OpenAI client lists the gateway's models through the same request, under its API path.
    const ai = new OpenAIClient(client, { apiKey: "k" });
    const listed: string[] = [];
    for await (const model of ai.models.list()) listed.push(model.id);
    expect(listed).toEqual(Object.keys(CATALOG));
    expect(s.calls).toEqual([]);
    expect(client.replicas()).toEqual([]);
    // The list doesn't decide what the client serves: a listed model without a pin is still refused.
    await expect(client.ensureVerified("test-model")).rejects.toThrow(/model "test-model" is not pinned/);
  });

  it("keeps the request, which nothing seals, on the gateway's origin", async () => {
    const net = network();
    const client = await createGatewayHTTPClient({ url: GATEWAY_URL, fetch: net.fetch }, { ...seams(), ehbp: undefined, verifier: verifier(gateway.publicKeyHex) });
    // A request to another origin, or over plain HTTP, is refused before it is sent.
    for (const elsewhere of ["https://elsewhere.example/v1/models", "http://gateway.example/v1/models", "https://gateway.example:8443/v1/models"]) {
      const refused = client.fetch(elsewhere, { headers: { authorization: "Bearer k" } });
      await expect(refused, elsewhere).rejects.toBeInstanceOf(ConfigurationError);
      await expect(refused, elsewhere).rejects.toThrow(/refusing to send request/);
    }
    expect(net.sent).toEqual([]);
    // A redirect off the gateway is handed back, not followed, so the credential goes nowhere else; following it by hand is refused.
    for (const location of ["https://elsewhere.example/v1/models", "http://gateway.example/v1/models"]) {
      const target = `${API_URL}models?redirect=${encodeURIComponent(location)}`;
      const sent = net.sent.length;
      const res = await client.fetch(target, { headers: { authorization: "Bearer k" } });
      expect([res.status, res.headers.get("location")], location).toEqual([302, location]);
      expect(net.sent.slice(sent).map((request) => [request.url, request.redirect]), location).toEqual([[target, "manual"]]);
      await expect(client.fetch(res.headers.get("location")!, { headers: { authorization: "Bearer k" } }), location).rejects.toThrow(/refusing to send request/);
      expect(net.sent).toHaveLength(sent + 1);
    }
  });
});

/** A local gateway that moves sealed requests, with a client over it and what the two exchanged. */
interface MovingGateway {
  readonly server: EhbpServer;
  readonly client: GatewayHTTPClient;
  /** The URL of each request for a replica and of each relayed attestation fetch. */
  readonly calls: string[];
  /** The replica that each sealed request named, and the request's `Expect` header. */
  readonly sealed: { readonly seal: string; readonly expect: string | undefined }[];
}

/**
 * Runs `run` over a local gateway that picks a replica as `pickReplica` does,
 * and answers a sealed request from its headers alone, as a gateway does on a
 * seal mismatch, with a 412 that names the replica that `move` returns for
 * the replica that the request named.
 */
async function withMovingGateway(move: (seal: string, sealed: number) => string | undefined, run: (g: MovingGateway) => Promise<void>): Promise<void> {
  const sealed: { seal: string; expect: string | undefined }[] = [];
  const server = await startEhbpServer(
    (seen) => (seen.path.startsWith("/replica-attestation?") ? pickReplica(seen) : { headers: { "content-type": "application/octet-stream" }, body: new Uint8Array([1]) }),
    undefined,
    (headers) => {
      const seal = headers["x-tinfoil-seal"];
      if (typeof seal !== "string") return undefined;
      sealed.push({ seal, expect: headers.expect });
      const to = move(seal, sealed.length);
      return to === undefined ? undefined : { status: 412, headers: { "x-tinfoil-seal": to } };
    },
  );
  try {
    const calls: string[] = [];
    const client = await createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { documentFetch: toLocal(calls, server), sleep: async () => {}, ehbp: { fetch: toLocal(undefined, server) }, verifier: verifier(server.publicKeyHex) });
    await run({ server, client, calls, sealed });
  } finally {
    await server.close();
  }
}

describe("a seal redirect that arrives while the body is still being sent", () => {
  const PIECES = 10;
  const PIECE_BYTES = 16 << 10;
  const PIECE_GAP_MS = 50;

  /** A body that each reading hands over piece by piece, with a gap between pieces, counting the pieces that the reading has handed over. */
  class SlowBlob extends Blob {
    readonly readings: { handed: number }[] = [];
    /** How many pieces the first reading had handed over when the second one began. */
    handedBeforeTheSecondReading: number | undefined;

    constructor() {
      super([new Uint8Array(PIECES * PIECE_BYTES)]);
    }

    override stream(): ReturnType<Blob["stream"]> {
      if (this.readings.length === 1) this.handedBeforeTheSecondReading = this.readings[0]!.handed;
      const reading = { handed: 0 };
      this.readings.push(reading);
      return new ReadableStream({
        async pull(controller) {
          if (reading.handed === PIECES) return controller.close();
          if (reading.handed > 0) await new Promise((resolve) => setTimeout(resolve, PIECE_GAP_MS));
          reading.handed++;
          controller.enqueue(new Uint8Array(PIECE_BYTES));
        },
      });
    }
  }

  // A gateway answers a seal mismatch from the request's headers and gives the connection up, so the 412 reaches
  // the client while it still sends the body.
  it("is followed as one that arrives after the body: the body is given up, and sent whole to the replica that the gateway named", async () => {
    // The gateway moves the first sealed request.
    await withMovingGateway((_seal, sealed) => (sealed === 1 ? "replica-b.example" : undefined), async ({ server, client, calls, sealed }) => {
      const body = new SlowBlob();
      const res = await client.fetch(`${API_URL}audio/transcriptions`, { method: "POST", body, headers: { "content-type": "application/octet-stream", "x-tinfoil-model": "test-model" } });
      expect(res.status).toBe(200);
      expect(sealed.map((request) => request.seal)).toEqual(["replica-a.example", "replica-b.example"]);
      // The replica that the gateway named was verified through the relay, and receives the whole body.
      expect(relayedIn(calls).map((call) => new URL(call).searchParams.get("enclave"))).toEqual(["replica-b.example"]);
      const received = server.seen[server.seen.length - 1]!;
      expect([received.sealed, received.body.length]).toEqual([true, PIECES * PIECE_BYTES]);
      // The first body is given up when the redirect arrives, not sent to its end.
      expect(body.readings).toHaveLength(2);
      expect(body.handedBeforeTheSecondReading).toBeLessThan(PIECES);
      // The client asks for no leave to send a body.
      expect(sealed.map((request) => request.expect)).toEqual([undefined, undefined]);
    });
  });
});

describe("a seal redirect of a conversation", () => {
  it("replaces the replica that the client remembers for it, which its later turns are sealed to", async () => {
    let moving = true;
    await withMovingGateway((seal) => (moving && seal === "replica-a.example" ? "replica-b.example" : undefined), async ({ client, calls, sealed }) => {
      const sealedTo = (): string[] => sealed.map((request) => request.seal);
      const turn = async (messages: string): Promise<void> => {
        const res = await client.fetch(`${API_URL}chat/completions`, { method: "POST", body: `{"model":"test-model","messages":[${messages}]}`, headers: { "content-type": "application/json" } });
        expect(res.status).toBe(200);
      };
      const first = '{"role":"user","content":"hi"}';
      await turn(first);
      // The gateway picked one replica and moved the request to another, which was verified through the relay.
      expect(sealedTo()).toEqual(["replica-a.example", "replica-b.example"]);
      expect(relayedIn(calls).map((call) => new URL(call).searchParams.get("enclave"))).toEqual(["replica-b.example"]);
      // The conversation's later turns go to the replica that it was moved to, with no request for a replica.
      moving = false;
      await turn(`${first},{"role":"assistant","content":"hello"},{"role":"user","content":"and then?"}`);
      expect(sealedTo()).toEqual(["replica-a.example", "replica-b.example", "replica-b.example"]);
      expect(picksIn(calls)).toHaveLength(1);
      // Another conversation asks the gateway, and is sealed to the replica that it picks.
      await turn('{"role":"user","content":"bye"}');
      expect(sealedTo()[sealed.length - 1]).toBe("replica-a.example");
      expect(picksIn(calls)).toHaveLength(2);
    });
  });
});

describe("OpenAIClient<GatewayHTTPClient>", () => {
  it("backs an OpenAI client on the gateway URL with the option's secret", async () => {
    const ai = await openAIOver(createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL, userCacheSecret: "option-secret" }, { ...seams({ resolveSecret: undefined }), verifier: verifier(gateway.publicKeyHex) }), { apiKey: "k" });
    expect(ai).toBeInstanceOf(OpenAIClient);
    expect(ai.baseURL).toBe(API_URL);
    expect(ai.httpClient).toBeInstanceOf(GatewayHTTPClient);
    const reply = await ai.chat.completions.create({ model: "test-model", messages: [{ role: "user", content: "hi" }] });
    expect(reply.choices[0]!.message.content).toBe("sealed");
    const last = gateway.seen[gateway.seen.length - 1]!;
    expect(last.path).toBe("/v1/chat/completions");
    expect(last.headers.authorization).toBe("Bearer k");
    expect(JSON.parse(new TextDecoder().decode(last.body))).toMatchObject(await sentFor("option-secret"));
    expect(last.headers).toMatchObject(SDK_IDENTITY);
    expect(() => new OpenAIClient(Symbol("x") as never)).toThrow(ConfigurationError);
    expectWithOptionsRefusesTransportOptions(ai);
    // The API path joins under the gateway's URL, as under an EHBP proxy.
    expect(new OpenAIClient(ai.httpClient, { apiKey: "k", apiPath: "/openai/v1" }).baseURL).toBe(`${GATEWAY_URL}openai/v1/`);
  });

  it("reports the gateway's error answer to a request for a replica as the OpenAI client's own API error, not as an SDK error", async () => {
    const s = seams();
    const ai = await openAIOver(createGatewayHTTPClient({ modelPins: PINS, url: GATEWAY_URL }, { ...s, verifier: verifier(gateway.publicKeyHex) }), { apiKey: "k", maxRetries: 0 });
    const failureOf = (model: string): Promise<unknown> => ai.chat.completions.create({ model, messages: [{ role: "user", content: "hi" }] }).then(() => undefined, (err: unknown) => err);
    const sealed = gateway.seen.filter((seen) => seen.sealed).length;
    const unserved = await failureOf("unknown");
    expect(unserved).toBeInstanceOf(NotFoundError);
    expect(unserved).toMatchObject({ status: 404, code: "model_not_found", type: "invalid_request_error", message: expect.stringMatching(/model not found/) });
    const drained = await failureOf(DRAINED);
    expect(drained).toBeInstanceOf(InternalServerError);
    expect(drained).toMatchObject({ status: 503, message: expect.stringMatching(/no healthy replica/) });
    expect((drained as InternalServerError).headers?.get("retry-after")).toBe("7");
    for (const err of [unserved, drained]) {
      expect(err).not.toBeInstanceOf(TinfoilError);
      expect(findTinfoilError(err)).toBeUndefined();
    }
    // Each request asked the gateway once, and nothing was verified or sealed.
    expect(s.calls).toHaveLength(2);
    expect(picksIn(s.calls)).toHaveLength(2);
    expect(gateway.seen.filter((seen) => seen.sealed)).toHaveLength(sealed);
    expect(ai.httpClient.replicas()).toEqual([]);
  });
});

describe("the gateway's URL", () => {
  it("has the request for a replica, the attestation relay and the OpenAI client's requests join under it, whether or not it has a path and ends with a slash", async () => {
    const roots: [string | undefined, string][] = [
      [undefined, DEFAULT_GATEWAY_URL],
      ["https://gateway.example", "https://gateway.example/"],
      ["https://gateway.example/mount", "https://gateway.example/mount/"],
      ["https://gateway.example/mount/", "https://gateway.example/mount/"],
    ];
    for (const [url, root] of roots) {
      const s = seams();
      const network = recordingFetch(toLocal());
      const ai = await openAIOver(createGatewayHTTPClient({ modelPins: PINS, url, fetch: network.fetch }, { ...s, ehbp: undefined, verifier: verifier(gateway.publicKeyHex) }), { apiKey: "k" });
      expect(ai.httpClient.baseURL).toBe(root);
      expect(ai.baseURL).toBe(`${root}v1/`);
      const reply = await ai.chat.completions.create({ model: "test-model", messages: [{ role: "user", content: "hi" }] });
      expect(reply.choices[0]!.message.content).toBe("sealed");
      expect(gateway.seen[gateway.seen.length - 1]!.path).toBe(`${new URL(root).pathname}v1/chat/completions`);
      expect(network.seen.map((r) => r.url)).toEqual([`${root}v1/chat/completions`]);
      await ai.httpClient.reverify("test-model");
      expect(s.calls).toHaveLength(picksIn(s.calls).length + 1);
      for (const pick of picksIn(s.calls)) expect(pick.startsWith(`${root}replica-attestation?nonce=`), pick).toBe(true);
      const [relayed] = relayedIn(s.calls);
      expect(relayed!.startsWith(`${root}.well-known/tinfoil-attestation?nonce=`), relayed).toBe(true);
      expect(new URL(relayed!).searchParams.get("enclave")).toBe("replica-a.example");
      expect(new OpenAIClient(ai.httpClient, { apiKey: "k", apiPath: "/openai/v1" }).baseURL).toBe(`${root}openai/v1/`);
      await ai.httpClient.close();
    }
  });

  it("reads the root catalog of a bare host with fetchCatalog", async () => {
    const calls: string[] = [];
    const original = globalThis.fetch;
    const local = new URL(gateway.origin);
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      calls.push(url.toString());
      url.protocol = local.protocol;
      url.host = local.host;
      return original(url, init);
    }) as typeof fetch;
    try {
      expect([...(await fetchCatalog("gateway.example")).keys()].sort()).toEqual(["other", "test-model"]);
    } finally {
      globalThis.fetch = original;
    }
    expect(calls).toEqual(["https://gateway.example/catalog"]);
    await expect(fetchCatalog("gateway.example/mount")).rejects.toBeInstanceOf(ConfigurationError);
  });
});
