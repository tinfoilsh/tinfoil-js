/**
 * The gateway internals: catalog parsing, the policy's pin checks and
 * resolution, request preparation (the model header, the cache scope and
 * the cache hints against the specification's vectors, uploads), the
 * request for a replica and what a transport remembers a replica under, and
 * the transport's fall-over, rerouting and verification bookkeeping over
 * replicas behind a mocked gateway, which picks them or serves a catalog's.
 */
import { Identity } from "ehbp";
import { createHmac, hkdfSync } from "node:crypto";
import { getEventListeners } from "node:events";
import { beforeAll, describe, expect, it } from "vitest";
import { AttestationError, ConfigurationError, NetworkError } from "../src/errors.js";
import { fetchCatalogWith, MAX_CATALOG_BYTES, parseCatalog } from "../src/internal/gateway/catalog.js";
import { GatewayPolicy, replicaPin } from "../src/internal/gateway/policy.js";
import { CACHE_HINTS_HEADER, FIELD_BUDGET_BYTES } from "../src/internal/gateway/cache-hints.js";
import { MAX_BODY_BYTES, MODEL_HEADER, multipartModel, prepare } from "../src/internal/gateway/prepare.js";
import { fetchReplica, MAX_PICK_ATTEMPTS, MAX_REMEMBERED, MAX_REPLICAS, memoryKey, PROJECT_HEADER, refusalError, REPO_HEADER, SEAL_HEADER, type Caller, type PickedReplica } from "../src/internal/gateway/routed.js";
import { GatewayTransport, listsModels, MAX_SEAL_REDIRECTS, type GatewayTransportConfig } from "../src/internal/gateway/transport.js";
import { shapeOf } from "../src/internal/transport/transport.js";
import type { Catalog, Fetch, ModelPin, Policy } from "../src/options.js";
import { SDK_VERSION } from "../src/version.js";
import type { Pin } from "../../verifier/src/index.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, UsageError, type VerificationReport, type Verifier } from "../../verifier/src/index.js";
import { SENT_FOR_CALLER_SECRET, SENT_FOR_TEST_SECRET } from "./helpers/cache-scope.js";
import { createEhbpPeer, fetchOf, type EhbpPeer } from "./helpers/ehbp-peer.js";
import { verifiedReport } from "./helpers/report.js";

const utf8 = (s: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;
/** The enclave an attestation request through the gateway relay is for. */
const enclaveOf = (input: string | URL | Request): string => new URL(String(input)).searchParams.get("enclave") ?? "";
const catalogOf = (entries: Record<string, { repo: string; project?: string; hosts: string[] }>): Catalog => new Map(Object.entries(entries));

/** A verifier builder that returns `v` for every policy. */
const fixed = (v: Verifier) => (): Promise<Verifier> => Promise.resolve(v);

/**
 * A verifier accepting every document, whose verifications carry `hpke`: a
 * fixed key, or one chosen from the document's text (the host name the
 * mocked attestation fetch serves).
 */
function verifier(hpke: string | ((document: string) => string), seen: Pin[] = []): Verifier {
  return {
    checkPinVerifiability: ({ repo = "", project = "" }: Pin) => {
      if (repo === "" && project === "") throw new UsageError("repo or project required");
    },
    verifyV3At: async (doc: Uint8Array, _nonce: Uint8Array, pin: Pin) => {
      seen.push(pin);
      const key = typeof hpke === "function" ? hpke(new TextDecoder().decode(doc)) : hpke;
      const material = [
        { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: "ab".repeat(32) },
        { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: key },
      ];
      return verifiedReport({
        cryptoMaterial: material.map((m) => ({ ...m })),
        tlsPublicKeyFP: "ab".repeat(32),
        hpkePublicKey: key,
        codeDigest: "11".repeat(32),
        freshnessExpiresAt: new Date(Date.now() + 60_000),
      });
    },
  } as unknown as Verifier;
}

describe("catalog", () => {
  it("keeps only models with replicas of a bare trusted repository or project", () => {
    const catalog = parseCatalog(
      utf8(
        JSON.stringify({
          good: { repo: "tinfoilsh/model", hosts: ["a.example", "b.example"], context: 1 },
          tagged: { repo: "tinfoilsh/model@v1", hosts: ["a.example"] },
          digest: { repo: "tinfoilsh/model@sha256:" + "aa".repeat(32), hosts: ["a.example"] },
          other: { repo: "evil/model", hosts: ["a.example"] },
          empty: { repo: "tinfoilsh/model", hosts: [] },
          bare: null,
          nohosts: { repo: "tinfoilsh/model" },
          project: { project: "tinfoil-inference/model", hosts: ["a.example"] },
          revision: { project: "tinfoil-inference/model@v1", hosts: ["a.example"] },
          "other project": { project: "evil/model", hosts: ["a.example"] },
          "empty project": { project: "tinfoil-inference/model", hosts: [] },
        }),
      ),
    );
    expect([...catalog.keys()]).toEqual(["good", "project"]);
    expect(catalog.get("good")).toEqual({ repo: "tinfoilsh/model", project: "", hosts: ["a.example", "b.example"] });
    expect(catalog.get("project")).toEqual({ repo: "", project: "tinfoil-inference/model", hosts: ["a.example"] });
    const odd = parseCatalog(utf8(JSON.stringify({ "": { repo: "tinfoilsh/model", hosts: ["a.example"] }, mixed: { repo: "tinfoilsh/model", hosts: ["not a host", "https://x.example", "ok.example:8443", ""] }, none: { repo: "tinfoilsh/model", hosts: ["not a host"] } })));
    expect([...odd.keys()]).toEqual(["mixed"]);
    expect(odd.get("mixed")!.hosts).toEqual(["ok.example:8443"]);
    expect(parseCatalog(utf8("null")).size).toBe(0);
    for (const bad of ["[]", '"s"', "nope", '{"m":{"repo":1}}', '{"m":{"project":1}}', '{"m":{"hosts":"a"}}', '{"m":[]}']) {
      expect(() => parseCatalog(utf8(bad)), bad).toThrow(NetworkError);
    }
  });

  it("fetches over HTTPS only, requires a 200, and caps the size", async () => {
    const calls: string[] = [];
    const serve =
      (status: number, body: BodyInit, headers: Record<string, string> = {}): Fetch =>
      async (input) => {
        calls.push(String(input));
        return new Response(body, { status, headers });
      };
    const catalog = await fetchCatalogWith("https://gateway.example/", serve(200, '{"m":{"repo":"tinfoilsh/m","hosts":["a.example"]}}'));
    expect([...catalog.keys()]).toEqual(["m"]);
    // A gateway mounted under a path serves its catalog under the mount, with or without a trailing slash.
    await fetchCatalogWith("https://gateway.example/mount", serve(200, "{}"));
    await fetchCatalogWith("https://gateway.example/mount/", serve(200, "{}"));
    expect(calls).toEqual(["https://gateway.example/catalog", "https://gateway.example/mount/catalog", "https://gateway.example/mount/catalog"]);
    await expect(fetchCatalogWith("https://gateway.example/", serve(503, "down"))).rejects.toBeInstanceOf(NetworkError);
    await expect(fetchCatalogWith("https://gateway.example/", serve(201, "{}"))).rejects.toBeInstanceOf(NetworkError);
    await expect(fetchCatalogWith("https://gateway.example/", serve(302, "", { location: "http://gateway.example/catalog" }))).rejects.toBeInstanceOf(NetworkError);
    await expect(fetchCatalogWith("https://gateway.example/", serve(200, new Uint8Array(MAX_CATALOG_BYTES + 1).fill(0x20)))).rejects.toThrow(/exceeds/);
    await expect(
      fetchCatalogWith("https://gateway.example/", async () => {
        throw new TypeError("fetch failed");
      }),
    ).rejects.toBeInstanceOf(NetworkError);
  });
});

describe("GatewayPolicy", () => {
  const v = verifier("ab".repeat(32));

  it("checks the pins before any network I/O", async () => {
    await expect(GatewayPolicy.create(undefined, undefined, fixed(v))).resolves.toBeInstanceOf(GatewayPolicy);
    await expect(GatewayPolicy.create(new Map([["m", { repo: "evil/m" }]]), undefined, fixed(v))).rejects.toThrow(/must belong to tinfoilsh\//);
    await expect(GatewayPolicy.create(new Map([[" ", { project: "tinfoil-inference/m" }]]), undefined, fixed(v))).rejects.toThrow(/empty model/);
    await expect(GatewayPolicy.create(new Map([["m", { repo: "tinfoilsh/m@@" }]]), undefined, fixed(v))).rejects.toBeInstanceOf(ConfigurationError);
    await expect(GatewayPolicy.create(new Map([["m", { repo: "tinfoilsh/m@v1" }]]), undefined, fixed(v))).resolves.toBeInstanceOf(GatewayPolicy);
  });

  it("checks project pins before any network I/O, and requires exactly one of a project and a repository", async () => {
    let built = 0;
    const counting = async (p: Policy | undefined) => {
      if (p !== undefined) throw new Error("a pin's policy was built");
      built++;
      return v;
    };
    const DIGEST = "sha256:" + "ab".repeat(32);
    for (const project of ["tinfoil-inference/m", "tinfoil-inference/m@r1", `tinfoil-inference/m@r1@${DIGEST}`, `tinfoil-inference/m@${DIGEST}`]) {
      await expect(GatewayPolicy.create(new Map([["m", { project }]]), undefined, fixed(v)), project).resolves.toBeInstanceOf(GatewayPolicy);
    }
    const invalid: [unknown, RegExp][] = [
      [{ project: "tinfoil-inference/m", repo: "tinfoilsh/m" }, /exactly one of a project and a repository/],
      [{}, /exactly one of a project and a repository/],
      [{ policy: {} }, /exactly one of a project and a repository/],
      [{ project: "evil/m", policy: {} }, /must belong to tinfoil-inference\//],
      [{ project: "tinfoilsh/m" }, /must belong to tinfoil-inference\//],
      [{ project: "evil/m" }, /must belong to tinfoil-inference\//],
      [{ project: "tinfoil-inferencex/m" }, /must belong to tinfoil-inference\//],
      [{ project: 7 }, /must belong to tinfoil-inference\//],
      [{ project: "tinfoil-inference/m@@" }, /model "m"/],
      [{ project: "tinfoil-inference/" }, /model "m"/],
      [null, /must be an object/],
    ];
    for (const [pin, message] of invalid) {
      const err = await GatewayPolicy.create(new Map([["m", pin as never]]), undefined, counting).catch((e: unknown) => e);
      expect(err, JSON.stringify(pin)).toBeInstanceOf(ConfigurationError);
      expect((err as Error).message, JSON.stringify(pin)).toMatch(message);
    }
    // Each call built the gateway's verifier only: every invalid pin failed before its own was built.
    expect(built).toBe(invalid.length);
  });

  it("checks the gateway's policy even when every pin sets its own", async () => {
    const invalid = { freshnessMaxAgeMs: -1 };
    const build = async (p: Policy | undefined) => {
      if (p === invalid) throw new Error("invalid freshness bound");
      return v;
    };
    await expect(GatewayPolicy.create(new Map([["m", { repo: "tinfoilsh/m", policy: {} }]]), invalid, build)).rejects.toThrow(/gateway policy: invalid freshness bound/);
  });

  it("resolves a model without a pin against the trusted project that the catalog names, under the gateway's policy", async () => {
    const pinned = verifier("cd".repeat(32));
    const pinPolicy = { freshnessMaxAgeMs: 1 };
    const policy = await GatewayPolicy.create(new Map([["pinned", { repo: "tinfoilsh/pinned", policy: pinPolicy }]]), undefined, async (p) => (p === pinPolicy ? pinned : v));
    const hosts = ["a.example"];
    const catalog = catalogOf({
      project: { repo: "tinfoilsh/project", project: "tinfoil-inference/project", hosts },
      pinned: { repo: "tinfoilsh/pinned", project: "tinfoil-inference/pinned", hosts },
      repository: { repo: "tinfoilsh/repository", hosts },
      elsewhere: { repo: "", project: "tinfoilsh/elsewhere", hosts },
      revision: { repo: "", project: "tinfoil-inference/revision@v1", hosts },
      nohosts: { repo: "", project: "tinfoil-inference/nohosts", hosts: [] },
    });
    const resolved = policy.resolve("project", catalog);
    expect(resolved).toEqual({ hosts, replica: { ref: "tinfoil-inference/project", model: "project" } });
    expect(replicaPin(resolved.replica)).toEqual({ project: "tinfoil-inference/project" });
    expect(policy.verifierFor(resolved.replica)).toBe(v);
    // A pin takes precedence over the catalog's project.
    const byPin = policy.resolve("pinned", catalog).replica;
    // A pin names its repository only, never a registry project of the same name.
    expect(replicaPin(byPin)).toEqual({ repo: "tinfoilsh/pinned" });
    expect(policy.verifierFor(byPin)).toBe(pinned);
    for (const model of ["repository", "elsewhere", "revision", "nohosts", "missing"]) {
      expect(() => policy.resolve(model, catalog), model).toThrow(ConfigurationError);
    }
  });

  it("resolves only pinned models, against their pin, under the pin's policy or the gateway's", async () => {
    const pinned = verifier("cd".repeat(32));
    const gateway = verifier("ef".repeat(32));
    const pinPolicy = { freshnessMaxAgeMs: 1 };
    const gatewayPolicy = { freshnessMaxAgeMs: 2 };
    const built: (Policy | undefined)[] = [];
    const policy = await GatewayPolicy.create(
      new Map([
        ["pinned", { repo: "tinfoilsh/pinned@v1", policy: pinPolicy }],
        ["inherits", { repo: "tinfoilsh/inherits" }],
      ]),
      gatewayPolicy,
      async (p) => {
        built.push(p);
        return p === pinPolicy ? pinned : gateway;
      },
    );
    expect(built).toEqual([gatewayPolicy, pinPolicy]);
    const catalog = catalogOf({
      pinned: { repo: "tinfoilsh/pinned", hosts: ["p.example"] },
      inherits: { repo: "tinfoilsh/inherits", hosts: ["i.example"] },
      free: { repo: "tinfoilsh/free", hosts: ["f.example"] },
      swapped: { repo: "tinfoilsh/other", hosts: ["s.example"] },
    });
    expect(policy.resolve("pinned", catalog)).toEqual({ hosts: ["p.example"], replica: { ref: "tinfoilsh/pinned@v1", model: "pinned" } });
    expect(policy.resolve("inherits", catalog)).toEqual({ hosts: ["i.example"], replica: { ref: "tinfoilsh/inherits", model: "inherits" } });
    expect(() => policy.resolve("free", catalog)).toThrow(ConfigurationError);
    expect(() => policy.resolve("free", catalog)).toThrow(/is not pinned/);
    expect(() => policy.resolve("missing", catalog)).toThrow(ConfigurationError);
    expect(policy.verifierFor({ ref: "tinfoilsh/pinned@v1", model: "pinned" })).toBe(pinned);
    expect(policy.verifierFor({ ref: "tinfoilsh/inherits", model: "inherits" })).toBe(gateway);

    const other = await GatewayPolicy.create(new Map([["swapped", { repo: "tinfoilsh/swapped" }]]), undefined, fixed(v));
    expect(() => other.resolve("swapped", catalog)).toThrow(AttestationError);
    expect(() => other.resolve("swapped", catalog)).toThrow(/expected repository "tinfoilsh\/swapped", gateway offered "tinfoilsh\/other"/);
  });

  it("resolves a model pinned to a project against the complete pinned reference, under the pin's policy, and only from that project", async () => {
    const pinned = verifier("cd".repeat(32));
    const pinPolicy = { freshnessMaxAgeMs: 1 };
    const ref = `tinfoil-inference/pinned@r1@sha256:${"ab".repeat(32)}`;
    const policy = await GatewayPolicy.create(
      new Map([
        ["pinned", { project: ref, policy: pinPolicy }],
        ["inherits", { project: "tinfoil-inference/inherits" }],
        ["repository", { project: "tinfoil-inference/repository" }],
        ["swapped", { project: "tinfoil-inference/swapped" }],
      ]),
      undefined,
      async (p) => (p === pinPolicy ? pinned : v),
    );
    const hosts = ["a.example"];
    const catalog = catalogOf({
      pinned: { repo: "tinfoilsh/pinned", project: "tinfoil-inference/pinned", hosts },
      inherits: { repo: "", project: "tinfoil-inference/inherits", hosts },
      repository: { repo: "tinfoilsh/repository", hosts },
      swapped: { repo: "tinfoilsh/swapped", project: "tinfoil-inference/other", hosts },
    });
    const resolved = policy.resolve("pinned", catalog);
    expect(resolved).toEqual({ hosts, replica: { ref, model: "pinned" } });
    // The revision and digest are kept, and the project names its namespace only.
    expect(replicaPin(resolved.replica)).toEqual({ project: ref });
    expect(policy.verifierFor(resolved.replica)).toBe(pinned);
    const inherits = policy.resolve("inherits", catalog).replica;
    expect(replicaPin(inherits)).toEqual({ project: "tinfoil-inference/inherits" });
    expect(policy.verifierFor(inherits)).toBe(v);
    // An entry that names only a repository has no project to serve the pin from.
    expect(() => policy.resolve("repository", catalog)).toThrow(ConfigurationError);
    expect(() => policy.resolve("repository", catalog)).toThrow(/no valid bare tinfoil-inference\/ project/);
    expect(() => policy.resolve("missing", catalog)).toThrow(ConfigurationError);
    expect(() => policy.resolve("swapped", catalog)).toThrow(AttestationError);
    expect(() => policy.resolve("swapped", catalog)).toThrow(/model "swapped": expected project "tinfoil-inference\/swapped", gateway offered "tinfoil-inference\/other"/);
  });
});

// The specification's vector: the client-level secret test-secret and a chat body that has every hinted field.
const SPEC_SECRET = "test-secret";
const SPEC_BODY = '{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}';
/** The partition hint of every request under the vector's secret, and the hints of the vector's first user message. */
const P = "p=2887dac03c29918ecc3f73d87cbdcb32";
const HELLO = "u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944";
const SPEC_HINTS = `v=1; ${P}; k=51bdb59471bd66de059ebb31078d37a3; t=6d8e0eab54c5877e6fddf427d0ad6bc0; s=f182391294f72c108830a4841b5eecc1; ${HELLO}; n=174`;
const SPEC_AUTHORIZATION = "Bearer test-api-key";
const CHAT_PATH = "/v1/chat/completions";
const SENT_MEMBERS = `"user_cache_secret":"${SENT_FOR_TEST_SECRET.user_cache_secret}","cache_salt":"${SENT_FOR_TEST_SECRET.cache_salt}"`;

/** What a gateway client makes of a JSON `POST` of `body` to `path` under `secret`: the body that it sends, and the request's headers. */
async function shaped(path: string, body: string, secret = SPEC_SECRET, given: Record<string, string> = {}): Promise<{ body: string; headers: Headers; hints: string | null }> {
  const headers = new Headers({ "content-type": "application/json", ...given });
  const out = await prepare(shapeOf(`https://gateway.example${path}`, { method: "POST", body, headers }), headers, body, secret);
  return { body: typeof out.body === "string" ? out.body : new TextDecoder().decode(out.body as Uint8Array), headers: out.headers, hints: out.headers.get(CACHE_HINTS_HEADER) };
}

/** The members of a cache hints header, by name. */
const membersOf = (hints: string | null): Record<string, string> => Object.fromEntries((hints ?? "").split("; ").map((member) => member.split("=") as [string, string]));

/** The hint named `name` of `input`, one character per byte, under `secret`, recomputed with Node's own primitives. */
const hint = (name: string, input: string, secret = SPEC_SECRET): string =>
  createHmac("sha256", Buffer.from(hkdfSync("sha256", secret, "", "tinfoil/client-cache-hints/v1", 32)))
    .update(`${name}\0${input}`, "latin1")
    .digest("hex")
    .slice(0, 32);

/** `content` behind its length, as the specification frames it, one character per byte. */
const lp = (content: string): string => String.fromCharCode(content.length >>> 24, (content.length >>> 16) & 0xff, (content.length >>> 8) & 0xff, content.length & 0xff) + content;
/** `text` as its UTF-8 bytes, one character per byte. */
const utf8Bytes = (text: string): string => Buffer.from(text).toString("latin1");

describe("prepare", () => {
  const url = "https://gateway.example/v1/chat/completions";

  it("sets the specification's cache scope and hints, keeping the caller's bytes and the root secret to itself", async () => {
    const headers = new Headers({ "content-type": "application/json", authorization: SPEC_AUTHORIZATION });
    const out = await prepare(shapeOf(url, { method: "POST", body: SPEC_BODY, headers }), headers, SPEC_BODY, SPEC_SECRET);
    expect(out.headers.get(MODEL_HEADER)).toBe("test-model");
    expect(out.headers.get(CACHE_HINTS_HEADER)).toBe(SPEC_HINTS);
    expect(out.body).toBe(`${SPEC_BODY.slice(0, -1)},${SENT_MEMBERS}}`);
    expect(out.replayable).toBe(true);
    // No header holds the secret or a value that the body carries for it.
    for (const [name, value] of out.headers) {
      for (const kept of [SPEC_SECRET, ...Object.values(SENT_FOR_TEST_SECRET)]) expect(value, name).not.toContain(kept);
    }
  });

  it("takes a body's own secret as the root secret of its scope and of its hints", async () => {
    const own = await shaped(CHAT_PATH, '{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}');
    expect(JSON.parse(own.body)).toEqual({ model: "test-model", messages: [{ role: "user", content: "hello" }], ...SENT_FOR_CALLER_SECRET });
    // The size is that of the body as the caller gave it.
    expect(own.hints).toBe("v=1; p=96f672e71f7fa02128d81fabc7801905; u=cf5c904624e953db49539030eef33813; c=7be92938aa5fc77e498ab3c437baeb4d; n=105");
    expect(own.body).not.toContain("caller-secret");
    // Under another client-level secret, every hint and both members differ.
    const other = await shaped(CHAT_PATH, SPEC_BODY, "another-secret");
    const [spec, others] = [membersOf(SPEC_HINTS), membersOf(other.hints)];
    for (const name of ["p", "k", "t", "s", "u", "c"]) expect(others[name], name).not.toBe(spec[name]);
    expect([others.v, others.n]).toEqual(["1", "174"]);
    for (const value of Object.values(SENT_FOR_TEST_SECRET)) expect(other.body).not.toContain(value);
  });

  it("derives the same scope and hints whatever the request's credential", async () => {
    const credentials = [
      SPEC_AUTHORIZATION,
      "Bearer other-api-key",
      // An access token, whose subject is test-api-key.
      "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl",
      "Basic dGVzdDp0ZXN0",
      undefined,
    ];
    for (const authorization of credentials) {
      const got = await shaped(CHAT_PATH, SPEC_BODY, SPEC_SECRET, authorization === undefined ? {} : { authorization });
      expect([got.hints, got.body], authorization).toEqual([SPEC_HINTS, `${SPEC_BODY.slice(0, -1)},${SENT_MEMBERS}}`]);
    }
  });

  it("replaces a caller's hints on a request that it scopes, and keeps them on any other", async () => {
    const callers = { [CACHE_HINTS_HEADER]: "v=1; p=callers; n=1" };
    expect((await shaped(CHAT_PATH, SPEC_BODY, SPEC_SECRET, callers)).hints).toBe(SPEC_HINTS);
    const kept: [string, string, string, string][] = [
      ["an endpoint that carries no scope", "/v1/embeddings", '{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}', SPEC_SECRET],
      ["a body that is not an object", CHAT_PATH, '["hello"]', SPEC_SECRET],
      ["a request without a root secret", CHAT_PATH, SPEC_BODY, ""],
    ];
    for (const [what, path, body, secret] of kept) {
      expect([(await shaped(path, body, secret, callers)).hints, (await shaped(path, body, secret, callers)).body], what).toEqual([callers[CACHE_HINTS_HEADER], body]);
      // Without a caller's hints, such a request has none.
      expect((await shaped(path, body, secret)).hints, what).toBeNull();
    }
  });

  it("refuses a body that repeats its model, its secret, or its cache salt, on any path and whatever the model header", async () => {
    const refused: [string, string][] = [
      ['{"model":"a","model":"b"}', 'request body repeats the "model" member'],
      ['{"model":"a","mod\\u0065l":"b"}', 'request body repeats the "model" member'],
      ['{"model":"m","user_cache_secret":"a","user_cache_secret":"b"}', 'request body repeats the "user_cache_secret" member'],
      ['{"model":"m","cache_salt":"a","cache_salt":"b"}', 'request body repeats the "cache_salt" member'],
      ['{"cache_salt":"a","model":"x","cache_salt":"b","model":"y"}', 'request body repeats the "model", "cache_salt" members'],
    ];
    for (const [body, message] of refused) {
      for (const path of [url, "https://gateway.example/v1/embeddings"]) {
        for (const model of [undefined, "set"]) {
          const headers = new Headers({ "content-type": "application/json" });
          if (model !== undefined) headers.set(MODEL_HEADER, model);
          for (const sent of [body, utf8(body), new Blob([body])]) {
            const pending = prepare(shapeOf(path, { method: "POST", body: sent }), headers, sent, "s");
            await expect(pending, `${path} ${body}`).rejects.toThrow(ConfigurationError);
            await expect(pending, `${path} ${body}`).rejects.toThrow(message);
          }
        }
      }
    }
  });

  it("forwards a body that repeats another member, or that isn't one JSON object, as it was sent", async () => {
    const embeddings = "https://gateway.example/v1/embeddings";
    for (const body of ['{"model":"m","temperature":0,"temperature":1}', '{"model":"m","n":{"model":"a","model":"b"}}']) {
      const out = await prepare(shapeOf(embeddings, { method: "POST", body }), new Headers({ "content-type": "application/json" }), body, "s");
      expect(out.body).toBe(body);
      expect(out.headers.get(MODEL_HEADER)).toBe("m");
    }
    for (const body of ['[{"model":"a"},{"model":"b"}]', '"model"', '{"model":"a","model":"b"', '{"model":"a","model":"b"} {}']) {
      for (const path of [url, embeddings]) {
        const out = await prepare(shapeOf(path, { method: "POST", body }), new Headers({ "content-type": "application/json", [MODEL_HEADER]: "set" }), body, "s");
        expect(new TextDecoder().decode(out.body as Uint8Array)).toBe(body);
      }
    }
  });

  it("bounds what it reads of a body, counting a string's encoded bytes", async () => {
    const json = () => new Headers({ "content-type": "application/json" });
    const big = `{"model":"${"é".repeat(40)}"}`;
    await expect(prepare(shapeOf(url, { method: "POST", body: big }), json(), big, "s", 64)).rejects.toThrow(/exceeds 64 bytes/);
    await expect(prepare(shapeOf(url, { method: "POST", body: big }), json(), new Response(big).body, "s", 64)).rejects.toThrow(/exceeds 64 bytes/);
    const form = ['--b', 'Content-Disposition: form-data; name="model"', "", "w".repeat(80), "--b--", ""].join("\r\n");
    await expect(prepare(shapeOf(url, { method: "POST", body: form }), new Headers({ "content-type": "multipart/form-data; boundary=b" }), form, "s", 64)).rejects.toThrow(/multipart upload: body exceeds 64 bytes/);
    // A source whose cancel fails does not hide the size error.
    const stubborn = new ReadableStream<Uint8Array>({
      start: (c) => c.enqueue(utf8("x".repeat(65))),
      cancel: () => Promise.reject(new Error("cancel failed")),
    });
    await expect(prepare(shapeOf(url, { method: "POST", body: stubborn }), json(), stubborn, "s", 64)).rejects.toThrow(/exceeds 64 bytes/);
    const small = '{"model":"m"}';
    expect((await prepare(shapeOf(url, { method: "POST", body: small }), json(), small, "", 64)).headers.get(MODEL_HEADER)).toBe("m");
  });

  it("stops reading an upload when the request is aborted and rejects with the reason", async () => {
    const controller = new AbortController();
    let cancelled: unknown;
    const stalled = new ReadableStream<Uint8Array>({
      start: (c) => c.enqueue(new TextEncoder().encode('{"model":')),
      cancel: (reason) => void (cancelled = reason),
    });
    const pending = prepare(shapeOf(url, { method: "POST", body: stalled }), new Headers({ "content-type": "application/json" }), stalled, "s", MAX_BODY_BYTES, controller.signal);
    await new Promise((resolve) => setTimeout(resolve, 10));
    controller.abort(new Error("upload abandoned"));
    await expect(pending).rejects.toThrow(/upload abandoned/);
    expect(cancelled).toBeInstanceOf(Error);
    const gone = new AbortController();
    gone.abort(new Error("already gone"));
    await expect(prepare(shapeOf(url, { method: "POST", body: "{}" }), new Headers({ "content-type": "application/json" }), '{"model":"m"}', "s", MAX_BODY_BYTES, gone.signal)).rejects.toThrow(/already gone/);
  });

  it("leaves nothing on the signal once a body has been read, however many chunks it came in", async () => {
    const controller = new AbortController();
    const chunks = ['{"model":', '"m",', '"n":1}'];
    const stream = new ReadableStream<Uint8Array>({
      start: (c) => {
        for (const chunk of chunks) c.enqueue(utf8(chunk));
        c.close();
      },
    });
    const out = await prepare(shapeOf(url, { method: "POST", body: stream }), new Headers({ "content-type": "application/json" }), stream, "s", MAX_BODY_BYTES, controller.signal);
    expect(out.headers.get(MODEL_HEADER)).toBe("m");
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("passes a request that names its model and needs no cache scope through unread", async () => {
    const stream = new Response('{"model":"ignored"}').body!;
    const out = await prepare(shapeOf("https://gateway.example/v1/embeddings", { method: "POST", body: stream }), new Headers({ "content-type": "application/json", [MODEL_HEADER]: "set" }), stream, "s");
    expect(out.body).toBe(stream);
    expect(stream.locked).toBe(false);
    expect(out.replayable).toBe(false);
    const form = new FormData();
    form.append("model", "from-form");
    const detected = await prepare(shapeOf(url, { method: "POST", body: form }), new Headers(), form, "s");
    expect(detected.headers.get(MODEL_HEADER)).toBe("from-form");
  });

  it("splits multipart parts only at delimiter positions and decodes only the model field", async () => {
    const parts = (model: string, extra: string[] = []) => ['--b', 'Content-Disposition: form-data; name="model"', "", model, ...extra, "--b--", ""].join("\r\n");
    expect(multipartModel(utf8(parts("line with --b inside")), "b")).toBe("line with --b inside");
    expect(multipartModel(utf8("preamble\r\n" + parts("m")), "b")).toBe("m");
    expect(multipartModel(utf8(parts("tęst")), "b")).toBe("tęst");
    const binary = new Uint8Array([...utf8('--b\r\nContent-Disposition: form-data; name="model"\r\n\r\n'), 0xff, 0xfe, ...utf8("\r\n--b--\r\n")]);
    expect(() => multipartModel(binary, "b")).toThrow(/not UTF-8/);
    expect(() => multipartModel(utf8('--bx\r\nContent-Disposition: form-data; name="model"\r\n\r\nm\r\n--bx--\r\n'), "b")).toThrow(/malformed boundary/);
    expect(() => multipartModel(utf8('--b\r\nContent-Disposition: form-data; name="model"\r\n\r\nm'), "b")).toThrow(/unterminated/);
    expect(() => multipartModel(utf8("no delimiter"), "b")).toThrow(/no boundary delimiter/);
  });

  it("leaves other requests alone and takes the model from uploads", async () => {
    const plain = await prepare(shapeOf(url, { method: "POST", body: "x=1" }), new Headers({ "content-type": "text/plain" }), "x=1", "s");
    expect(plain.body).toBe("x=1");
    const get = await prepare(shapeOf("https://gateway.example/v1/models"), new Headers(), undefined, "s");
    expect(get.headers.get(MODEL_HEADER)).toBeNull();
    const embeddings = await prepare(shapeOf("https://gateway.example/v1/embeddings", { method: "POST", body: "{}" }), new Headers({ "content-type": "application/json" }), '{"model":"e","prompt_cache_key":"k","input":"x"}', "s");
    expect(embeddings.headers.get(MODEL_HEADER)).toBe("e");
    expect(embeddings.headers.get(CACHE_HINTS_HEADER)).toBeNull();
    expect(embeddings.body).toBe('{"model":"e","prompt_cache_key":"k","input":"x"}');
    const explicit = await prepare(shapeOf(url, { method: "POST", body: "{}" }), new Headers({ "content-type": "application/json", [MODEL_HEADER]: "set" }), '{"model":"body"}', "");
    expect(explicit.headers.get(MODEL_HEADER)).toBe("set");
    const stream = await prepare(shapeOf(url, { method: "POST", body: "{}" }), new Headers({ "content-type": "application/json; charset=utf-8" }), new Response('{"model":"s"}').body, "");
    expect(stream.headers.get(MODEL_HEADER)).toBe("s");
    expect(stream.replayable).toBe(true);

    const form = new FormData();
    form.append("model", "whisper");
    form.append("file", new Blob(["audio"]), "a.wav");
    const upload = await prepare(shapeOf("https://gateway.example/v1/audio/transcriptions", { method: "POST", body: form }), new Headers({ "content-type": "multipart/form-data; boundary=x" }), form, "s");
    expect(upload.headers.get(MODEL_HEADER)).toBe("whisper");
    expect(upload.body).toBe(form);
    const twice = new FormData();
    twice.append("model", "a");
    twice.append("model", "b");
    await expect(prepare(shapeOf(url, { method: "POST", body: twice }), new Headers({ "content-type": "multipart/form-data; boundary=x" }), twice, "s")).rejects.toThrow(/exactly one non-empty model field/);

    const raw = ['--b', 'Content-Disposition: form-data; name="file"; filename="a.wav"', "Content-Type: audio/wav", "", "audio", "--b", 'Content-Disposition: form-data; name="model"', "", "whisper", "--b--", ""].join("\r\n");
    expect(multipartModel(utf8(raw), "b")).toBe("whisper");
    const bytes = await prepare(shapeOf(url, { method: "POST", body: raw }), new Headers({ "content-type": 'multipart/form-data; boundary="b"' }), utf8(raw), "s");
    expect(bytes.headers.get(MODEL_HEADER)).toBe("whisper");
    expect(() => multipartModel(utf8(raw.replace('name="model"', 'name="model"; filename="m"')), "b")).toThrow(ConfigurationError);
    await expect(prepare(shapeOf(url, { method: "POST", body: raw }), new Headers({ "content-type": "multipart/form-data" }), utf8(raw), "s")).rejects.toThrow(/missing its boundary/);
  });
});

describe("cache hints", () => {
  const chat = (messages: string, more = ""): string => `{"model":"test-model"${more},"messages":[${messages}]}`;
  const SYS = '{"role":"system","content":"sys"}';
  const USER = '{"role":"user","content":"hello"}';
  const S = "s=f182391294f72c108830a4841b5eecc1";
  const K = "k=51bdb59471bd66de059ebb31078d37a3";
  const LOOKUP = '{"type":"function","function":{"name":"lookup","description":"Look a word up.","parameters":{"type":"object","properties":{}}}}';
  /** Three tools whose flattening is longer than a field's budget. */
  const LONG_TOOLS = [0, 1, 2].map((i) => `{"type":"function","function":{"name":"lookup_${i}","description":"${`Look a word up in dictionary ${i}. `.repeat(16)}","parameters":{"type":"object","properties":{}}}}`).join(",");
  const WORDS = "word ".repeat(400);

  // The shared vectors of the client specification, each a request under the secret test-secret and the hints that it carries.
  const vectors: [string, string, string, string][] = [
    ["every field", CHAT_PATH, SPEC_BODY, SPEC_HINTS],
    ["a later turn, with another model, another sampling parameter and a tool's members in another order", CHAT_PATH, `{"temperature":0.2,"model":"another-model","prompt_cache_key":"spec","tools":[{"name":"f","n":1.5,"strict":true}],"messages":[${SYS},${USER},{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}`, SPEC_HINTS.replace("n=174", "n=269")],
    ["the partition alone", CHAT_PATH, chat(""), `v=1; ${P}; n=36`],
    ["a prompt_cache_key alone", CHAT_PATH, chat("", ',"prompt_cache_key":"spec"'), `v=1; ${P}; ${K}; n=62`],
    ["tools alone", CHAT_PATH, chat("", `,"tools":[${LOOKUP}]`), `v=1; ${P}; t=9dbdca2a980b22d40987b4c1ffdb2d68; n=174`],
    ["a system message alone", CHAT_PATH, chat(SYS), `v=1; ${P}; ${S}; n=69`],
    ["a first user message alone", CHAT_PATH, chat(USER), `v=1; ${P}; ${HELLO}; n=69`],
    ["no tools", CHAT_PATH, chat(`${SYS},${USER}`, ',"prompt_cache_key":"spec"'), `v=1; ${P}; ${K}; ${S}; ${HELLO}; n=129`],
    ["fields that flatten to nothing", CHAT_PATH, chat(`{"role":"system","content":null},${USER}`, ',"prompt_cache_key":"","tools":[]'), `v=1; ${P}; ${HELLO}; n=135`],
    ["a prompt_cache_key that is not a string", CHAT_PATH, chat(USER, ',"prompt_cache_key":7'), `v=1; ${P}; ${HELLO}; n=90`],
    ["an empty system message", CHAT_PATH, chat(`{"role":"system","content":""},${USER}`), `v=1; ${P}; s=8668325156c9250d544536b60537cfb3; ${HELLO}; n=100`],
    ["a system message under the developer role", CHAT_PATH, chat(`{"role":"developer","content":"sys"},${USER}`), `v=1; ${P}; ${S}; ${HELLO}; n=106`],
    ["a first user message of content parts", CHAT_PATH, chat('{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","text":"world"}]}'), `v=1; ${P}; u=04d4348f2e5f386576e3949cadb5ddde; c=a50aa66363ed4b64163da53babd9827e; n=125`],
    ["numbers as the body writes them", CHAT_PATH, chat(USER, ',"tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}]'), `v=1; ${P}; t=f3e9c604443eeb9fe69f5ac32b0df0dd; ${HELLO}; n=135`],
    ["a first user message past its budget", CHAT_PATH, chat(`{"role":"user","content":"${WORDS}"}`), `v=1; ${P}; u=5e9ba26abd879cd7f132ab411c54cb89; c=b2ba624e9fd5a2fa25182d000a0c3017; n=2064`],
    ["a system message past its budget, which takes nothing from the user message's", CHAT_PATH, chat(`{"role":"system","content":"${"rule ".repeat(600)}"},${USER}`), `v=1; ${P}; s=33ff153203ddce91f30f3e4de6910541; ${HELLO}; n=3100`],
    ["tools past their budget, which take nothing from the messages'", CHAT_PATH, chat(`${SYS},${USER}`, `,"tools":[${LONG_TOOLS}]`), `v=1; ${P}; t=899b9a21877a6d5f7cc47d8fbf068226; ${S}; ${HELLO}; n=1994`],
    ["a budget that ends inside a character", CHAT_PATH, chat(`{"role":"user","content":"${"a".repeat(1019)}\u00e9z"}`), `v=1; ${P}; u=1c2dbb47c96c6e50f35e5bfe6d8271df; c=9bf179f426972a780936ed6acb634e18; n=1086`],
    ["a budget that ends after a frame", "/v1/completions", `{"model":"test-model","prompt":["${"a".repeat(1016)}","b"]}`, `v=1; ${P}; u=c1584d2666d23298235f9e262f1399b3; c=c79ae848df2f9ea950ece52276a18bf5; n=1056`],
    ["a budget that cuts a second frame", "/v1/completions", `{"model":"test-model","prompt":["${"a".repeat(1015)}","bc"]}`, `v=1; ${P}; u=01fa846d8884961fdae4000b3b8b2815; c=4afa785becc22f61344180f395279c89; n=1056`],
    ["completions", "/v1/completions", '{"model":"test-model","prompt":"hello"}', `v=1; ${P}; ${HELLO}; n=39`],
    ["Responses with instructions, which a developer item doesn't replace", "/v1/responses", `{"model":"test-model","instructions":"sys","input":[{"role":"developer","content":"other"},${USER}]}`, `v=1; ${P}; ${S}; ${HELLO}; n=126`],
    ["Responses with a developer item", "/v1/responses", `{"model":"test-model","input":[{"role":"developer","content":"sys"},${USER}]}`, `v=1; ${P}; ${S}; ${HELLO}; n=103`],
    ["Responses with null instructions and a system item", "/v1/responses", `{"model":"test-model","instructions":null,"input":[${USER},${SYS},{"role":"developer","content":"other"}]}`, `v=1; ${P}; ${S}; ${HELLO}; n=159`],
    ["Responses with a text input", "/v1/responses", '{"model":"test-model","input":"hello"}', `v=1; ${P}; ${HELLO}; n=38`],
    ["a gateway mounted under a path", "/proxy/chat/completions", chat(USER), `v=1; ${P}; ${HELLO}; n=69`],
  ];

  it("are those of the specification's vectors", async () => {
    for (const [what, path, body, hints] of vectors) {
      const got = await shaped(path, body);
      expect(got.hints, what).toBe(hints);
      expect(Number(membersOf(got.hints).n), what).toBe(Buffer.byteLength(body));
      expect(JSON.parse(got.body), what).toEqual({ ...(JSON.parse(body) as object), ...SENT_FOR_TEST_SECRET });
    }
  });

  it("are each the keyed hash of one field's flattening, behind the member's letter", async () => {
    // Object members go by name, and each name and scalar behind its length.
    const flatTool = lp("n") + lp("1.5") + lp("name") + lp("f") + lp("strict") + lp("true");
    expect(flatTool).toHaveLength(43);
    expect(membersOf((await shaped(CHAT_PATH, SPEC_BODY)).hints)).toEqual({ v: "1", p: hint("p", ""), k: hint("k", "spec"), t: hint("t", flatTool), s: hint("s", lp("sys")), u: hint("u", lp("hello")), c: hint("c", lp("hello")), n: "174" });
    // Within its budget a field is cut at a frame's end, which its length follows; the whole first user message has a hint of its own.
    const room = FIELD_BUDGET_BYTES - 4;
    const long = membersOf((await shaped(CHAT_PATH, chat(`{"role":"user","content":"${WORDS}"}`))).hints);
    expect([long.u, long.c]).toEqual([hint("u", lp(WORDS.slice(0, room))), hint("c", lp(WORDS))]);
    // First user messages that differ only past the budget share the hint of the budget, and no other.
    const other = membersOf((await shaped(CHAT_PATH, chat(`{"role":"user","content":"${WORDS}!"}`))).hints);
    expect([other.u === long.u, other.c === long.c]).toEqual([true, false]);
    // A null and a missing value flatten into nothing; a false and an empty string into a frame each.
    expect(membersOf((await shaped(CHAT_PATH, chat("", ',"tools":[null,false,"",{"a":null}]'))).hints).t).toBe(hint("t", lp("false") + lp("") + lp("a")));
    // The last of a repeated member counts, and the first message of each role, whatever follows.
    const repeats = '{"model":"m","tools":[{"a":1,"a":2}],"tools":[{"a":3,"a":4}],"messages":["text",{"role":"user","content":"one"},{"role":"system"},{"role":"system","content":"late"},{"role":"user","content":"two"}]}';
    expect(membersOf((await shaped(CHAT_PATH, repeats)).hints)).toEqual({ v: "1", p: hint("p", ""), t: hint("t", lp("a") + lp("4")), u: hint("u", lp("one")), c: hint("c", lp("one")), n: String(repeats.length) });
  });

  it("order member names by their bytes and cut a frame at a byte", async () => {
    // U+FF5E sorts before U+1F600 by bytes, and after it by UTF-16 units.
    const ordered = await shaped(CHAT_PATH, chat("", ',"tools":{"\\ud83d\\ude00":1,"\\uff5e":2}'));
    expect(membersOf(ordered.hints).t).toBe(hint("t", lp(utf8Bytes("\uff5e")) + lp("2") + lp(utf8Bytes("\u{1f600}")) + lp("1")));
    // The budget ends inside a character: its first bytes are kept, and the frame's length is that of the bytes kept.
    const room = FIELD_BUDGET_BYTES - 4;
    for (const tail of ["\u20ac\u20ac", "\u{1f600}\u{1f600}"]) {
      for (let before = room - 6; before < room; before++) {
        const system = "a".repeat(before) + tail;
        const got = membersOf((await shaped(CHAT_PATH, chat(`{"role":"system","content":"${system}"},${USER}`))).hints);
        expect(got.s === hint("s", lp(utf8Bytes(system).slice(0, room))), `${JSON.stringify(tail)} after ${before} bytes`).toBe(true);
        // The field after it has its whole budget.
        expect(got.u).toBe(hint("u", lp("hello")));
      }
    }
  });

  it("flatten a value nested to any depth", async () => {
    const depth = 100_000;
    const nested = await shaped(CHAT_PATH, chat("", `,"tools":${"[".repeat(depth)}"x"${"]".repeat(depth)}`));
    expect(membersOf(nested.hints).t).toBe(hint("t", lp("x")));
  });
});

/** Labels as a gateway that picks replicas names them: tokens with the syntax of a host name, which name no host. */
const FIRST = "0123456789abcdef0123456789abcdef";
const SECOND = "fedcba9876543210fedcba9876543210";
const THIRD = "00112233445566778899aabbccddeeff";

describe("fetchReplica", () => {
  const nonce = new Uint8Array(32).fill(0x6e);
  const NONCE_HEX = "6e".repeat(32);
  const caller: Caller = { model: "m", authorization: "Bearer key", hints: "" };
  /** A gateway that answers each request with `respond`, recording what it was asked. */
  function gatewayAnswering(respond: (url: URL) => Response): { fetch: Fetch; asked: { url: string; headers: Headers; init: RequestInit | undefined }[] } {
    const asked: { url: string; headers: Headers; init: RequestInit | undefined }[] = [];
    return {
      asked,
      fetch: async (input, init) => {
        asked.push({ url: String(input), headers: new Headers(init?.headers), init });
        return respond(new URL(String(input)));
      },
    };
  }
  const answer = (headers: HeadersInit = { [SEAL_HEADER]: FIRST, [PROJECT_HEADER]: "tinfoil-inference/m" }, status = 200): Response => new Response("document", { status, headers });

  it("asks the gateway with what it routes a request by, and reads the replica's label, entry and document from its answer", async () => {
    const mounted = gatewayAnswering(() => answer());
    const picked = (await fetchReplica("https://gateway.example/mount/", { ...caller, hints: SPEC_HINTS }, nonce, ["a", "b.example:8443"], mounted.fetch)) as PickedReplica;
    expect(mounted.asked.map((a) => a.url)).toEqual([`https://gateway.example/mount/replica-attestation?nonce=${NONCE_HEX}&exclude=a,b.example%3A8443`]);
    const { headers, init } = mounted.asked[0]!;
    expect([headers.get(MODEL_HEADER), headers.get("authorization"), headers.get(CACHE_HINTS_HEADER)]).toEqual(["m", "Bearer key", SPEC_HINTS]);
    // The SDK's identity headers, as on an attestation fetch, and none of the runtime's own credentials.
    expect([headers.get("tinfoil-sdk"), headers.get("tinfoil-sdk-version")]).toEqual(["tinfoil-js", SDK_VERSION]);
    expect([init?.method, init?.credentials, init?.redirect]).toEqual(["GET", "omit", "manual"]);
    expect(picked.label).toBe(FIRST);
    expect(picked.entry).toEqual({ repo: "", project: "tinfoil-inference/m", hosts: [FIRST] });
    expect(new TextDecoder().decode(picked.document)).toBe("document");

    // No credential or hints are invented for a request without them, and nothing is excluded before a replica failed.
    const root = gatewayAnswering(() => answer({ [SEAL_HEADER]: FIRST, [REPO_HEADER]: "tinfoilsh/m" }));
    const bare = (await fetchReplica("https://gateway.example/", { model: "m", authorization: "", hints: "" }, nonce, [], root.fetch)) as PickedReplica;
    expect(root.asked[0]!.url).toBe(`https://gateway.example/replica-attestation?nonce=${NONCE_HEX}`);
    expect([root.asked[0]!.headers.has("authorization"), root.asked[0]!.headers.has(CACHE_HINTS_HEADER)]).toEqual([false, false]);
    expect(bare.entry).toEqual({ repo: "tinfoilsh/m", project: "", hosts: [FIRST] });
  });

  it("reports an answer that names no single replica as a network error, and returns an error status as the gateway's answer", async () => {
    const twice = new Headers();
    twice.append(SEAL_HEADER, FIRST);
    twice.append(SEAL_HEADER, SECOND);
    const failures: [string, () => Response][] = [
      ["no label", () => answer({})],
      ["two labels", () => answer(twice)],
      ["a label that is no host name", () => answer({ [SEAL_HEADER]: "a/b" })],
      ["a label with a scheme", () => answer({ [SEAL_HEADER]: "https://replica.example" })],
    ];
    for (const [what, respond] of failures) {
      await expect(fetchReplica("https://gateway.example/", caller, nonce, [], gatewayAnswering(respond).fetch), what).rejects.toBeInstanceOf(NetworkError);
    }
    // An error status is the gateway's answer in place of a replica: it comes back whole, whatever headers a replica's answer would need.
    const refusals: [number, Record<string, string>, string][] = [
      [404, { "content-type": "application/json" }, '{"error":{"message":"model not found"}}'],
      [503, { "content-type": "application/json", "retry-after": "7" }, '{"error":{"message":"no healthy replica"}}'],
      [429, { "content-type": "text/plain", "retry-after": "1", [SEAL_HEADER]: FIRST }, "slow down"],
      [500, {}, ""],
    ];
    for (const [status, headers, body] of refusals) {
      const refused = await fetchReplica("https://gateway.example/", caller, nonce, [], gatewayAnswering(() => new Response(body, { status, headers })).fetch);
      expect(refused, String(status)).toBeInstanceOf(Response);
      const got = refused as Response;
      expect([got.status, Object.keys(headers).map((name) => [name, got.headers.get(name)]), await got.text()], String(status)).toEqual([status, Object.entries(headers), body]);
    }
    // A verification that no request started has no response to return such an answer as.
    const unserved = refusalError("m", new Response(null, { status: 404 }));
    expect(unserved).toBeInstanceOf(ConfigurationError);
    expect(unserved.message).toMatch(/model "m" is not served by the gateway/);
    for (const status of [400, 401, 429, 500, 503]) expect(refusalError("m", new Response(null, { status })), String(status)).toBeInstanceOf(NetworkError);
    const unreachable: Fetch = async () => {
      throw new TypeError("fetch failed");
    };
    await expect(fetchReplica("https://gateway.example/", caller, nonce, [], unreachable)).rejects.toBeInstanceOf(NetworkError);
    await expect(fetchReplica("https://gateway.example/", caller, nonce.subarray(0, 8), [], gatewayAnswering(() => answer()).fetch)).rejects.toBeInstanceOf(ConfigurationError);
    // A fetch that the caller's signal stops rejects with the caller's reason, in no category.
    const stalled: Fetch = (_input, init) => new Promise((_resolve, reject) => init!.signal!.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
    const controller = new AbortController();
    const stopped = fetchReplica("https://gateway.example/", caller, nonce, [], stalled, controller.signal);
    const reason = new Error("gave up");
    controller.abort(reason);
    await expect(stopped).rejects.toBe(reason);
  });

  it("follows no redirect of the request, which carries the credential, to another origin or to its own", async () => {
    const targets = ["https://elsewhere.example/replica-attestation", "https://gateway.example/moved", "/moved", "http://gateway.example/replica-attestation"];
    for (const location of targets) {
      for (const status of [301, 302, 303, 307, 308]) {
        // An answer that would pass, were the redirect followed to it.
        const g = gatewayAnswering((url) => (url.pathname === "/replica-attestation" && url.origin === "https://gateway.example" ? answer({ location }, status) : answer()));
        const redirected = fetchReplica("https://gateway.example/", caller, nonce, [], g.fetch);
        await expect(redirected, `${status} to ${location}`).rejects.toBeInstanceOf(NetworkError);
        await expect(redirected, `${status} to ${location}`).rejects.toThrow(/redirected/);
        // Nothing is sent to the redirect's target.
        expect(g.asked.map((a) => a.url), `${status} to ${location}`).toEqual([`https://gateway.example/replica-attestation?nonce=${NONCE_HEX}`]);
      }
    }
    // A browser hides a redirect behind an opaque response, which is refused as well.
    const hidden = gatewayAnswering(() => ({ type: "opaqueredirect", status: 0, headers: new Headers(), body: null }) as unknown as Response);
    await expect(fetchReplica("https://gateway.example/", caller, nonce, [], hidden.fetch)).rejects.toBeInstanceOf(NetworkError);
    expect(hidden.asked).toHaveLength(1);
  });
});

describe("memoryKey", () => {
  it("is a request's model and its cache hints without the size of its body, and the model alone without hints", () => {
    const caller: Caller = { model: "m", authorization: "Bearer one", hints: SPEC_HINTS };
    const key = memoryKey(caller);
    // A later turn of a conversation has a larger body, and any credential may send it.
    expect(memoryKey({ ...caller, hints: SPEC_HINTS.replace("n=174", "n=9000") })).toBe(key);
    expect(memoryKey({ ...caller, authorization: "Bearer two" })).toBe(key);
    expect(memoryKey({ ...caller, authorization: "" })).toBe(key);
    expect(key).not.toContain("n=");
    const others: Caller[] = [
      { ...caller, model: "other" },
      { ...caller, hints: "" },
      { ...caller, hints: SPEC_HINTS.replace("k=5", "k=6") },
      { ...caller, hints: `v=1; ${P}; n=174` },
      // The model can't pass for a part of the hints.
      { ...caller, model: `m\0v=1; ${P}`, hints: "" },
    ];
    expect(new Set([key, ...others.map(memoryKey)]).size).toBe(others.length + 1);
    expect(memoryKey({ model: "m", authorization: "", hints: "" })).toBe(memoryKey({ model: "m", authorization: "Bearer one", hints: "" }));
  });
});

describe("GatewayTransport", () => {
  /** One EHBP peer per replica host, each with its own key, so a body sealed to the wrong replica can't be opened. */
  const peers = new Map<string, EhbpPeer>();
  const MODEL = "test-model";
  const HOSTS = ["a.example", "b.example", "c.example"];
  /** Pins the model to the repository that the default catalog names. */
  const PINS = new Map([[MODEL, { repo: "tinfoilsh/test" }]]);
  const keyOf = (host: string): string => peers.get(host)!.publicKeyHex;
  /** The verifier endorsing each host's own key; the mocked attestation fetch serves the host name as the document. */
  const perHost = (): Verifier => verifier((document) => keyOf(document));
  const documentsNamingHosts: Fetch = async (input) => new Response(enclaveOf(input));

  /** A gateway that forwards a sealed request to the replica the enclave header names, or answers 412 naming another replica when `reroute` says so. */
  function gateway(reroute: (seal: string, enclave: string) => string | undefined = () => undefined): { fetch: Fetch; seen: { seal: string; enclave: string; model: string; hints: string }[] } {
    const seen: { seal: string; enclave: string; model: string; hints: string }[] = [];
    return {
      seen,
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const seal = request.headers.get(SEAL_HEADER) ?? "";
        const enclave = request.headers.get("x-tinfoil-enclave-url") ?? "";
        seen.push({ seal, enclave, model: request.headers.get(MODEL_HEADER) ?? "", hints: request.headers.get(CACHE_HINTS_HEADER) ?? "" });
        const routed = reroute(seal, enclave);
        if (routed !== undefined) return new Response(null, { status: 412, headers: { [SEAL_HEADER]: routed } });
        const replica = peers.get(new URL(enclave).host);
        if (replica === undefined) return new Response("unknown replica", { status: 502 });
        return fetchOf(replica)(request);
      },
    };
  }

  function transport(overrides: Partial<GatewayTransportConfig> & { policy: GatewayPolicy; gatewayFetch: Fetch; documentFetch?: Fetch }): GatewayTransport {
    const { gatewayFetch, ...rest } = overrides;
    return new GatewayTransport({
      baseURL: "https://gateway.example/",
      catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: HOSTS } }),
      secret: "test-secret",
      documentFetch: documentsNamingHosts,
      sleep: async () => {},
      ehbp: { fetch: gatewayFetch },
      ...rest,
    });
  }

  beforeAll(async () => {
    for (const host of [...HOSTS, "only.example", FIRST, SECOND, THIRD]) {
      peers.set(host, await createEhbpPeer((seen) => ({ headers: { "content-type": "application/json" }, body: JSON.stringify({ path: seen.path, host, sealed: seen.sealed, text: new TextDecoder().decode(seen.body) }) })));
    }
  });

  it("refuses a body that repeats a routed member before reading the catalog or touching a replica", async () => {
    let catalogReads = 0;
    const gw = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: gw.fetch,
      documentFetch: async () => {
        throw new Error("a request with a repeated member fetched an attestation");
      },
      catalog: () => {
        catalogReads++;
        return catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: HOSTS } });
      },
    });
    for (const body of [`{"model":"${MODEL}","model":"other"}`, `{"model":"${MODEL}","user_cache_secret":"a","user_cache_secret":"b"}`, `{"model":"${MODEL}","cache_salt":"a","cache_salt":"b"}`]) {
      await expect(t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body, headers: { "content-type": "application/json" } })).rejects.toThrow(ConfigurationError);
    }
    expect(catalogReads).toBe(0);
    expect(gw.seen).toHaveLength(0);
  });

  it("sends a request for the model list to the gateway without reading the catalog or touching a replica", async () => {
    let catalogReads = 0;
    const listed: string[] = [];
    const t = transport({
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: async (input, init) => {
        listed.push(new Request(input, init).url);
        return new Response('{"object":"list","data":[]}', { headers: { "content-type": "application/json" } });
      },
      documentFetch: async () => {
        throw new Error("a request for the model list fetched an attestation");
      },
      catalog: () => {
        catalogReads++;
        return catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: HOSTS } });
      },
    });
    expect(await (await t.fetch("https://gateway.example/v1/models")).json()).toEqual({ object: "list", data: [] });
    expect(listed).toEqual(["https://gateway.example/v1/models"]);
    expect(catalogReads).toBe(0);
    expect(t.replicas()).toEqual([]);
  });

  it("refuses an upgrade before reading the catalog or touching a replica", async () => {
    let catalogReads = 0;
    const t = transport({
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: gateway().fetch,
      catalog: () => {
        catalogReads++;
        return catalogOf({});
      },
    });
    await expect(t.fetch("https://gateway.example/v1/realtime", { headers: { upgrade: "websocket", [MODEL_HEADER]: MODEL } })).rejects.toThrow(/protocol upgrade/);
    expect(catalogReads).toBe(0);
    await expect(t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: `{"model":"${MODEL}"}`, headers: { "content-type": "application/json" } })).rejects.toThrow(/no valid bare tinfoilsh\/ repository/);
    expect(catalogReads).toBe(1);
  });

  it("verifies a catalog's replicas until one passes, and seals only to that one", async () => {
    const passing = HOSTS[2]!;
    const verified: string[] = [];
    const reported: [string, boolean][] = [];
    const g = gateway();
    const t = transport({
      onVerificationAttempt: (host, attempt) => void reported.push([host, attempt.report !== undefined && attempt.error === undefined]),
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: g.fetch,
      documentFetch: async (input) => {
        const host = enclaveOf(input);
        verified.push(host);
        return host === passing ? new Response(host) : new Response("no", { status: 503 });
      },
    });
    const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json", authorization: "Bearer test-api-key" } });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ path: "/v1/chat/completions", host: passing, sealed: true });
    // The hosts are tried in an order of the request's own, which ends at the one that passes.
    const tried = [...new Set(verified)];
    expect(tried[tried.length - 1]).toBe(passing);
    expect(g.seen).toEqual([{ seal: passing, enclave: `https://${passing}`, model: MODEL, hints: SPEC_HINTS }]);
    // Every replica tried keeps its own last attempt: those that failed their fetch, and the one sealed to.
    const attempts = t.replicas();
    expect(attempts.map((r) => r.host)).toEqual([...tried].sort());
    const passed = attempts.find((r) => r.host === passing)!;
    expect(passed).toMatchObject({ host: passing, models: [MODEL], reference: "tinfoilsh/test", pinnedModel: MODEL });
    expect(passed.lastAttempt.report!.verifiedFacts!.hpkePublicKey).toBe(keyOf(passing));
    expect(passed.current?.toJSON()).toEqual(passed.lastAttempt.report!.toJSON());
    for (const failed of attempts.filter((r) => r.host !== passing)) {
      expect(failed.lastAttempt.report).toBeUndefined();
      expect(failed.lastAttempt.error).toBeInstanceOf(NetworkError);
      expect(failed.current).toBeUndefined();
      expect(failed.models).toEqual([]);
    }
    // Each attempt is reported with its replica's host: a failed fetch and its retry for each failing replica, then the pass.
    expect(reported).toEqual([...tried.slice(0, -1).flatMap((h) => [[h, false], [h, false]]), [passing, true]]);
    // The request's next turn goes to the replica that passed, which is remembered for it, before the hosts that failed.
    const fetched = verified.length;
    const turn = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY.replace("]}", ',{"role":"assistant","content":"hi"}]}'), headers: { "content-type": "application/json" } });
    expect([turn.status, g.seen[g.seen.length - 1]!.seal, verified.length]).toEqual([200, passing, fetched]);
  });

  it("seals to the replica's own key, so a body sealed under another replica's key is rejected by the peer", async () => {
    // Every host is endorsed with a.example's key: only a.example can open what is sealed.
    const g = gateway();
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(verifier(keyOf("a.example")))), gatewayFetch: g.fetch, catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: ["b.example"] } }) });
    await expect(t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } })).rejects.toThrow();
    expect(g.seen.map((s) => s.enclave)).toEqual(["https://b.example", "https://b.example"]);
  });

  it("follows a reroute to a verified replica, remembers it for the request's model and hints, and gives up after the limit", async () => {
    // The gateway moves the first sealed request, from whichever host it went to, to another.
    let reroutes = 0;
    const g = gateway((seal) => (reroutes++ < 1 ? HOSTS.find((h) => h !== seal) : undefined));
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: g.fetch });
    const send = () => t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json", authorization: "Bearer test-api-key" } });
    expect((await send()).status).toBe(200);
    const [from, to] = g.seen.map((s) => s.seal);
    expect([g.seen.length, HOSTS.includes(from!), to]).toEqual([2, true, HOSTS.find((h) => h !== from)]);
    expect((await send()).status).toBe(200);
    expect(g.seen.map((s) => s.seal)).toEqual([from, to, to]);

    const bouncing = gateway((seal) => HOSTS.find((h) => h !== seal));
    const forever = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: bouncing.fetch });
    await expect(forever.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } })).rejects.toThrow(/kept routing away/);
    expect(bouncing.seen).toHaveLength(MAX_SEAL_REDIRECTS + 1);

    const unreplayable = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: bouncing.fetch });
    const res = await unreplayable.fetch("https://gateway.example/v1/audio/transcriptions", { method: "POST", body: new Response("upload").body, duplex: "half", headers: { "content-type": "multipart/form-data; boundary=b", [MODEL_HEADER]: MODEL } } as RequestInit);
    expect(res.status).toBe(412);
  });

  it("spreads the requests that it remembers no replica for over the catalog's hosts, and keeps each on its own afterwards", async () => {
    const CONVERSATIONS = 32;
    /** How many sealed requests the gateway still moves to another host. */
    let moves = 0;
    const g = gateway((seal) => (moves-- > 0 ? HOSTS.find((h) => h !== seal) : undefined));
    const t = transport({
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: g.fetch,
      documentFetch: async (input) => {
        // With a catalog the gateway is never asked for a replica: every fetch is a relayed attestation.
        expect(new URL(String(input)).pathname).toBe("/.well-known/tinfoil-attestation");
        return new Response(enclaveOf(input));
      },
    });
    /** Sends a turn of the conversation that starts with `content`, and returns the host that it was last sealed to. */
    const chat = async (content: string, authorization?: string, later = ""): Promise<string> => {
      const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: `{"model":"${MODEL}","messages":[{"role":"user","content":"${content}"}${later}]}`, headers: { "content-type": "application/json", ...(authorization === undefined ? {} : { authorization }) } });
      expect(res.status).toBe(200);
      return g.seen[g.seen.length - 1]!.seal;
    };
    // New conversations don't all go to the entry's first host.
    const first = new Map<string, string>();
    for (let i = 0; i < CONVERSATIONS; i++) first.set(`conversation ${i}`, await chat(`conversation ${i}`, "Bearer one"));
    expect(new Set(first.values()).size).toBeGreaterThan(1);
    for (const host of first.values()) expect(HOSTS).toContain(host);
    // Each conversation's later turns stay on its host, whatever the credential.
    for (const [content, host] of first) {
      expect(await chat(content, "Bearer two", ',{"role":"assistant","content":"hi"}'), content).toBe(host);
      expect(await chat(content, undefined, ',{"role":"assistant","content":"hi"},{"role":"user","content":"more"}'), content).toBe(host);
    }
    // A conversation that the gateway moves stays on the host that it was moved to.
    moves = 1;
    const moved = await chat("conversation 0", "Bearer one");
    expect(moved).not.toBe(first.get("conversation 0"));
    for (let turn = 0; turn < 4; turn++) expect(await chat("conversation 0")).toBe(moved);
  });

  it("tries a host that a catalog lists more than once only once for a request", async () => {
    const TIMES = 8;
    const CLIENTS = 12;
    /** The attestation fetches of one failed verification: the fetch and its retry. */
    const FETCHES = 2;
    for (let client = 0; client < CLIENTS; client++) {
      const fetched: string[] = [];
      const t = transport({
        policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
        gatewayFetch: gateway().fetch,
        catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: [...Array<string>(TIMES).fill("a.example"), "b.example"] } }),
        documentFetch: async (input) => {
          const host = enclaveOf(input);
          fetched.push(host);
          return host === "b.example" ? new Response(host) : new Response("no", { status: 503 });
        },
      });
      const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: `{"model":"${MODEL}"}`, headers: { "content-type": "application/json" } });
      expect(res.status).toBe(200);
      expect(fetched.filter((host) => host === "a.example").length).toBeLessThanOrEqual(FETCHES);
    }
  });

  it("keeps a bounded number of replicas with a catalog too, and verifies again one that it gave up", async () => {
    const models = Array.from({ length: MAX_REPLICAS + 1 }, (_, i) => `model-${i}`);
    let documents = 0;
    const t = transport({
      policy: await GatewayPolicy.create(new Map(models.map((model) => [model, { repo: "tinfoilsh/test" }])), undefined, fixed(perHost())),
      gatewayFetch: gateway().fetch,
      catalog: () => catalogOf(Object.fromEntries(models.map((model) => [model, { repo: "tinfoilsh/test", hosts: ["only.example"] }]))),
      documentFetch: async (input) => {
        documents++;
        return new Response(enclaveOf(input));
      },
    });
    for (const model of models) await t.ensureVerified(model);
    expect(documents).toBe(MAX_REPLICAS + 1);
    const kept = t.replicas().map((r) => r.pinnedModel);
    expect(kept).toHaveLength(MAX_REPLICAS);
    expect([kept.includes(models[0]!), kept.includes(models[MAX_REPLICAS]!)]).toEqual([false, true]);
    await t.ensureVerified(models[MAX_REPLICAS]!);
    expect(documents).toBe(MAX_REPLICAS + 1);
    await t.ensureVerified(models[0]!);
    expect(documents).toBe(MAX_REPLICAS + 2);
    expect(t.replicas()).toHaveLength(MAX_REPLICAS);
  });

  it("verifies a model's replicas in the catalog's order on demand", async () => {
    const order = HOSTS;
    const attempts: string[] = [];
    const pins: Pin[] = [];
    const t = transport({
      policy: await GatewayPolicy.create(
        new Map([[MODEL, { repo: "tinfoilsh/test@v1" }], ["other", { repo: "tinfoilsh/other" }], ["unlisted", { repo: "tinfoilsh/unlisted" }]]),
        undefined,
        fixed(verifier((document) => keyOf(document), pins)),
      ),
      gatewayFetch: gateway().fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: HOSTS }, other: { repo: "tinfoilsh/other", hosts: ["o.example"] }, free: { repo: "tinfoilsh/free", hosts: ["f.example"] } }),
      documentFetch: async (input) => {
        const host = enclaveOf(input);
        attempts.push(host);
        return host === order[1] ? new Response(host) : new Response("no", { status: 503 });
      },
    });
    const v = await t.ensureVerified(MODEL);
    expect(v.verifiedFacts?.hpkePublicKey).toBe(keyOf(order[1]!));
    expect([...new Set(attempts)]).toEqual([order[0], order[1]]);
    expect(pins).toEqual([{ repo: "tinfoilsh/test@v1", project: "" }]);
    await t.ensureVerified(MODEL);
    expect(pins).toHaveLength(1);
    expect(t.replicas().find((r) => r.host === order[1])).toMatchObject({ reference: "tinfoilsh/test@v1", pinnedModel: MODEL, models: [] });
    await expect(t.ensureVerified("unlisted")).rejects.toBeInstanceOf(ConfigurationError);
    const aborted = new AbortController();
    aborted.abort(new Error("stop"));
    await expect(t.ensureVerified("other", aborted.signal)).rejects.toThrow(/stop/);
  });

  describe("reverify and the replicas' current verifications", () => {
    /**
     * A transport over two of the model's replicas, `first` and `second` in
     * the order that ensureVerified tries them. Each attestation fetch serves
     * `<host>#<n>`, whose report carries that tag as its code tag, unless
     * `fail` says that the fetch fails ("network") or that the verifier
     * rejects the document ("attestation").
     */
    async function reverifying(): Promise<{ t: GatewayTransport; first: string; second: string; fetches: Map<string, number>; fail: (host: string, n: number) => "network" | "attestation" | undefined; now: { ms: number } }> {
      const hosts = HOSTS.slice(0, 2);
      const [first, second] = hosts as [string, string];
      const fetches = new Map<string, number>();
      const state = { t: undefined as unknown as GatewayTransport, first, second, fetches, fail: (_host: string, _n: number): "network" | "attestation" | undefined => undefined, now: { ms: Date.now() } };
      const tagged = {
        checkPinVerifiability: () => {},
        verifyV3At: async (doc: Uint8Array) => {
          const text = new TextDecoder().decode(doc);
          if (text.startsWith("reject:")) throw new Error(`the document of ${text.slice(7)} fails verification`);
          const host = text.split("#")[0]!;
          return verifiedReport({
            cryptoMaterial: [
              { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: "ab".repeat(32) },
              { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: keyOf(host) },
            ],
            tlsPublicKeyFP: "ab".repeat(32),
            hpkePublicKey: keyOf(host),
            codeTag: text,
            freshnessExpiresAt: new Date(state.now.ms + 3_600_000),
          });
        },
      } as unknown as Verifier;
      state.t = transport({
        policy: await GatewayPolicy.create(PINS, undefined, fixed(tagged)),
        gatewayFetch: gateway().fetch,
        catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts } }),
        clock: () => new Date(state.now.ms),
        documentFetch: async (input) => {
          const host = enclaveOf(input);
          const n = (fetches.get(host) ?? 0) + 1;
          fetches.set(host, n);
          const failure = state.fail(host, n);
          if (failure === "network") return new Response("down", { status: 503 });
          return new Response(failure === "attestation" ? `reject:${host}` : `${host}#${n}`);
        },
      });
      return state;
    }

    const tagOf = (r: VerificationReport | undefined): string | undefined => (r?.verifiedFacts as { codeTag?: string } | undefined)?.codeTag;

    it("verifies the replica in use again, and no other", async () => {
      const g = await reverifying();
      expect(tagOf(await g.t.ensureVerified(MODEL))).toBe(`${g.first}#1`);
      const reverified = await g.t.reverify(MODEL);
      expect(tagOf(reverified)).toBe(`${g.first}#2`);
      expect(g.fetches.get(g.second)).toBeUndefined();
      const [entry] = g.t.replicas();
      expect(g.t.replicas()).toHaveLength(1);
      expect(entry!.host).toBe(g.first);
      expect(tagOf(entry!.current)).toBe(`${g.first}#2`);
      expect(tagOf(entry!.lastAttempt.report)).toBe(`${g.first}#2`);
      // Every report names its replica.
      for (const report of [reverified, entry!.current, entry!.lastAttempt.report]) expect(report?.toJSON().metadata.host).toBe(g.first);
      expect(entry!.lastAttempt.error).toBeUndefined();
      expect(tagOf(await g.t.ensureVerified(MODEL))).toBe(`${g.first}#2`);
    });

    it("returns a failure that keeps the replica's verification, which stays current", async () => {
      const g = await reverifying();
      await g.t.ensureVerified(MODEL);
      g.fail = (host, n) => (host === g.first && n > 1 ? "network" : undefined);
      await expect(g.t.reverify(MODEL)).rejects.toBeInstanceOf(NetworkError);
      expect(g.fetches.get(g.second)).toBeUndefined();
      const [entry] = g.t.replicas();
      expect(tagOf(entry!.current)).toBe(`${g.first}#1`);
      expect(entry!.lastAttempt.report).toBeUndefined();
      expect(entry!.lastAttempt.error).toBeInstanceOf(NetworkError);
      expect(tagOf(await g.t.ensureVerified(MODEL))).toBe(`${g.first}#1`);
    });

    it("moves on to the next replica when an attestation failure discards the verification", async () => {
      const g = await reverifying();
      await g.t.ensureVerified(MODEL);
      g.fail = (host, n) => (host === g.first && n > 1 ? "attestation" : undefined);
      const reverified = await g.t.reverify(MODEL);
      expect(tagOf(reverified)).toBe(`${g.second}#1`);
      const byHost = new Map(g.t.replicas().map((e) => [e.host, e]));
      expect(byHost.get(g.first)!.current).toBeUndefined();
      expect(byHost.get(g.first)!.lastAttempt.error).toBeInstanceOf(AttestationError);
      expect(tagOf(byHost.get(g.second)!.current)).toBe(`${g.second}#1`);
      expect(tagOf(byHost.get(g.second)!.lastAttempt.report)).toBe(`${g.second}#1`);
      const fetches = g.fetches.get(g.first)!;
      expect(tagOf(await g.t.ensureVerified(MODEL))).toBe(`${g.second}#1`);
      expect(g.fetches.get(g.first)!).toBeGreaterThan(fetches);
    });

    it("returns the last failure when no replica passes or keeps a verification", async () => {
      const g = await reverifying();
      await g.t.ensureVerified(MODEL);
      g.fail = (host, n) => (host === g.first ? (n > 1 ? "attestation" : undefined) : "network");
      await expect(g.t.reverify(MODEL)).rejects.toBeInstanceOf(NetworkError);
      expect(g.t.replicas().every((e) => e.current === undefined)).toBe(true);
    });

    it("refuses a model without a pin and verifies nothing", async () => {
      const g = await reverifying();
      await expect(g.t.reverify("unpinned")).rejects.toBeInstanceOf(ConfigurationError);
      expect(g.fetches.size).toBe(0);
      expect(g.t.replicas()).toEqual([]);
    });

    it("leaves a replica without a current verification once it expires", async () => {
      const g = await reverifying();
      const ensured = await g.t.ensureVerified(MODEL);
      g.now.ms += 2 * 3_600_000;
      const [entry] = g.t.replicas();
      expect(entry!.current).toBeUndefined();
      expect(tagOf(entry!.lastAttempt.report)).toBe(tagOf(ensured));
    });
  });

  it("refuses a model that has no pin, for a request and for ensureVerified, without contacting a replica", async () => {
    const documents: string[] = [];
    const g = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: HOSTS }, free: { repo: "tinfoilsh/free", hosts: HOSTS } }),
      documentFetch: async (input) => {
        documents.push(enclaveOf(input));
        return new Response(enclaveOf(input));
      },
    });
    await expect(t.ensureVerified("free")).rejects.toThrow(ConfigurationError);
    await expect(t.ensureVerified("free")).rejects.toThrow(/model "free" is not pinned/);
    await expect(t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"free"}', headers: { "content-type": "application/json" } })).rejects.toThrow(/model "free" is not pinned/);
    expect(documents).toEqual([]);
    expect(g.seen).toEqual([]);
    expect(t.replicas()).toEqual([]);
  });

  it("serves a model without a pin from the trusted project that the catalog names, verified against that project alone", async () => {
    const pins: Pin[] = [];
    const g = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(undefined, undefined, fixed(verifier((document) => keyOf(document), pins))),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", project: "tinfoil-inference/test", hosts: ["only.example"] }, free: { repo: "tinfoilsh/free", hosts: HOSTS } }),
    });
    const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } });
    expect(res.status).toBe(200);
    expect(pins).toEqual([{ repo: "", project: "tinfoil-inference/test" }]);
    expect(g.seen.map((s) => s.enclave)).toEqual(["https://only.example"]);
    expect(t.replicas()[0]).toMatchObject({ host: "only.example", reference: "tinfoil-inference/test", pinnedModel: MODEL, models: [MODEL] });
  });

  it("verifies a model pinned to a project against the complete reference, and fails before the body is sent when the replica doesn't match it", async () => {
    const ref = `tinfoil-inference/test@r2@sha256:${"cd".repeat(32)}`;
    const pins: Pin[] = [];
    // The replicas serve this config; a pin of another revision or digest doesn't match it.
    let served = ref;
    const matching = verifier((document) => {
      if (pins[pins.length - 1]!.project !== served) throw new Error("config revision or digest does not match the pin");
      return keyOf(document);
    }, pins);
    const g = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(new Map([[MODEL, { project: ref }]]), undefined, fixed(matching)),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", project: "tinfoil-inference/test", hosts: ["only.example"] } }),
    });
    const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } });
    expect(res.status).toBe(200);
    expect(pins).toEqual([{ repo: "", project: ref }]);
    expect(t.replicas()[0]).toMatchObject({ host: "only.example", reference: ref, pinnedModel: MODEL, models: [MODEL] });

    served = `tinfoil-inference/test@r3@sha256:${"cd".repeat(32)}`;
    const other = transport({
      policy: await GatewayPolicy.create(new Map([[MODEL, { project: ref }]]), undefined, fixed(matching)),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "", project: "tinfoil-inference/test", hosts: ["only.example"] } }),
    });
    const sent = g.seen.length;
    await expect(other.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } })).rejects.toBeInstanceOf(AttestationError);
    expect(g.seen).toHaveLength(sent);
  });

  it("refuses a model pinned to a project once the catalog offers another project, even with a replica cached, without fetching evidence or sending the body", async () => {
    let project = "tinfoil-inference/test";
    const documents: string[] = [];
    const g = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(new Map([[MODEL, { project: "tinfoil-inference/test" }]]), undefined, fixed(perHost())),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({ [MODEL]: { repo: "", project, hosts: ["only.example"] } }),
      documentFetch: async (input) => {
        documents.push(enclaveOf(input));
        return new Response(enclaveOf(input));
      },
    });
    const send = () => t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } });
    expect((await send()).status).toBe(200);
    expect(documents).toEqual(["only.example"]);
    expect(g.seen).toHaveLength(1);
    project = "tinfoil-inference/other";
    await expect(send()).rejects.toThrow(AttestationError);
    await expect(send()).rejects.toThrow(/expected project "tinfoil-inference\/test", gateway offered "tinfoil-inference\/other"/);
    await expect(t.ensureVerified(MODEL)).rejects.toBeInstanceOf(AttestationError);
    expect(documents).toEqual(["only.example"]);
    expect(g.seen).toHaveLength(1);
  });

  it("verifies a project pin and the unpinned path for the same project independently, each under its own policy", async () => {
    const pinnedPins: Pin[] = [];
    const gatewayPins: Pin[] = [];
    const pinPolicy = { freshnessMaxAgeMs: 1 };
    const g = gateway();
    const t = transport({
      policy: await GatewayPolicy.create(new Map([["pinned", { project: "tinfoil-inference/test", policy: pinPolicy }]]), undefined, async (p) =>
        p === pinPolicy ? verifier((document) => keyOf(document), pinnedPins) : verifier((document) => keyOf(document), gatewayPins)),
      gatewayFetch: g.fetch,
      catalog: () => catalogOf({
        pinned: { repo: "", project: "tinfoil-inference/test", hosts: ["only.example"] },
        [MODEL]: { repo: "", project: "tinfoil-inference/test", hosts: ["only.example"] },
      }),
    });
    await t.ensureVerified("pinned");
    await t.ensureVerified(MODEL);
    expect(pinnedPins).toEqual([{ repo: "", project: "tinfoil-inference/test" }]);
    expect(gatewayPins).toEqual([{ repo: "", project: "tinfoil-inference/test" }]);
    expect(t.replicas().map((r) => [r.host, r.reference, r.pinnedModel])).toEqual([
      ["only.example", "tinfoil-inference/test", "pinned"],
      ["only.example", "tinfoil-inference/test", MODEL],
    ]);
  });

  it("replays once after a replica rotates its key, naming the replica on every attempt", async () => {
    const stale = await (await Identity.generate()).getPublicKeyHex();
    let verifications = 0;
    const rotating = verifier(keyOf("only.example"));
    const flaky = { ...rotating, verifyV3At: (...args: unknown[]) => (verifier(verifications++ === 0 ? stale : keyOf("only.example")).verifyV3At as (...a: unknown[]) => Promise<VerificationReport>)(...args) } as Verifier;
    const g = gateway();
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(flaky)), gatewayFetch: g.fetch, catalog: () => catalogOf({ [MODEL]: { repo: "tinfoilsh/test", hosts: ["only.example"] } }) });
    const res = await t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } });
    expect(res.status).toBe(200);
    expect(verifications).toBe(2);
    expect(g.seen.map((s) => s.enclave)).toEqual(["https://only.example", "https://only.example"]);
  });

  it("forwards a Request's other options with the rebuilt request", async () => {
    const seen: Request[] = [];
    const g = gateway();
    // The sealed request arrives as a Request; its body must stay unread here, so the fields are read off it directly.
    const recording: Fetch = async (input, init) => {
      seen.push(input as Request);
      return g.fetch(input, init);
    };
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: recording });
    const request = new Request("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" }, credentials: "include", redirect: "manual", cache: "no-store", referrerPolicy: "no-referrer" });
    expect((await t.fetch(request)).status).toBe(200);
    const rebuilt = seen[0]!;
    expect([rebuilt.credentials, rebuilt.redirect, rebuilt.cache, rebuilt.referrerPolicy]).toEqual(["include", "manual", "no-store", "no-referrer"]);
    // A keep-alive request can't carry the sealed body stream, so the sealing refuses it rather than dropping the option.
    const keepalive = new Request("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" }, keepalive: true });
    await expect(t.fetch(keepalive)).rejects.toThrow(/keepalive/);
  });

  it("returns the caller's own abort when it gives up during a reroute", async () => {
    const controller = new AbortController();
    const g = gateway((seal) => {
      controller.abort(new Error("gave up mid-reroute"));
      return HOSTS.find((h) => h !== seal);
    });
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: g.fetch });
    const pending = t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" }, signal: controller.signal });
    await expect(pending).rejects.toThrow(/gave up mid-reroute/);
    await expect(pending).rejects.not.toBeInstanceOf(ConfigurationError);
  });

  it("honours a Request's own signal before verifying and while sending", async () => {
    const g = gateway();
    const t = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: g.fetch });
    const aborted = new AbortController();
    aborted.abort(new Error("caller gave up"));
    const request = new Request("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" }, signal: aborted.signal });
    await expect(t.fetch(request)).rejects.toThrow(/caller gave up/);
    expect(g.seen).toEqual([]);
    // The signal reaches the fetch that sends the sealed request, as fetch itself would observe it.
    const late = new AbortController();
    const slow = gateway();
    const observing: Fetch = async (input, init) => {
      late.abort(new Error("too slow"));
      init?.signal?.throwIfAborted();
      return slow.fetch(input, init);
    };
    const u = transport({ policy: await GatewayPolicy.create(PINS, undefined, fixed(perHost())), gatewayFetch: observing });
    const sent = new Request("https://gateway.example/v1/chat/completions", { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" }, signal: late.signal });
    await expect(u.fetch(sent)).rejects.toThrow(/too slow/);
  });

  describe("when the gateway picks replicas", () => {
    /** One request for a replica, as the gateway received it. */
    interface Pick {
      readonly model: string | null;
      readonly authorization: string | null;
      readonly hints: string | null;
      readonly exclude: string | null;
      readonly nonce: string | null;
    }

    /**
     * A transport without a catalog, over a gateway that picks replicas. The
     * gateway answers the nth request for a replica with the nth of
     * `answers`, and every later one with the last, with the replica's label
     * as its document and `entry`, which may depend on the answer's number,
     * as what to verify it against. A replica verifies unless its label, or
     * the project that it is verified against, is in `broken`, for an hour
     * of `now`, and its report carries its label as its code tag. `reroute`
     * makes the gateway answer a sealed request with a 412 that names
     * another replica.
     */
    async function picking(answers: string[], options: { modelPins?: Map<string, ModelPin>; entry?: Record<string, string> | ((answer: number) => Record<string, string>) } = {}) {
      const state = {
        answers,
        picks: [] as Pick[],
        /** The replicas whose attestation was fetched through the relay, by label. */
        relayed: [] as string[],
        /** Every URL that the transport fetched, for attestation or with a request. */
        urls: [] as string[],
        broken: new Set<string>(),
        /** Each document that was verified, by its replica's label, with the pin that it was verified against. */
        verified: [] as { label: string; pin: Pin }[],
        /** The nonce that each of those documents was verified for, in hex. */
        nonces: [] as string[],
        now: Date.now(),
        reroute: (_seal: string): string | undefined => undefined,
        /** What the gateway waits for before it answers a request for a replica. */
        held: Promise.resolve(),
        /** The requests for the model list that the gateway answered itself. */
        listed: [] as Request[],
        /** What the gateway answers a request sealed to `seal` with, instead of forwarding it. */
        refuse: (_seal: string): Response | undefined => undefined,
        /** What the gateway answers a request for a replica with, instead of a replica. */
        decline: (): Response | undefined => undefined,
        /** The SDK name and version that each request to the gateway carried, of any kind. */
        identities: [] as (string | null)[][],
      };
      const identify = (headers: Headers): void => void state.identities.push([headers.get("tinfoil-sdk"), headers.get("tinfoil-sdk-version")]);
      const tagged = {
        checkPinVerifiability: () => {},
        verifyV3At: async (doc: Uint8Array, nonce: Uint8Array, pin: Pin) => {
          const label = new TextDecoder().decode(doc);
          state.verified.push({ label, pin });
          state.nonces.push(Buffer.from(nonce).toString("hex"));
          if (state.broken.has(label) || state.broken.has(pin.project ?? "")) throw new Error(`the document of ${label} fails verification`);
          return verifiedReport({
            cryptoMaterial: [
              { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: "ab".repeat(32) },
              { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: keyOf(label) },
            ],
            tlsPublicKeyFP: "ab".repeat(32),
            hpkePublicKey: keyOf(label),
            codeTag: label,
            freshnessExpiresAt: new Date(state.now + 3_600_000),
          });
        },
      } as unknown as Verifier;
      const g = gateway((seal) => state.reroute(seal));
      const t = new GatewayTransport({
        baseURL: "https://gateway.example/",
        policy: await GatewayPolicy.create(options.modelPins ?? PINS, undefined, fixed(tagged)),
        secret: "test-secret",
        sleep: async () => {},
        clock: () => new Date(state.now),
        ehbp: {
          fetch: async (input, init) => {
            const request = new Request(input, init);
            state.urls.push(request.url);
            identify(request.headers);
            if (request.method === "GET" && new URL(request.url).pathname.endsWith("/models")) {
              state.listed.push(request);
              return new Response(MODEL_LIST, { headers: { "content-type": "application/json", "x-request-id": "from-the-gateway" } });
            }
            return state.refuse(request.headers.get(SEAL_HEADER) ?? "") ?? g.fetch(request);
          },
        },
        documentFetch: async (input, init) => {
          const url = new URL(String(input));
          state.urls.push(url.href);
          identify(new Headers(init?.headers));
          if (url.pathname !== "/replica-attestation") {
            state.relayed.push(enclaveOf(input));
            return new Response(enclaveOf(input));
          }
          const headers = new Headers(init?.headers);
          state.picks.push({ model: headers.get(MODEL_HEADER), authorization: headers.get("authorization"), hints: headers.get(CACHE_HINTS_HEADER), exclude: url.searchParams.get("exclude"), nonce: url.searchParams.get("nonce") });
          const declined = state.decline();
          if (declined !== undefined) return declined;
          const answer = state.picks.length;
          const label = state.answers[Math.min(answer, state.answers.length) - 1]!;
          await state.held;
          const entry = typeof options.entry === "function" ? options.entry(answer) : (options.entry ?? { [REPO_HEADER]: "tinfoilsh/test" });
          return new Response(label, { headers: { [SEAL_HEADER]: label, ...entry } });
        },
      });
      /** Sends a request for the model with the credential and the cache hints, which a caller may set on a request that carries no scope, and returns the label of the replica that answered it. */
      const request = async (authorization: string, hints: string): Promise<string> => {
        const headers = new Headers({ [MODEL_HEADER]: MODEL });
        if (authorization !== "") headers.set("authorization", authorization);
        if (hints !== "") headers.set(CACHE_HINTS_HEADER, hints);
        const res = await t.fetch("https://gateway.example/v1/files", { headers });
        expect(res.status).toBe(200);
        return ((await res.json()) as { host: string }).host;
      };
      const verifications = (label: string): number => state.verified.filter((v) => v.label === label).length;
      return Object.assign(state, { t, g, request, verifications });
    }

    const tagOf = (r: VerificationReport | undefined): string | undefined => (r?.verifiedFacts as { codeTag?: string } | undefined)?.codeTag;
    const MODEL_LIST = '{"object":"list","data":[{"id":"listed-model","object":"model"}]}';

    it("sends a request for the model list to the gateway as it is, and any other request to a replica", async () => {
      const p = await picking([FIRST]);
      for (const target of ["https://gateway.example/v1/models", "https://gateway.example/mount/openai/v1/models?limit=2"]) {
        for (const authorization of ["Bearer one", undefined]) {
          const res = await p.t.fetch(target, { headers: authorization === undefined ? {} : { authorization } });
          // The gateway's response is returned unchanged.
          expect([res.status, res.headers.get("x-request-id"), await res.text()]).toEqual([200, "from-the-gateway", MODEL_LIST]);
          const sent = p.listed[p.listed.length - 1]!;
          expect(sent.url).toBe(target);
          expect(sent.headers.get("authorization")).toBe(authorization ?? null);
          // Nothing is sealed, so no replica is named, and nothing routes the request.
          for (const header of [SEAL_HEADER, MODEL_HEADER, CACHE_HINTS_HEADER, "x-tinfoil-enclave-url", "ehbp-encapsulated-key"]) expect(sent.headers.has(header), header).toBe(false);
        }
      }
      expect(p.listed).toHaveLength(4);
      // The gateway is asked for no replica, and nothing is verified: the list changes nothing in what the client serves.
      expect(p.picks).toEqual([]);
      expect(p.verified).toEqual([]);
      expect(p.t.replicas()).toEqual([]);

      const others: [string, string][] = [
        ["GET", "https://gateway.example/v1/models/some-model"],
        ["GET", "https://gateway.example/v1/modelsets"],
        ["POST", "https://gateway.example/v1/models"],
        ["HEAD", "https://gateway.example/v1/models"],
      ];
      for (const [method, target] of others) {
        const res = await p.t.fetch(target, { method, headers: { [MODEL_HEADER]: MODEL } });
        expect(res.status, `${method} ${target}`).toBe(200);
      }
      expect(p.listed).toHaveLength(4);
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([FIRST, FIRST, FIRST, FIRST]);

      p.t.close();
      await expect(p.t.fetch("https://gateway.example/v1/models")).rejects.toThrow(/client is closed/);
      expect(p.listed).toHaveLength(4);
    });

    it("sends no body unsealed: a GET for the model list that is handed a body is not passed to the gateway", async () => {
      const list = "https://gateway.example/v1/models";
      // What decides is the body that the call hands over, in its init or in a Request.
      const posted = (): Request => new Request(list, { method: "POST", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } });
      expect(listsModels(shapeOf(list))).toBe(true);
      expect(listsModels(shapeOf(list, { method: "GET", body: null }))).toBe(true);
      expect(listsModels(shapeOf(posted(), { method: "GET", body: null }))).toBe(true);
      expect(listsModels(shapeOf(list, { method: "GET", body: '{"model":"test-model"}' }))).toBe(false);
      expect(listsModels(shapeOf(list, { method: "GET", body: "" }))).toBe(false);
      expect(listsModels(shapeOf(posted(), { method: "GET" }))).toBe(false);
      expect(listsModels({ url: new URL(list), method: "GET", headers: new Headers(), hasBody: true })).toBe(false);

      // Such a request is handled as any other with a body on a GET: refused before anything is sent.
      const p = await picking([FIRST]);
      const handed: [string | Request, RequestInit][] = [
        [list, { method: "GET", body: '{"model":"test-model"}', headers: { "content-type": "application/json" } }],
        [posted(), { method: "GET" }],
      ];
      for (const [input, init] of handed) {
        const refused = p.t.fetch(input, init);
        await expect(refused).rejects.toBeInstanceOf(ConfigurationError);
        await expect(refused).rejects.toThrow(/GET method cannot have a body/);
      }
      expect([p.listed, p.urls, p.picks, p.g.seen]).toEqual([[], [], [], []]);
    });

    it("asks the gateway for the replica of a request that it remembers none for, verifies it from the answer's document, and seals to it", async () => {
      const p = await picking([FIRST]);
      const HINTS = `v=1; ${P}; k=51bdb59471bd66de059ebb31078d37a3`;
      expect(await p.request("Bearer one", `${HINTS}; n=100`)).toBe(FIRST);
      // The gateway is asked with what it routes a request by.
      expect(p.picks).toEqual([{ model: MODEL, authorization: "Bearer one", hints: `${HINTS}; n=100`, exclude: null, nonce: expect.stringMatching(/^[0-9a-f]{64}$/) }]);
      // The replica is verified from the document that came with its label, for the nonce that the gateway was asked with, under the policy resolved from what the answer names.
      expect(p.verified).toEqual([{ label: FIRST, pin: { repo: "tinfoilsh/test", project: "" } }]);
      expect(p.nonces).toEqual([p.picks[0]!.nonce]);
      expect(p.relayed).toEqual([]);
      expect(p.g.seen).toEqual([{ seal: FIRST, enclave: `https://${FIRST}`, model: MODEL, hints: `${HINTS}; n=100` }]);

      // A later turn has the same hints and a larger body: it goes to the remembered replica, whatever its credential.
      expect(await p.request("Bearer one", `${HINTS}; n=2000`)).toBe(FIRST);
      expect(await p.request("Bearer two", `${HINTS}; n=3000`)).toBe(FIRST);
      expect(await p.request("", `${HINTS}; n=4000`)).toBe(FIRST);
      expect(p.picks).toHaveLength(1);

      // Other hints are another request to remember a replica for; a replica that already verified is not verified again.
      expect(await p.request("Bearer one", `${HINTS.replace("k=5", "k=6")}; n=100`)).toBe(FIRST);
      expect(await p.request("Bearer one", "")).toBe(FIRST);
      expect(p.picks.slice(1)).toMatchObject([{ model: MODEL, authorization: "Bearer one", hints: `${HINTS.replace("k=5", "k=6")}; n=100` }, { model: MODEL, authorization: "Bearer one", hints: null }]);
      expect(p.verifications(FIRST)).toBe(1);

      // A verification that no request started has no credential and no hints to ask with, and uses the replica remembered for the model alone.
      expect(tagOf(await p.t.ensureVerified(MODEL))).toBe(FIRST);
      expect(await p.request("", "")).toBe(FIRST);
      expect(p.picks).toHaveLength(3);
      expect(new Set(p.picks.map((pick) => pick.nonce)).size).toBe(3);
      const unprompted = await picking([FIRST]);
      await unprompted.t.ensureVerified(MODEL);
      expect(unprompted.picks).toMatchObject([{ model: MODEL, authorization: null, hints: null, exclude: null }]);

      // A label is never resolved or connected to: everything went to the gateway.
      expect(p.urls.length).toBeGreaterThan(0);
      expect([...new Set(p.urls.map((url) => new URL(url).origin))]).toEqual(["https://gateway.example"]);
      expect(p.t.replicas()).toMatchObject([{ host: FIRST, reference: "tinfoilsh/test", pinnedModel: MODEL, models: [MODEL] }]);
    });

    it("names the SDK and its version on every request to the gateway, whatever the caller set", async () => {
      const p = await picking([FIRST]);
      p.reroute = (seal) => (seal === FIRST ? SECOND : undefined);
      const callers = { "tinfoil-sdk": "a caller's own", "tinfoil-sdk-version": "0" };
      await p.t.fetch("https://gateway.example/v1/models", { headers: callers });
      await p.t.fetch("https://gateway.example/v1/files", { headers: { ...callers, [MODEL_HEADER]: MODEL } });
      // The model list, the request for a replica, the sealed request, the relayed attestation of the replica that it was moved to, and the sealed request again.
      expect(p.urls.map((url) => new URL(url).pathname)).toEqual(["/v1/models", "/replica-attestation", "/v1/files", "/.well-known/tinfoil-attestation", "/v1/files"]);
      expect(p.identities).toEqual(Array(5).fill(["tinfoil-js", SDK_VERSION]));
    });

    it("remembers a replica for the hints that the client derives, across the turns of a conversation", async () => {
      const p = await picking([FIRST]);
      const turn = async (messages: string, authorization: string): Promise<void> => {
        const res = await p.t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: `{"model":"${MODEL}","messages":[${messages}]}`, headers: { "content-type": "application/json", authorization } });
        expect(res.status).toBe(200);
      };
      const first = '{"role":"user","content":"hello"}';
      await turn(first, "Bearer one");
      await turn(`${first},{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}`, "Bearer one");
      await turn(`${first},{"role":"assistant","content":"hi"}`, "Bearer two");
      // One request for a replica, with the first turn's hints; the later turns differ from it in the size alone.
      expect(p.picks.map((pick) => pick.hints)).toEqual([`v=1; ${P}; ${HELLO}; n=69`]);
      expect(p.g.seen.map((seen) => seen.hints.replace(/; n=\d+$/, ""))).toEqual(Array(3).fill(`v=1; ${P}; ${HELLO}`));
      expect(new Set(p.g.seen.map((seen) => seen.hints)).size).toBe(3);
      // Another first user message is another conversation.
      await turn('{"role":"user","content":"goodbye"}', "Bearer one");
      expect(p.picks).toHaveLength(2);
    });

    it("remembers a bounded number of requests' replicas, and gives up the one used least recently", async () => {
      const p = await picking([FIRST]);
      const hintsOf = (i: number): string => `v=1; p=${i}; n=1`;
      for (let i = 0; i < MAX_REMEMBERED; i++) await p.request("", hintsOf(i));
      expect(p.picks).toHaveLength(MAX_REMEMBERED);
      // The first is used again, so the second is now the one used least recently.
      await p.request("", hintsOf(0));
      expect(p.picks).toHaveLength(MAX_REMEMBERED);
      // One more than the bound: the second is given up for it, and asks the gateway again when it comes back.
      await p.request("", hintsOf(MAX_REMEMBERED));
      await p.request("", hintsOf(0));
      await p.request("", hintsOf(MAX_REMEMBERED));
      expect(p.picks).toHaveLength(MAX_REMEMBERED + 1);
      await p.request("", hintsOf(1));
      expect(p.picks).toHaveLength(MAX_REMEMBERED + 2);
      expect(p.picks[p.picks.length - 1]!.hints).toBe(hintsOf(1));
      // The replica itself stayed verified throughout.
      expect(p.verifications(FIRST)).toBe(1);
    });

    it("returns the gateway's error answer to a request for a replica as the request's response, and verifies and seals nothing", async () => {
      const p = await picking([FIRST]);
      const chat = (): Promise<Response> => p.t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: `{"model":"${MODEL}"}`, headers: { "content-type": "application/json", authorization: "Bearer one" } });
      const refusals: [number, Record<string, string>, string][] = [
        [404, { "content-type": "application/json" }, '{"error":{"message":"model not found","type":"invalid_request_error"}}'],
        [503, { "content-type": "application/json", "retry-after": "7" }, '{"error":{"message":"no healthy replica","type":"service_unavailable"}}'],
      ];
      for (const [status, headers, body] of refusals) {
        p.decline = () => new Response(body, { status, headers });
        const res = await chat();
        expect([res.status, res.headers.get("content-type"), res.headers.get("retry-after"), await res.text()], String(status)).toEqual([status, "application/json", headers["retry-after"] ?? null, body]);
      }
      // The gateway was asked once for each request, with the request's model and credential, and never again for it.
      expect(p.picks).toMatchObject([{ model: MODEL, authorization: "Bearer one", exclude: null }, { model: MODEL, authorization: "Bearer one", exclude: null }]);
      // Nothing else was fetched: no replica was verified, none was contacted, and nothing was sealed.
      expect(p.urls.map((url) => new URL(url).pathname)).toEqual(["/replica-attestation", "/replica-attestation"]);
      expect([p.verified, p.relayed, p.g.seen, p.t.replicas()]).toEqual([[], [], [], []]);

      // A verification that no request started has no response to return the answer as: it fails, in the category of the answer.
      const unprompted = [() => p.t.ensureVerified(MODEL), () => p.t.reverify(MODEL)];
      p.decline = () => new Response("unknown model", { status: 404 });
      for (const verify of unprompted) {
        const unserved = verify();
        await expect(unserved).rejects.toBeInstanceOf(ConfigurationError);
        await expect(unserved).rejects.toThrow(new RegExp(`model "${MODEL}" is not served by the gateway`));
      }
      p.decline = () => new Response("no healthy replica", { status: 503, headers: { "retry-after": "7" } });
      for (const verify of unprompted) {
        const unavailable = verify();
        await expect(unavailable).rejects.toBeInstanceOf(NetworkError);
        await expect(unavailable).rejects.toThrow(/503/);
      }

      // A redirect is no answer to the request: it is not followed, and not returned.
      p.decline = () => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/replica-attestation" } });
      const redirected = chat();
      await expect(redirected).rejects.toBeInstanceOf(NetworkError);
      await expect(redirected).rejects.toThrow(/redirected/);
      expect(p.urls.every((url) => new URL(url).origin === "https://gateway.example")).toBe(true);

      // Nothing is kept of an error answer: the caller's next request asks again, and is sealed to the replica that the gateway then picks.
      p.decline = () => undefined;
      const asked = p.picks.length;
      expect((await chat()).status).toBe(200);
      expect(p.picks).toHaveLength(asked + 1);
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([FIRST]);
    });

    it("fails with the verification error of a replica, not with the gateway's error answer to the request for another", async () => {
      const calls: [string, (p: Awaited<ReturnType<typeof picking>>) => Promise<unknown>][] = [
        ["a request", (p) => p.t.fetch("https://gateway.example/v1/files", { headers: { [MODEL_HEADER]: MODEL } })],
        ["a verification that no request started", (p) => p.t.ensureVerified(MODEL)],
      ];
      for (const [what, call] of calls) {
        const p = await picking([FIRST]);
        p.broken.add(FIRST);
        p.decline = () => (p.picks.length === 1 ? undefined : new Response("no other replica", { status: 503 }));
        const failed = call(p);
        await expect(failed, what).rejects.toBeInstanceOf(AttestationError);
        await expect(failed, what).rejects.toThrow(new RegExp(`the document of ${FIRST} fails verification`));
        // The replica that failed was left out of the second request, and nothing was sealed to it.
        expect(p.picks.map((pick) => pick.exclude), what).toEqual([null, FIRST]);
        expect(p.g.seen, what).toEqual([]);
      }
    });

    it("refuses a request that names no model before the gateway is asked anything", async () => {
      const p = await picking([FIRST]);
      const post = (body: string): Promise<Response> => p.t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body, headers: { "content-type": "application/json" } });
      const refused: [string, () => Promise<unknown>][] = [
        ["a body that is not JSON", () => post("not JSON")],
        ["a JSON body without a model", () => post('{"messages":[]}')],
        ["a JSON body with a blank model", () => post('{"model":" "}')],
        ["a request without a body", () => p.t.fetch("https://gateway.example/v1/files")],
        ["a verification of no model", () => p.t.ensureVerified("")],
        ["another verification of a blank model", () => p.t.reverify(" ")],
      ];
      for (const [what, call] of refused) {
        const pending = call();
        await expect(pending, what).rejects.toBeInstanceOf(ConfigurationError);
        await expect(pending, what).rejects.toThrow(/names no model/);
      }
      expect([p.urls, p.picks, p.g.seen]).toEqual([[], [], []]);
    });

    it("remembers the replica that the gateway moves a request to in place of the other", async () => {
      const p = await picking([FIRST]);
      p.reroute = (seal) => (seal === FIRST ? SECOND : undefined);
      expect(await p.request("Bearer one", "v=1; p=moved; n=1")).toBe(SECOND);
      // The request is sealed again to the replica that the gateway names, whose document is relayed with its label.
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([FIRST, SECOND]);
      expect(p.relayed).toEqual([SECOND]);
      expect(p.verifications(SECOND)).toBe(1);

      p.reroute = () => undefined;
      // The request's later turns are sealed to the replica that it was moved to, with no request for a replica and no new verification.
      expect(await p.request("Bearer one", "v=1; p=moved; n=2")).toBe(SECOND);
      expect(await p.request("Bearer two", "v=1; p=moved; n=3")).toBe(SECOND);
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([FIRST, SECOND, SECOND, SECOND]);
      expect(p.picks).toHaveLength(1);
      expect(p.verified).toHaveLength(2);
      // Other hints were not moved: the gateway is asked for their replica.
      expect(await p.request("Bearer one", "v=1; p=other; n=1")).toBe(FIRST);
      expect(p.picks).toHaveLength(2);
    });

    it("passes through a 412 that names no other replica, and a 422 that names one, without verifying anything", async () => {
      const answers: [string, number, (seal: string) => Record<string, string>][] = [
        ["a bare 412", 412, () => ({})],
        ["a 412 that names the replica that the request was sealed to", 412, (seal) => ({ [SEAL_HEADER]: seal })],
        ["a 422 that names another replica", 422, () => ({ [SEAL_HEADER]: SECOND })],
      ];
      for (const [what, status, headers] of answers) {
        const p = await picking([FIRST]);
        p.refuse = (seal) => new Response("refused", { status, headers: headers(seal) });
        const res = await p.t.fetch("https://gateway.example/v1/files", { headers: { [MODEL_HEADER]: MODEL } });
        expect([res.status, await res.text()], what).toEqual([status, "refused"]);
        expect(p.verified.map((v) => v.label), what).toEqual([FIRST]);
        expect(p.relayed, what).toEqual([]);
        expect(p.picks, what).toHaveLength(1);
      }
    });

    it("fails a request that the gateway moves to a replica that doesn't verify, and sends nothing to it", async () => {
      const p = await picking([FIRST]);
      p.broken.add(SECOND);
      p.reroute = (seal) => (seal === FIRST ? SECOND : undefined);
      const moved = p.request("Bearer one", "v=1; p=moved; n=1");
      await expect(moved).rejects.toBeInstanceOf(AttestationError);
      await expect(moved).rejects.toThrow(new RegExp(`following gateway route to enclave ${SECOND}`));
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([FIRST]);
      // The replica that failed is not remembered for the request, which keeps the one that it had.
      p.reroute = () => undefined;
      expect(await p.request("Bearer one", "v=1; p=moved; n=1")).toBe(FIRST);
      expect(p.picks).toHaveLength(1);
    });

    it("leaves a replica that fails verification out of the next answer, a bounded number of times", async () => {
      const p = await picking([FIRST, SECOND, THIRD]);
      p.broken.add(FIRST).add(SECOND);
      expect(await p.request("Bearer one", "")).toBe(THIRD);
      expect(p.picks.map((pick) => pick.exclude)).toEqual([null, FIRST, `${FIRST},${SECOND}`]);
      expect(new Set(p.picks.map((pick) => pick.nonce)).size).toBe(3);
      // Nothing is sent to a replica that failed verification.
      expect(p.g.seen.map((seen) => seen.seal)).toEqual([THIRD]);

      const never = await picking([FIRST]);
      never.broken.add(FIRST);
      const failed = never.request("", "");
      await expect(failed).rejects.toBeInstanceOf(AttestationError);
      await expect(failed).rejects.toThrow(new RegExp(`the document of ${FIRST} fails verification`));
      expect(never.picks).toHaveLength(MAX_PICK_ATTEMPTS);
      expect(never.g.seen).toEqual([]);
      expect(never.t.replicas()).toMatchObject([{ host: FIRST, current: undefined, models: [] }]);
    });

    it("forgets a remembered replica that no longer verifies, and asks for another", async () => {
      const p = await picking([FIRST, SECOND]);
      const HINTS = "v=1; p=kept; n=1";
      expect(await p.request("Bearer one", HINTS)).toBe(FIRST);
      p.broken.add(FIRST);
      // A verification that is still valid is not made again.
      expect(await p.request("Bearer one", HINTS)).toBe(FIRST);
      p.now += 2 * 3_600_000;
      // A replica whose verification ran out and fails is given up for a new one.
      expect(await p.request("Bearer one", HINTS)).toBe(SECOND);
      expect(p.relayed).toContain(FIRST);
      expect(p.picks).toHaveLength(2);
      expect(await p.request("Bearer one", HINTS)).toBe(SECOND);
      expect(p.picks).toHaveLength(2);

      // The entry is forgotten also when the gateway then names no replica: the next request asks at once, and tries the old one no more.
      const q = await picking([FIRST]);
      const send = (): Promise<Response> => q.t.fetch("https://gateway.example/v1/files", { headers: { [MODEL_HEADER]: MODEL, [CACHE_HINTS_HEADER]: HINTS } });
      expect((await send()).status).toBe(200);
      q.broken.add(FIRST);
      q.now += 2 * 3_600_000;
      q.decline = () => new Response("no healthy replica", { status: 503 });
      expect((await send()).status).toBe(503);
      const relayed = q.relayed.length;
      expect(relayed).toBeGreaterThan(0);
      expect((await send()).status).toBe(503);
      expect([q.relayed.length, q.picks.length]).toEqual([relayed, 3]);
    });

    it("tries two answers that name one label with different entries once each, under its own entry", async () => {
      // The gateway names another project for the model in its second answer, under the label of the first.
      const p = await picking([FIRST], { modelPins: new Map(), entry: (answer) => ({ [PROJECT_HEADER]: `tinfoil-inference/${answer === 1 ? "one" : "two"}` }) });
      p.broken.add("tinfoil-inference/one");
      expect(await p.request("Bearer one", "")).toBe(FIRST);
      expect(p.picks.map((pick) => pick.exclude)).toEqual([null, FIRST]);
      expect(p.verified.map((v) => [v.label, v.pin.project])).toEqual([[FIRST, "tinfoil-inference/one"], [FIRST, "tinfoil-inference/two"]]);
      expect(p.t.replicas().map((r) => [r.host, r.reference, tagOf(r.current)])).toEqual([[FIRST, "tinfoil-inference/one", undefined], [FIRST, "tinfoil-inference/two", FIRST]]);
      // The replica that verified is the one remembered.
      expect(await p.request("Bearer one", "")).toBe(FIRST);
      expect(p.picks).toHaveLength(2);
    });

    it("keeps a bounded number of replicas, and gives up the one used least recently with what it remembers of it", async () => {
      // One label serves every model here; a replica is a label under a reference for a model.
      const p = await picking([FIRST], { modelPins: new Map(), entry: { [PROJECT_HEADER]: "tinfoil-inference/test" } });
      const model = (i: number): string => `model-${i}`;
      const kept = (): string[] => p.t.replicas().map((r) => r.pinnedModel);
      const asCaller = async (i: number): Promise<void> => {
        const res = await p.t.fetch("https://gateway.example/v1/files", { headers: { [MODEL_HEADER]: model(i), [CACHE_HINTS_HEADER]: "v=1; p=hinted; n=1" } });
        expect(res.status).toBe(200);
      };
      // The second replica is remembered twice: for its model alone, and for a request with hints.
      await p.t.ensureVerified(model(0));
      await p.t.ensureVerified(model(1));
      await asCaller(1);
      for (let i = 2; i < MAX_REPLICAS; i++) await p.t.ensureVerified(model(i));
      expect(kept()).toHaveLength(MAX_REPLICAS);
      // The first replica is used again, so the second is now the one used least recently.
      await p.t.ensureVerified(model(0));
      expect([p.picks.length, p.verified.length]).toEqual([MAX_REPLICAS + 1, MAX_REPLICAS]);

      // One replica more than the bound: the second is given up for it.
      await p.t.ensureVerified(model(MAX_REPLICAS));
      expect(kept()).toHaveLength(MAX_REPLICAS);
      expect([kept().includes(model(0)), kept().includes(model(1)), kept().includes(model(MAX_REPLICAS))]).toEqual([true, false, true]);
      const [picks, verified] = [p.picks.length, p.verified.length];
      // A replica that is kept needs nothing more.
      await p.t.ensureVerified(model(0));
      expect([p.picks.length, p.verified.length]).toEqual([picks, verified]);
      // The one given up is remembered for neither request any more: each asks the gateway again, and it is verified again, once.
      await p.t.ensureVerified(model(1));
      expect([p.picks.length, p.verified.length]).toEqual([picks + 1, verified + 1]);
      await asCaller(1);
      expect([p.picks.length, p.verified.length]).toEqual([picks + 2, verified + 1]);
      expect(kept()).toHaveLength(MAX_REPLICAS);
    });

    it("moves on, on a reverify, from a replica that loses its verification", async () => {
      const p = await picking([FIRST, SECOND]);
      expect(tagOf(await p.t.ensureVerified(MODEL))).toBe(FIRST);
      expect(tagOf(await p.t.reverify(MODEL))).toBe(FIRST);
      expect(p.relayed).toEqual([FIRST]);
      p.broken.add(FIRST);
      // A replica whose verification an attestation failure discards is given up for another.
      expect(tagOf(await p.t.reverify(MODEL))).toBe(SECOND);
      expect(p.picks).toHaveLength(2);
      // With no replica that verifies, the failure is the outcome.
      p.broken.add(SECOND);
      await expect(p.t.reverify(MODEL)).rejects.toBeInstanceOf(AttestationError);
      expect(p.picks.length).toBeLessThanOrEqual(2 + MAX_PICK_ATTEMPTS);
    });

    it("resolves the policy from what the answer names, before it verifies the document or seals anything", async () => {
      const PROJECT = "tinfoil-inference/test";
      const refused: [string, Map<string, ModelPin> | undefined, Record<string, string>, typeof ConfigurationError | typeof AttestationError, RegExp][] = [
        ["an unpinned model that the gateway names only a repository for", new Map(), { [REPO_HEADER]: "tinfoilsh/test" }, ConfigurationError, /is not pinned and has no valid bare tinfoil-inference\/ project/],
        ["an unpinned model that the gateway names nothing for", new Map(), {}, ConfigurationError, /is not pinned/],
        ["an unpinned model that the gateway names a project of another namespace for", new Map(), { [PROJECT_HEADER]: "tinfoilsh/test" }, ConfigurationError, /is not pinned/],
        ["an unpinned model that the gateway names a project revision for", new Map(), { [PROJECT_HEADER]: `${PROJECT}@r1` }, ConfigurationError, /is not pinned/],
        ["a model pinned to a project that the gateway names only a repository for", new Map([[MODEL, { project: PROJECT }]]), { [REPO_HEADER]: "tinfoilsh/test" }, ConfigurationError, /no valid bare tinfoil-inference\/ project/],
        ["a model pinned to a project that the gateway names another project for", new Map([[MODEL, { project: PROJECT }]]), { [PROJECT_HEADER]: "tinfoil-inference/other" }, AttestationError, /expected project "tinfoil-inference\/test", gateway offered "tinfoil-inference\/other"/],
        ["a model pinned to a repository that the gateway names another repository for", new Map([[MODEL, { repo: "tinfoilsh/test" }]]), { [REPO_HEADER]: "tinfoilsh/other" }, AttestationError, /expected repository "tinfoilsh\/test", gateway offered "tinfoilsh\/other"/],
      ];
      for (const [what, modelPins, entry, category, message] of refused) {
        const p = await picking([FIRST], { modelPins, entry });
        const sent = p.t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json" } });
        await expect(sent, what).rejects.toBeInstanceOf(category);
        await expect(sent, what).rejects.toThrow(message);
        await expect(p.t.ensureVerified(MODEL), what).rejects.toBeInstanceOf(category);
        expect(p.picks, what).toHaveLength(2);
        expect(p.verified, what).toEqual([]);
        expect(p.g.seen, what).toEqual([]);
        expect(p.t.replicas(), what).toEqual([]);
      }

      const DIGEST = `sha256:${"cd".repeat(32)}`;
      const served: [string, Map<string, ModelPin> | undefined, Record<string, string>, Pin][] = [
        ["an unpinned model, against the project that the gateway names alone", new Map(), { [PROJECT_HEADER]: PROJECT, [REPO_HEADER]: "tinfoilsh/test" }, { repo: "", project: PROJECT }],
        ["a model pinned to a project, against the complete pinned reference", new Map([[MODEL, { project: `${PROJECT}@r2@${DIGEST}` }]]), { [PROJECT_HEADER]: PROJECT }, { repo: "", project: `${PROJECT}@r2@${DIGEST}` }],
        ["a model pinned to a repository, against the pin and not the project that the gateway also names", new Map([[MODEL, { repo: "tinfoilsh/test@v1" }]]), { [PROJECT_HEADER]: PROJECT, [REPO_HEADER]: "tinfoilsh/test" }, { repo: "tinfoilsh/test@v1", project: "" }],
      ];
      for (const [what, modelPins, entry, pin] of served) {
        const p = await picking([FIRST], { modelPins, entry });
        const res = await p.t.fetch("https://gateway.example/v1/chat/completions", { method: "POST", body: SPEC_BODY, headers: { "content-type": "application/json", authorization: SPEC_AUTHORIZATION } });
        expect(res.status, what).toBe(200);
        expect(await res.json(), what).toMatchObject({ host: FIRST, sealed: true });
        expect(p.verified, what).toEqual([{ label: FIRST, pin }]);
        expect(p.picks, what).toEqual([{ model: MODEL, authorization: SPEC_AUTHORIZATION, hints: SPEC_HINTS, exclude: null, nonce: expect.stringMatching(/^[0-9a-f]{64}$/) }]);
      }
    });

    it("stops asking the gateway once it is closed", async () => {
      const p = await picking([FIRST]);
      let release = (): void => {};
      p.held = new Promise<void>((resolve) => (release = resolve));
      const closing = p.request("", "");
      for (let i = 0; i < 50 && p.picks.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 0));
      expect(p.picks).toHaveLength(1);
      // The answer arrives after the close: its replica is not verified, and the gateway is not asked for another.
      p.t.close();
      release();
      await expect(closing).rejects.toThrow(/client is closed/);
      await expect(p.t.ensureVerified(MODEL)).rejects.toThrow(/client is closed/);
      expect(p.picks).toHaveLength(1);
      expect(p.verified).toEqual([]);
      expect(p.g.seen).toEqual([]);
    });
  });
});
