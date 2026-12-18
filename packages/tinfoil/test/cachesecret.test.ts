/**
 * The cache secret: the two values derived from it spliced into request
 * bodies with every other byte preserved, the bodies and requests left
 * untouched, and resolution from the option, then a secret generated once
 * per process, with no environment variable or file read.
 */
import { hkdfSync } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pathEligible, resetProcessUserCacheSecretForTests, resolveUserCacheSecret, scopeCache, withCacheSecret } from "../src/internal/cachesecret.js";
import type { Fetch } from "../src/options.js";
import { shapeOf } from "../src/internal/transport/transport.js";
import { SENT_FOR_CALLER_SECRET, SENT_FOR_TEST_SECRET, sentFor } from "./helpers/cache-scope.js";

const SECRET = "test-secret";
const SENT = SENT_FOR_TEST_SECRET;
const FIELDS = `"user_cache_secret":"${SENT.user_cache_secret}","cache_salt":"${SENT.cache_salt}"`;
/** The body that is sent for `raw` under the client-level secret, or null when `raw` is forwarded as it is. */
const scoped = async (raw: string, secret = SECRET): Promise<string | null> => (await scopeCache(raw, secret))?.text ?? null;

describe("scopeCache", () => {
  it("derives the secret and the salt from the root secret alone, with no salt of its own", async () => {
    for (const root of [SECRET, "caller-secret", "s\u00e9cret \u{1f600}"]) {
      const sent = JSON.parse((await scoped("{}", root))!) as Record<string, string>;
      // Recomputed with Node's own primitive.
      expect(sent, root).toEqual({
        user_cache_secret: Buffer.from(hkdfSync("sha256", root, "", "tinfoil/client-cache-secret/v1", 32)).toString("base64url"),
        cache_salt: Buffer.from(hkdfSync("sha256", root, "", "tinfoil/client-cache-salt/v2", 32)).toString("base64url"),
      });
      expect(sent, root).toEqual(await sentFor(root));
    }
    expect(JSON.parse((await scoped("{}"))!)).toEqual(SENT);
    expect(JSON.parse((await scoped("{}", "caller-secret"))!)).toEqual(SENT_FOR_CALLER_SECRET);
  });

  it("adds both members and preserves every other byte, including integers beyond double precision and nested objects", async () => {
    const raw = '{"seed": 9223372036854775807, "nested": {"a": [1, 2.50, {"b": "}\\""}], "user_cache_secret": 1, "cache_salt": 2}, "e": 1e400}';
    const injected = await scoped(raw);
    expect(injected).toBe(`${raw.slice(0, -1)},${FIELDS}}`);
    expect(injected).toContain("9223372036854775807");
    expect((await scopeCache(raw, SECRET))!.root).toBe(SECRET);
  });

  it("injects into empty objects and keeps surrounding whitespace", async () => {
    expect(await scoped("{}")).toBe(`{${FIELDS}}`);
    expect(await scoped(" { }\n")).toBe(` { ${FIELDS}}\n`);
    expect(await scoped('{"a":1}\n')).toBe(`{"a":1,${FIELDS}}\n`);
  });

  it("replaces a caller's value for either member where it stands, whatever it is", async () => {
    const secret = `"${SENT.user_cache_secret}"`;
    const salt = `"${SENT.cache_salt}"`;
    expect(await scoped('{"user_cache_secret": "", "a": 1}')).toBe(`{"user_cache_secret": ${secret}, "a": 1,"cache_salt":${salt}}`);
    expect(await scoped('{"cache_salt": "stale", "a": 1}')).toBe(`{"cache_salt": ${salt}, "a": 1,"user_cache_secret":${secret}}`);
    expect(await scoped('{"cache_salt":{"a":[1]},"a":1,"user_cache_secret":"" }')).toBe(`{"cache_salt":${salt},"a":1,"user_cache_secret":${secret} }`);
    expect(await scoped('{"user\\u005fcache_secret":"","cache\\u005fsalt":1}')).toBe(`{"user\\u005fcache_secret":${secret},"cache\\u005fsalt":${salt}}`);
    // A secret that is not a string is no root secret, and is replaced like any other value.
    for (const own of ["null", "0", "{}", '["mine"]', "true"]) {
      expect(await scoped(`{"user_cache_secret":${own},"a":1}`), own).toBe(`{"user_cache_secret":${secret},"a":1,"cache_salt":${salt}}`);
    }
  });

  it("takes a body's own non-empty secret as the root secret, and sends what is derived from it in its place", async () => {
    const raw = '{"model":"m","user_cache_secret":"caller-secret","cache_salt":"stale"}';
    const own = await scopeCache(raw, SECRET);
    expect(own!.root).toBe("caller-secret");
    expect(own!.text).toBe(`{"model":"m","user_cache_secret":"${SENT_FOR_CALLER_SECRET.user_cache_secret}","cache_salt":"${SENT_FOR_CALLER_SECRET.cache_salt}"}`);
    // A body's own secret scopes it also where the client has none.
    expect(await scoped(raw, "")).toBe(own!.text);
  });

  it("forwards the original for a body that repeats either member, or that has no root secret", async () => {
    for (const raw of ['{"user_cache_secret":"","user_cache_secret":""}', '{"user_cache_secret":"a","user\\u005fcache_secret":"b"}', '{"cache_salt":"a","cache_salt":"b"}']) {
      expect(await scoped(raw), raw).toBeNull();
    }
    for (const raw of ["{}", '{"user_cache_secret":""}', '{"user_cache_secret":7}']) expect(await scoped(raw, ""), raw).toBeNull();
  });

  it("forwards the original for a body that is not one JSON object", async () => {
    for (const raw of ["", "not json", "[]", '"s"', "1", "null", "{", '{"a":1}}', '{"a":1} {}', '{"a":1,}', "\ufeff{}"]) {
      expect(await scoped(raw), JSON.stringify(raw)).toBeNull();
    }
  });
});

describe("withCacheSecret", () => {
  const captured: { url: string; body: string | undefined; headers: Headers }[] = [];
  const next: Fetch = async (input, init) => {
    const request = new Request(input, init);
    captured.push({ url: request.url, body: request.body === null ? undefined : await request.text(), headers: request.headers });
    return new Response("ok");
  };
  const send = withCacheSecret(next, SECRET);
  const last = () => captured[captured.length - 1]!;

  it("matches the eligible endpoints by method, body, and path suffix", () => {
    const eligible = (url: string, init?: RequestInit) => pathEligible(shapeOf(url, init));
    expect(eligible("https://e.example/v1/chat/completions", { method: "POST", body: "{}" })).toBe(true);
    expect(eligible("https://e.example/proxy/completions", { method: "POST", body: "{}" })).toBe(true);
    expect(eligible("https://e.example/responses", { method: "POST", body: "{}" })).toBe(true);
    expect(eligible("https://e.example/v1/embeddings", { method: "POST", body: "{}" })).toBe(false);
    expect(eligible("https://e.example/v1/chat/completions", { method: "GET" })).toBe(false);
    expect(eligible("https://e.example/v1/chat/completions", { method: "POST" })).toBe(false);
  });

  it("returns the next fetch for an empty secret", () => {
    expect(withCacheSecret(next, "")).toBe(next);
  });

  it("injects into string, byte, blob, stream, and Request bodies and drops a stale content length", async () => {
    const body = '{"seed":9223372036854775807}';
    const want = `{"seed":9223372036854775807,${FIELDS}}`;
    const url = "https://e.example/v1/chat/completions";
    await send(url, { method: "POST", body, headers: { "content-length": String(body.length), "content-type": "application/json" } });
    expect(last().body).toBe(want);
    expect(last().headers.get("content-length")).toBeNull();
    expect(last().headers.get("content-type")).toBe("application/json");
    await send(url, { method: "POST", body: new TextEncoder().encode(body) });
    expect(last().body).toBe(want);
    expect(last().headers.get("content-type")).toBeNull();
    await send(url, { method: "POST", body: new Blob([body], { type: "application/json" }) });
    expect(last().body).toBe(want);
    expect(last().headers.get("content-type")).toBe("application/json");
    await send(url, { method: "POST", body: new Response(body).body, duplex: "half" } as RequestInit);
    expect(last().body).toBe(want);
    const request = new Request(url, { method: "POST", body, headers: { authorization: "Bearer k" } });
    await send(request);
    expect(last().body).toBe(want);
    expect(last().headers.get("authorization")).toBe("Bearer k");
    expect(request.bodyUsed).toBe(false);
  });

  it("forwards ineligible requests and bodies it can't inject into untouched", async () => {
    await send("https://e.example/v1/embeddings", { method: "POST", body: "{}" });
    expect(last().body).toBe("{}");
    await send("https://e.example/v1/chat/completions", { method: "POST", body: "not json" });
    expect(last().body).toBe("not json");
    const bytes = new Uint8Array([0x7b, 0xff, 0x7d]);
    await send("https://e.example/v1/chat/completions", { method: "POST", body: bytes });
    expect(last().body).toBe(new TextDecoder().decode(bytes));
    await send("https://e.example/v1/chat/completions", { method: "POST", body: new Response("[1]").body, duplex: "half" } as RequestInit);
    expect(last().body).toBe("[1]");
    const form = new URLSearchParams({ a: "b" });
    await send("https://e.example/v1/chat/completions", { method: "POST", body: form });
    expect(last().body).toBe("a=b");
    expect(last().headers.get("content-type")).toMatch(/x-www-form-urlencoded/);
  });

  it("scopes a body that carries the caller's own secret under that secret, which is not sent", async () => {
    await send("https://e.example/v1/responses", { method: "POST", body: '{"user_cache_secret":"caller-secret"}' });
    expect(JSON.parse(last().body!)).toEqual(SENT_FOR_CALLER_SECRET);
    expect(last().body).not.toContain("caller-secret");
  });

  it("stops reading a stream body when the request is aborted and rejects with the reason", async () => {
    const url = "https://e.example/v1/chat/completions";
    const stalled = (onCancel: (reason: unknown) => void) =>
      new ReadableStream<Uint8Array>({
        start: (c) => c.enqueue(new TextEncoder().encode('{"seed":')),
        cancel: onCancel,
      });
    const sent = captured.length;
    const controller = new AbortController();
    let cancelled: unknown;
    const pending = send(url, { method: "POST", body: stalled((reason) => (cancelled = reason)), signal: controller.signal, duplex: "half" } as RequestInit);
    await new Promise((resolve) => setTimeout(resolve, 10));
    const reason = new Error("upload abandoned");
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
    expect(cancelled).toBe(reason);
    // A Request's own signal stops the read of its body too.
    const gone = new AbortController();
    const request = new Request(url, { method: "POST", body: stalled(() => {}), signal: gone.signal, duplex: "half" } as RequestInit);
    const waiting = send(request);
    await new Promise((resolve) => setTimeout(resolve, 10));
    gone.abort(new Error("gone"));
    await expect(waiting).rejects.toThrow(/gone/);
    expect(captured).toHaveLength(sent);
    // An init whose signal is null leaves the request without one, as fetch has it, however the Request's own stands.
    const stale = new AbortController();
    stale.abort(new Error("stale"));
    const detached = new Request(url, { method: "POST", body: '{"seed":1}', signal: stale.signal });
    await send(detached, { method: "POST", signal: null });
    expect(last().body).toBe(`{"seed":1,${FIELDS}}`);
  });
});

describe("resolveUserCacheSecret", () => {
  let home: string;
  // The home directory is redirected under both names, so the tests never touch the real one.
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, secret: process.env.TINFOIL_USER_CACHE_SECRET };

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), "tinfoil-secret-"));
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    resetProcessUserCacheSecretForTests();
  });

  afterEach(() => {
    for (const name of ["HOME", "USERPROFILE"] as const) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
    if (saved.secret === undefined) delete process.env.TINFOIL_USER_CACHE_SECRET;
    else process.env.TINFOIL_USER_CACHE_SECRET = saved.secret;
    rmSync(home, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it("prefers a non-empty option, then one generated secret for the process, synchronously", () => {
    expect(resolveUserCacheSecret("from-option")).toBe("from-option");
    const generated = resolveUserCacheSecret("");
    expect(generated).toMatch(/^[0-9a-f]{64}$/);
    expect(resolveUserCacheSecret(undefined)).toBe(generated);
    expect(resolveUserCacheSecret("from-option")).toBe("from-option");
  });

  it("reads neither the environment variable nor a secret file under the home directory, and warns about neither", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    process.env.TINFOIL_USER_CACHE_SECRET = "from-env";
    mkdirSync(join(home, ".tinfoil"), { mode: 0o700 });
    writeFileSync(join(home, ".tinfoil", "user_cache_secret"), "from-file", { mode: 0o600 });
    const secret = resolveUserCacheSecret(undefined);
    expect(secret).toMatch(/^[0-9a-f]{64}$/);
    expect(secret).not.toBe("from-env");
    expect(secret).not.toBe("from-file");
    // The file that was there is left as it was, and nothing else is written.
    expect(readFileSync(join(home, ".tinfoil", "user_cache_secret"), "utf8")).toBe("from-file");
    expect(readdirSync(join(home, ".tinfoil"))).toEqual(["user_cache_secret"]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("throws the random source's error unchanged, records nothing, and generates again on the next call", () => {
    const failure = new Error("no secure randomness");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(crypto, "getRandomValues").mockImplementationOnce(() => {
      throw failure;
    });
    let thrown: unknown;
    try {
      resolveUserCacheSecret(undefined);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBe(failure);
    // An explicit option needs no generation, so it still resolves.
    expect(resolveUserCacheSecret("from-option")).toBe("from-option");
    const generated = resolveUserCacheSecret(undefined);
    expect(generated).toMatch(/^[0-9a-f]{64}$/);
    expect(resolveUserCacheSecret(undefined)).toBe(generated);
    expect(warn).not.toHaveBeenCalled();
  });

  it("creates nothing under the home directory", () => {
    resolveUserCacheSecret(undefined);
    expect(existsSync(join(home, ".tinfoil"))).toBe(false);
    expect(readdirSync(home)).toEqual([]);
  });
});
