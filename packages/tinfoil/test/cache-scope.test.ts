/**
 * Runs the shared cache-scope vectors of the tinfoil-conformance suite
 * through the request shaping of the router and the gateway clients: the
 * layer that sets a request's cache scope, and a gateway request's cache
 * hints, before the body is sealed or sent over a pinned connection.
 *
 * Point TINFOIL_CONFORMANCE_FIXTURES at the suite's vectors/v3 directory;
 * the vectors are skipped when it is unset or holds no cache-scope vectors.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { withCacheSecret } from "../src/internal/cachesecret.js";
import { CACHE_HINTS_HEADER } from "../src/internal/gateway/cache-hints.js";
import { prepare } from "../src/internal/gateway/prepare.js";
import { shapeOf } from "../src/internal/transport/transport.js";

interface Fixture {
  readonly stage: string;
  readonly input: { readonly route: "router" | "gateway"; readonly user_cache_secret: string; readonly request_path: string; readonly request_body_b64: string };
  readonly expected: { readonly accepted: boolean; readonly user_cache_secret?: string; readonly cache_salt?: string; readonly cache_hints?: string };
}

const STAGE = "client-scope-cache";
const vectors = process.env.TINFOIL_CONFORMANCE_FIXTURES;
const dir = vectors === undefined || vectors === "" ? undefined : join(vectors, "cache-scope");
const files = dir !== undefined && existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".json")).sort() : [];

/** What the client of the vector's route sends for its request: the body, and the cache hints when it sets them. */
async function shaped(input: Fixture["input"]): Promise<{ body: string; hints: string | null }> {
  const url = `https://client.example${input.request_path}`;
  const body = new Uint8Array(Buffer.from(input.request_body_b64, "base64"));
  const headers = new Headers({ "content-type": "application/json" });
  if (input.route === "gateway") {
    const out = await prepare(shapeOf(url, { method: "POST", body, headers }), headers, body, input.user_cache_secret);
    return { body: typeof out.body === "string" ? out.body : new TextDecoder().decode(out.body as Uint8Array), hints: out.headers.get(CACHE_HINTS_HEADER) };
  }
  let sent: { body: string; hints: string | null } | undefined;
  const send = withCacheSecret(async (to, init) => {
    const request = new Request(to, init);
    sent = { body: await request.text(), hints: request.headers.get(CACHE_HINTS_HEADER) };
    return new Response(null);
  }, input.user_cache_secret);
  await send(url, { method: "POST", body, headers });
  return sent!;
}

describe.skipIf(files.length === 0)("the shared cache scope vectors", () => {
  it.for(files)("%s", async (file) => {
    const { stage, input, expected } = JSON.parse(readFileSync(join(dir!, file), "utf8")) as Fixture;
    expect([stage, expected.accepted]).toEqual([STAGE, true]);
    const given = Buffer.from(input.request_body_b64, "base64").toString("utf8");
    const sent = await shaped(input);
    expect(sent.hints).toBe(expected.cache_hints ?? null);
    if (expected.user_cache_secret === undefined && expected.cache_salt === undefined) {
      // A request that carries no scope is sent as it is.
      expect(sent.body).toBe(given);
      return;
    }
    // The two members, and every other member of the body with its value.
    expect(JSON.parse(sent.body)).toEqual({ ...(JSON.parse(given) as object), user_cache_secret: expected.user_cache_secret, cache_salt: expected.cache_salt });
    expect(sent.body).not.toContain(input.user_cache_secret);
  });
});
