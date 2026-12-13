/**
 * The enclave, router and gateway clients against live services: a verified
 * client, a chat completion, and a streamed completion whose chunks arrive
 * before the final one. The catalog and verification tests need only the
 * integration lane; completions need a Tinfoil API key too. The requests and
 * their checks are the live helpers shared with the browser and Bun lanes.
 * Each client is closed at the end of its test, so a test leaves no pooled
 * connections behind.
 */
import { describe, expect, it } from "vitest";
import { EnclaveHTTPClient } from "../src/enclave-client.js";
import { DEFAULT_GATEWAY_URL, fetchCatalog, GatewayHTTPClient } from "../src/gateway-client.js";
import { createClient } from "../src/openai-client.js";
import { RouterHTTPClient } from "../src/router-client.js";
import { NetworkError } from "../src/errors.js";
import { routerAttestationRelay } from "../src/fetchers.js";
import { DEFAULT_ROUTER_BASE_URL } from "../src/internal/router.js";
import type { Catalog, ModelPin, Transport } from "../src/options.js";
import { completeChat, LIVE_HOST as HOST, LIVE_PIN as PIN, liveChatModels, recordingDirectAttestation, SHA256_HEX, streamChat } from "./helpers/live.js";
import { openAIOver } from "./helpers/openai.js";
import { lastFacts } from "./helpers/report.js";

const RUN_INTEGRATION = process.env.RUN_TINFOIL_INTEGRATION === "true";
const GATEWAY_HOST = new URL(DEFAULT_GATEWAY_URL).host;
const apiKey = process.env.TINFOIL_API_KEY ?? "";

describe.each<Transport["kind"]>(["tls", "ehbp"])("EnclaveHTTPClient against %s on a live enclave", (transportMode) => {
  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "verifies, completes a chat, and streams a completion chunk by chunk",
    async () => {
      await using http = await EnclaveHTTPClient.create(HOST, PIN, { transport: { kind: transportMode } });
      expect(http.enclave).toBe(HOST);
      expect(lastFacts(http)?.tlsPublicKeyFP).toMatch(SHA256_HEX);

      await using ai = await openAIOver(EnclaveHTTPClient.create(HOST, PIN, { transport: { kind: transportMode } }), { apiKey });
      expect(ai.baseURL).toBe(`https://${HOST}/v1/`);
      await completeChat(ai);
      await streamChat(ai);
    },
    180_000,
  );
});

describe("router discovery on Tinfoil's live router endpoint", () => {
  it.skipIf(!RUN_INTEGRATION)(
    "fetches a candidate router together with its document, and chooses it without fetching that document again",
    async () => {
      const fetched: string[] = [];
      await using router = await RouterHTTPClient.create({ fetchAttestation: recordingDirectAttestation(fetched) });
      expect(fetched).toEqual([]);
      expect(router.currentVerification()?.metadata.host).toBe(router.enclave);
      expect(lastFacts(router)?.tlsPublicKeyFP).toMatch(SHA256_HEX);
      await router.reverify();
      expect(fetched).toEqual([router.enclave]);
    },
    180_000,
  );

  it.skipIf(!RUN_INTEGRATION)(
    "serves a router's host and document to the relay helper, and excludes a host that it was asked to",
    async () => {
      const relay = routerAttestationRelay(DEFAULT_ROUTER_BASE_URL);
      const nonce = crypto.getRandomValues(new Uint8Array(32));
      const first = await relay(nonce, [], { signal: AbortSignal.timeout(30_000) });
      expect(first.host).not.toBe("");
      expect(first.document.length).toBeGreaterThan(0);
      // Either another router, or none left, which is a network error.
      const again = await relay(crypto.getRandomValues(new Uint8Array(32)), [first.host], { signal: AbortSignal.timeout(30_000) }).then(
        (fetched) => fetched.host.toLowerCase(),
        (err: unknown) => (err instanceof NetworkError ? undefined : Promise.reject(err)),
      );
      expect(again).not.toBe(first.host.toLowerCase());
    },
    60_000,
  );
});

describe.each<Transport["kind"]>(["tls", "ehbp"])("OpenAIClient<RouterHTTPClient> against %s on the live router", (transportMode) => {
  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "discovers and verifies a router and completes a chat through it",
    async () => {
      await using ai = await openAIOver(RouterHTTPClient.create({ transport: { kind: transportMode } }), { apiKey });
      const router = ai.httpClient;
      expect(lastFacts(router)?.tlsPublicKeyFP).toMatch(SHA256_HEX);
      expect(ai.baseURL).toBe(`https://${router.enclave}/v1/`);
      await completeChat(ai);
    },
    180_000,
  );
});

describe("createClient on the live router", () => {
  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "completes a chat through the recommended route",
    async () => {
      await using ai = await createClient({ apiKey });
      await completeChat(ai);
    },
    180_000,
  );
});

/** Pins every model that `catalog` lists without a project to the repository that it names. */
const pinsOf = (catalog: Catalog): Map<string, ModelPin> => new Map([...catalog].filter(([, entry]) => !entry.project).map(([model, entry]) => [model, { repo: entry.repo }]));

// The clients select replicas from a catalog fetched once, which the gateway serves for clients that select replicas themselves.
describe("GatewayHTTPClient on the live gateway", () => {
  it.skipIf(!RUN_INTEGRATION)(
    "reads the catalog and verifies a replica of a listed model through the gateway",
    async ({ skip }) => {
      const catalog = await fetchCatalog(GATEWAY_HOST);
      const [model] = [...catalog.keys()].sort();
      if (model === undefined) return skip("the gateway's catalog lists no model");
      await using http = await GatewayHTTPClient.create({ modelPins: pinsOf(catalog), catalog: () => catalog });
      const verification = await http.ensureVerified(model);
      expect(verification.verifiedFacts?.hpkePublicKey).toMatch(SHA256_HEX);
      const entry = catalog.get(model)!;
      // A replica that failed before the one that verified has an entry too, under the same reference.
      expect([...new Set(http.replicas().map((r) => r.reference))]).toEqual([entry.project || entry.repo]);
    },
    180_000,
  );

  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "completes a chat through the gateway",
    async ({ skip }) => {
      const catalog = await fetchCatalog(GATEWAY_HOST);
      await using ai = await openAIOver(GatewayHTTPClient.create({ modelPins: pinsOf(catalog), catalog: () => catalog }), { apiKey });
      // The catalog doesn't say what a model serves; the router's list does.
      await using router = await createClient({ apiKey });
      const chat = new Set(await liveChatModels(router));
      const model = [...catalog.keys()].sort().find((listed) => chat.has(listed));
      if (model === undefined) return skip("the gateway's catalog lists no chat model");
      await completeChat(ai, model);
      expect(ai.httpClient.replicas().length).toBeGreaterThan(0);
    },
    180_000,
  );
});
