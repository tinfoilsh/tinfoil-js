/**
 * The browser build against the live router, in Chromium: a router client
 * discovers a router from Tinfoil's router endpoint across origins, reading
 * the router's host from the exposed response header; the recommended
 * client discovers and verifies a router over EHBP, the only transport a
 * page has, with a bearer token as its credential, then completes a chat and
 * streams a completion chunk by chunk through sealed bodies. Needs the
 * integration lane, and a Tinfoil API key for the completions, both
 * compiled into the bundle by the lane's config.
 */
import { describe, expect, it } from "vitest";
import { RouterHTTPClient, routerAttestationRelay } from "../src/index.browser.js";
import { DEFAULT_ROUTER_BASE_URL } from "../src/internal/router.js";
import { createClient, OpenAIClient } from "../src/openai.js";
import { completeChat, recordingDirectAttestation, SHA256_HEX, streamChat } from "./helpers/live.js";
import { lastFacts } from "./helpers/report.js";

const RUN_INTEGRATION = process.env.RUN_TINFOIL_INTEGRATION === "true";
const bearerToken = process.env.TINFOIL_API_KEY ?? "";

describe("the browser build on the live router", () => {
  it.skipIf(!RUN_INTEGRATION)("reads the router's host from Tinfoil's router endpoint across origins", async () => {
    const fetched = await routerAttestationRelay(DEFAULT_ROUTER_BASE_URL)(crypto.getRandomValues(new Uint8Array(32)), [], { signal: AbortSignal.timeout(30_000) });
    expect(fetched.host).not.toBe("");
    expect(fetched.document.length).toBeGreaterThan(0);
  });

  it.skipIf(!RUN_INTEGRATION)("discovers a router together with its document, without fetching that document again", async () => {
    const attested: string[] = [];
    const router = await RouterHTTPClient.create({ fetchAttestation: recordingDirectAttestation(attested) });
    expect(attested).toEqual([]);
    expect(router.currentVerification()?.metadata.host).toBe(router.enclave);
    expect(lastFacts(router)?.hpkePublicKey).toMatch(SHA256_HEX);
    await router.close();
  });

  it.skipIf(!RUN_INTEGRATION || bearerToken === "")("verifies the router over EHBP with a bearer token, completes a chat and streams a completion", async () => {
    const ai = await createClient({ bearerToken });
    expect(ai).toBeInstanceOf(OpenAIClient);
    const router = ai.httpClient;
    expect(router).toBeInstanceOf(RouterHTTPClient);
    expect(lastFacts(router)?.hpkePublicKey).toMatch(SHA256_HEX);
    expect(ai.baseURL).toBe(`https://${router.enclave}/v1/`);

    const completed = await completeChat(ai);
    expect(completed.finishReason).toBeTruthy();
    const streamed = await streamChat(ai);
    expect(streamed.deltas).toBeGreaterThan(1);
  });
});
