/**
 * The AI SDK provider in a browser against the live router, in Chromium:
 * created with a bearer token, it verifies the router over EHBP and
 * generates text through sealed bodies. The live model reasons before it
 * answers, so the assertion is on the finish reason and on the text only
 * when the model finished its answer. Needs the integration lane and a
 * Tinfoil API key, both compiled into the bundle by the lane's config.
 */
import { generateText } from "ai";
import { describe, expect, it } from "vitest";
import { createTinfoil } from "../src/ai-sdk.js";
import { OpenAIClient } from "../src/openai.js";
import { liveChatModel, SHA256_HEX, TERMINAL_FINISH_REASONS } from "./helpers/live.js";
import { lastFacts } from "./helpers/report.js";

const RUN_INTEGRATION = process.env.RUN_TINFOIL_INTEGRATION === "true";
const bearerToken = process.env.TINFOIL_API_KEY ?? "";

describe("createTinfoil in a browser on the live router", () => {
  it.skipIf(!RUN_INTEGRATION || bearerToken === "")("verifies the router with a bearer token and generates text", async () => {
    const tinfoil = await createTinfoil({ bearerToken });
    expect(lastFacts(tinfoil.httpClient)?.hpkePublicKey).toMatch(SHA256_HEX);
    const model = await liveChatModel(new OpenAIClient(tinfoil.httpClient, { bearerToken }));

    const generated = await generateText({ model: tinfoil(model), prompt: "Say the single word: pong", maxOutputTokens: 512 });
    expect(TERMINAL_FINISH_REASONS).toContain(generated.finishReason);
    if (generated.finishReason === "stop") expect(generated.text.length).toBeGreaterThan(0);
  });
});
