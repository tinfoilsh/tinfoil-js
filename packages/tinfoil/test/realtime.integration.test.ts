/**
 * Realtime sessions against the live enclave: a pinned WebSocket to the
 * realtime endpoint opens, and a realtime session started through the
 * OpenAI client receives a server event. Needs the integration lane and a
 * Tinfoil API key.
 */
import { describe, expect, it } from "vitest";
import { EnclaveHTTPClient } from "../src/enclave-client.js";
import { OpenAIClient } from "../src/openai-client.js";
import type { PinnedWebSocket } from "../src/options.js";
import { createRealtimeWebSocket } from "../src/realtime.js";
import { createWebSocket } from "../src/websocket.js";
import { LIVE_HOST as HOST, LIVE_PIN as PIN, liveRealtimeModel, REALTIME_ENDPOINT } from "./helpers/live.js";
import { openAIOver } from "./helpers/openai.js";

const RUN_INTEGRATION = process.env.RUN_TINFOIL_INTEGRATION === "true";
const NO_REALTIME_MODEL = "the router lists no realtime model";
const apiKey = process.env.TINFOIL_API_KEY ?? "";

function opened(socket: PinnedWebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for open")), 30_000);
    socket.addEventListener("open", () => {
      clearTimeout(timer);
      resolve();
    }, { once: true });
    socket.addEventListener("error", (event) => {
      clearTimeout(timer);
      reject(event.error ?? new Error(event.message));
    }, { once: true });
  });
}

describe("realtime against the live enclave", () => {
  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "opens a pinned WebSocket to the realtime endpoint",
    async ({ skip }) => {
      const client = await EnclaveHTTPClient.create(HOST, PIN);
      const model = await liveRealtimeModel(new OpenAIClient(client, { apiKey }));
      if (model === undefined) return skip(NO_REALTIME_MODEL);
      const socket = await createWebSocket(client, `${REALTIME_ENDPOINT}?model=${model}`, { headers: { Authorization: `Bearer ${apiKey}` } });
      await opened(socket);
      socket.close();
    },
    60_000,
  );

  it.skipIf(!RUN_INTEGRATION || apiKey === "")(
    "starts a realtime session through the OpenAI client and receives a server event",
    async ({ skip }) => {
      const ai = await openAIOver(EnclaveHTTPClient.create(HOST, PIN, {}), { apiKey });
      const model = await liveRealtimeModel(ai);
      if (model === undefined) return skip(NO_REALTIME_MODEL);
      const rt = await createRealtimeWebSocket(ai, { model });
      const first = await new Promise<{ type?: string }>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("timed out waiting for a server event")), 30_000);
        rt.on("event", (event) => {
          clearTimeout(timer);
          resolve(event as { type?: string });
        });
        rt.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
      });
      expect(first).toHaveProperty("type");
      rt.close();
    },
    60_000,
  );
});
