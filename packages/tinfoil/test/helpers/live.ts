/**
 * The live service the integration lanes run against, and the requests they
 * make through an OpenAI client. The checks throw plain errors rather than
 * using a test runner's assertions, so the same helpers serve the Node,
 * browser and Bun lanes. The models come from the router's own list, so no
 * test names one. A live model may reason before it answers, so a finished
 * reply may carry its text in a reasoning field with empty content; the
 * checks are on the completion's shape and its terminal finish reason, and
 * on the text only when the model finished its answer.
 */
import type OpenAI from "openai";
import { DEFAULT_ROUTER_NAME, FALLBACK_ROUTER_HOST } from "../../src/internal/router.js";
import type { AttestationFetcher } from "../../src/options.js";
import type { Trust } from "../../src/trust.js";

export const LIVE_HOST = FALLBACK_ROUTER_HOST;
/** The router's name is Tinfoil's in both namespaces. */
export const LIVE_PIN: Trust = { kind: "eitherPin", repo: DEFAULT_ROUTER_NAME, project: DEFAULT_ROUTER_NAME };
const CHAT_ENDPOINT = "/v1/chat/completions";
export const REALTIME_ENDPOINT = "/v1/realtime";
const CHAT_TYPE = "chat";
/** The finish reasons a completed request ends with: the answer finished, or the token budget ran out. */
export const TERMINAL_FINISH_REASONS: readonly string[] = ["stop", "length"];
/** The lowercase hex of a SHA-256 fingerprint, the form an attested TLS key takes. */
export const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * An attestation fetcher that fetches each document directly from the
 * enclave, as a client does without one, recording each host that it is
 * asked for. On the router route it is asked only for the fallback and for
 * later verifications, so a client that it was never asked for during
 * creation chose a router that discovery fetched together with its document.
 */
export function recordingDirectAttestation(hosts: string[]): AttestationFetcher {
  return async (host, nonce, { signal }) => {
    hosts.push(host);
    const hex = Array.from(nonce, (b) => b.toString(16).padStart(2, "0")).join("");
    const response = await fetch(`https://${host}/.well-known/tinfoil-attestation?nonce=${hex}`, { signal });
    if (!response.ok) throw new Error(`attestation of ${host}: ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  };
}

/** A model as the router lists it; the fields beyond `id` are the router's own. */
interface ListedModel {
  readonly id: string;
  readonly type?: string;
  readonly endpoints?: readonly string[];
  readonly deprecated?: boolean;
  readonly experimental?: boolean;
}

/** The models that the router `ai` reaches lists as serving `endpoint`, in its order, without deprecated and experimental ones. */
async function liveModels(ai: OpenAI, endpoint: string): Promise<ListedModel[]> {
  const models: ListedModel[] = [];
  for await (const model of ai.models.list()) {
    const listed: ListedModel = model;
    if (listed.endpoints?.includes(endpoint) && !listed.deprecated && !listed.experimental) models.push(listed);
  }
  return models;
}

/** The names of the chat models that the router `ai` reaches lists. */
export async function liveChatModels(ai: OpenAI): Promise<string[]> {
  return (await liveModels(ai, CHAT_ENDPOINT)).filter((model) => model.type === CHAT_TYPE).map((model) => model.id);
}

/** The first chat model that the router `ai` reaches lists. */
export async function liveChatModel(ai: OpenAI): Promise<string> {
  const [model] = await liveChatModels(ai);
  if (model === undefined) throw new Error("the router lists no chat model");
  return model;
}

/** The first model that the router `ai` reaches lists as serving realtime sessions, if any. */
export async function liveRealtimeModel(ai: OpenAI): Promise<string | undefined> {
  return (await liveModels(ai, REALTIME_ENDPOINT))[0]?.id;
}

interface ReplyMessage {
  readonly role?: string;
  readonly content?: string | null;
  readonly reasoning?: string | null;
  readonly reasoning_content?: string | null;
}

function check(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

/** Completes one chat through `ai`, with the router's first chat model unless `model` names one, and returns the reply's finish reason and text, checking the reply's shape. */
export async function completeChat(ai: OpenAI, model?: string): Promise<{ finishReason: string; text: string }> {
  const reply = await ai.chat.completions.create({ model: model ?? (await liveChatModel(ai)), messages: [{ role: "user", content: "Say the single word: pong" }], max_tokens: 512 });
  check(reply.choices.length > 0, "completion has no choices");
  const choice = reply.choices[0]!;
  const message = choice.message as ReplyMessage;
  check(message.role === "assistant", `completion role is ${JSON.stringify(message.role)}, want "assistant"`);
  check(TERMINAL_FINISH_REASONS.includes(choice.finish_reason), `completion finish_reason is ${JSON.stringify(choice.finish_reason)}, want one of ${TERMINAL_FINISH_REASONS.join(", ")}`);
  const text = message.content || message.reasoning || message.reasoning_content || "";
  if (choice.finish_reason === "stop") check(text !== "", "completion finished with no content and no reasoning");
  return { finishReason: choice.finish_reason, text };
}

/**
 * Streams one chat through `ai`, with the router's first chat model unless
 * `model` names one, and returns how many chunks carried text and the finish
 * reason, checking that more than one chunk arrived before the final one and
 * that the final one is terminal.
 */
export async function streamChat(ai: OpenAI, model?: string): Promise<{ deltas: number; finishReason: string }> {
  const stream = await ai.chat.completions.create({ model: model ?? (await liveChatModel(ai)), messages: [{ role: "user", content: "Count from 1 to 20, separated by spaces." }], stream: true, max_tokens: 512 });
  let deltas = 0;
  let finishReason: string | undefined;
  for await (const chunk of stream) {
    check(finishReason === undefined, "a chunk arrived after the finish reason");
    const delta = chunk.choices[0]?.delta as ReplyMessage | undefined;
    if (delta?.content || delta?.reasoning || delta?.reasoning_content) deltas++;
    const reason = chunk.choices[0]?.finish_reason;
    if (reason) finishReason = reason;
  }
  check(deltas > 1, `stream carried ${deltas} chunks with text, want more than one`);
  check(finishReason !== undefined && TERMINAL_FINISH_REASONS.includes(finishReason), `stream finish_reason is ${JSON.stringify(finishReason)}, want one of ${TERMINAL_FINISH_REASONS.join(", ")}`);
  return { deltas, finishReason: finishReason! };
}
