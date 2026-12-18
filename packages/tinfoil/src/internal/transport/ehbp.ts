/**
 * The EHBP transport mode: request and response bodies are sealed to the
 * attested HPKE key, so they stay private through a proxy. The method, URL
 * and headers aren't sealed, and neither is a request without a body or its
 * response. A protocol upgrade or a CONNECT tunnel is refused, because
 * nothing after the handshake would be sealed. A request body is sealed as
 * framed chunks and sent in full before the response begins, so a streaming
 * request body is accepted but its response cannot interleave with it. A
 * redirect is never followed. One that answers a sealed request is failed as
 * a network error; one that answers a request without a body is handed back
 * to the caller, or, in a browser, which hides where it leads, failed too.
 * This mode works wherever fetch does, browsers included.
 */
import { CRYPTO_MATERIAL_ID_HPKE, CRYPTO_MATERIAL_ID_HPKE_PQ, KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, type VerifiedFacts } from "@tinfoilsh/verifier";
import { Code, codeOf, Identity, MissingResponseNonceError, PROTOCOL, type RequestContext } from "ehbp";
import { AttestationError, ConfigurationError, messageOf, NetworkError, TinfoilError } from "../../errors.js";
import type { Fetch } from "../../options.js";
import { isLoopback } from "./base-url.js";
import { noFollow, PeerLacksKeyError, shapeOf, type BoundFetch, type Mode, type RequestShape } from "./transport.js";

/** How the sealed requests are sent; undefined selects the runtime's fetch. */
export interface EHBPOptions {
  readonly fetch?: Fetch;
}

const TUNNEL =
  "EHBP seals only request and response bodies, so it can't protect a protocol upgrade, such as a WebSocket, or a CONNECT tunnel; use the TLS transport mode on a direct connection";

/** Headers the protocol owns; a caller setting one would be overwritten or break framing. */
const RESERVED_HEADERS = ["content-length", "transfer-encoding", "host", PROTOCOL.ENCAPSULATED_KEY_HEADER.toLowerCase(), PROTOCOL.RESPONSE_NONCE_HEADER.toLowerCase()];

const REDIRECTED = "the server redirected the request, which a sealed request does not follow";

const MAX_PROBLEM_BYTES = 64 * 1024;

/**
 * The EHBP failures that mean a response did not authenticate: a response
 * nonce that is missing, invalid or repeated, or a chunk that doesn't
 * decrypt or that breaks the framing's bounds. Such a response may not come
 * from the attested key, so it fails closed as an attestation error. Any
 * other EHBP failure, such as a body that ends early, which the network can
 * cause, is a network error.
 */
const UNAUTHENTICATED: ReadonlySet<string> = new Set([
  Code.MISSING_RESPONSE_NONCE,
  Code.INVALID_RESPONSE_NONCE,
  Code.DUPLICATE_RESPONSE_NONCE,
  Code.AEAD_DECRYPT_FAILED,
  Code.CHUNK_TOO_LARGE,
  Code.SEQUENCE_OVERFLOW,
]);

/**
 * The HPKE KEM that each HPKE key format names: DHKEM(X25519, HKDF-SHA256),
 * or MLKEM768-X25519 (X-Wing). Every runtime that the SDK supports has both,
 * since the EHBP library implements them in JavaScript.
 */
const KEM_OF_FORMAT: ReadonlyMap<string, number> = new Map([
  [KEY_X25519_HPKE_V1_FORMAT, 0x0020],
  [KEY_MLKEM768_X25519_HPKE_V1_FORMAT, 0x647a],
]);

/** The exchange each opened response came from, for session recovery; held only as long as the response is. */
const recoveryContexts = new WeakMap<Response, RequestContext>();

/** The exchange context `response` was opened with, when it came from a sealed exchange. */
export function recoveryContextOf(response: Response): RequestContext | undefined {
  return recoveryContexts.get(response);
}

/**
 * Rejects, before any verification or network I/O, a request the mode
 * can't protect: one whose traffic continues outside the bodies EHBP seals
 * (a protocol upgrade, such as a WebSocket, or a CONNECT tunnel, which
 * would look protected while nothing after the handshake is); one whose
 * method, URL and headers, which EHBP leaves in plaintext, would travel
 * off the machine unencrypted (plain HTTP to anything but a loopback
 * host); a body on a GET or HEAD; and a header the protocol owns.
 */
export function checkEHBP(request: RequestShape): void {
  if (request.method === "CONNECT" || request.headers.has("upgrade")) throw new ConfigurationError(TUNNEL);
  if (request.url.protocol !== "https:" && !(request.url.protocol === "http:" && isLoopback(request.url.hostname))) {
    throw new ConfigurationError("EHBP transport mode requires an HTTPS request, or HTTP only to localhost or a loopback IP address");
  }
  if ((request.method === "GET" || request.method === "HEAD") && request.hasBody) {
    throw new ConfigurationError(`request with ${request.method} method cannot have a body`);
  }
  for (const name of RESERVED_HEADERS) {
    if (request.headers.has(name)) throw new ConfigurationError(`reserved request header cannot be set by callers: ${name}`);
  }
}

/**
 * The attested key that bodies are sealed to, with the id of the item that
 * endorses it and its format: the `hpke-pq` key when the document endorses
 * one, since every runtime that the SDK supports implements
 * MLKEM768-X25519, and the `hpke` key otherwise. A document without an
 * `hpke` key has none, even when it endorses an `hpke-pq` key. An `hpke-pq`
 * item in another format is rejected here as well as when the verification
 * is accepted, so that it can never leave the `hpke` key to be sealed to.
 */
function sealingKey(v: VerifiedFacts): { id: string; key: string; format: string | undefined } | undefined {
  const key = v.hpkePublicKey;
  if (key === undefined) return undefined;
  const pq = v.hpkePQPublicKey;
  if (pq !== undefined) return { id: CRYPTO_MATERIAL_ID_HPKE_PQ, key: pq, format: KEY_MLKEM768_X25519_HPKE_V1_FORMAT };
  const other = v.cryptoMaterial.find((i) => i.id === CRYPTO_MATERIAL_ID_HPKE_PQ);
  if (other !== undefined) {
    throw new AttestationError(`HPKE public key ${JSON.stringify(CRYPTO_MATERIAL_ID_HPKE_PQ)} has format ${JSON.stringify(other.format)}, want ${JSON.stringify(KEY_MLKEM768_X25519_HPKE_V1_FORMAT)}`);
  }
  return { id: CRYPTO_MATERIAL_ID_HPKE, key, format: v.hpkePublicKeyFormat };
}

/** The fetch that sends a mode's requests: the caller's, or the runtime's. */
function sendOf(options: EHBPOptions): Fetch {
  return options.fetch ?? ((input, init) => fetch(input, init));
}

/**
 * Sends a request as it is with `options.fetch`, sealing nothing, so
 * nothing ties it or its response to an attested key. A redirect is handled
 * as for a request without a body under {@link ehbpMode}: handed back or,
 * in a browser, failed, and never followed.
 */
export function unsealedFetch(options: EHBPOptions, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const request = new Request(input, init);
  return deliver(sendOf(options), request, request);
}

/** A mode that seals bodies to the HPKE key the current verification attests and sends them with `options.fetch`. */
export function ehbpMode(options: EHBPOptions = {}): Mode {
  const send: Fetch = sendOf(options);
  return {
    name: "ehbp",
    validateRequest: checkEHBP,
    async bind(v: VerifiedFacts): Promise<BoundFetch> {
      const sealing = sealingKey(v);
      if (sealing === undefined) throw new AttestationError(`document endorses no ${JSON.stringify(CRYPTO_MATERIAL_ID_HPKE)} key; cannot use the EHBP transport mode (use the TLS transport mode)`);
      const { id, key, format } = sealing;
      const kem = format === undefined ? undefined : KEM_OF_FORMAT.get(format);
      if (kem === undefined) throw new AttestationError(`HPKE public key ${JSON.stringify(id)} has unknown format ${JSON.stringify(format)}`);
      let identity: Identity;
      try {
        // The library checks the ML-KEM part of a hybrid key (FIPS 203 Section 7.2) here, before anything is sealed to it.
        // A key that fails is an attestation failure, never a reason to seal to the other item instead.
        identity = await Identity.fromPublicKeyHex(key);
      } catch (err) {
        throw new AttestationError(`failed to parse HPKE public key ${JSON.stringify(id)}: ${messageOf(err)}`, { cause: err });
      }
      // The library picks the KEM by the key's size; the attested format decides it, so the two must agree.
      if (identity.kemId !== kem) throw new AttestationError(`HPKE public key ${JSON.stringify(id)} does not match its format ${JSON.stringify(format)}`);
      return sealedFetchTo(identity, send);
    },
  };
}

/** A fetch that seals bodies to `identity` and sends them with `send`; it holds no connections, so there is nothing to close. */
export function sealedFetchTo(identity: Identity, send: Fetch): BoundFetch {
  return { fetch: (input, init) => sealedFetch(identity, send, input, init) };
}

/**
 * Seals the request body to `identity`, sends it, and decrypts the response
 * chunk by chunk. A bodyless request passes through unsealed and its
 * response is plaintext. A peer that no longer holds the key answers with
 * a key-configuration problem, reported as the peer lacking the key. A
 * sealed response that does not authenticate, when it is opened or while
 * its body is read, is an attestation error, and one that ends early is a
 * network error; the caller's abort surfaces its own reason.
 */
async function sealedFetch(identity: Identity, send: Fetch, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  // The transport validates this too, but the bound fetch can be used alone.
  checkEHBP(shapeOf(input, init));
  // A stream body needs the half-duplex marker to become a Request; it is harmless otherwise.
  const request = new Request(input, { ...init, duplex: "half" } as RequestInit);

  let sealed: { request: Request; context: RequestContext | null; cleanup?: () => Promise<void> };
  try {
    sealed = await identity.encryptRequestWithContext(request);
  } catch (err) {
    throw new NetworkError(`failed to seal the request: ${messageOf(err)}`, { cause: err });
  }
  if (sealed.context === null) return deliver(send, sealed.request, request);

  let response: Response;
  try {
    response = await deliver(send, sealed.request, request);
  } finally {
    // The response headers mean the upload finished; what the sealing spooled is done.
    await sealed.cleanup?.().catch(() => {});
  }
  // A redirect is refused with or without a nonce: nothing authenticates
  // where it points, and what follows one need not be sealed.
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel().catch(() => {});
    throw new NetworkError(REDIRECTED);
  }
  await rejectKeyMismatch(response);
  if (response.headers.has(PROTOCOL.RESPONSE_NONCE_HEADER)) {
    // Opening reads the body until its first chunk authenticates, so a read
    // that the caller's abort ended is the caller's cancellation.
    let opened: Response;
    try {
      opened = await identity.decryptResponseWithContext(response, sealed.context);
    } catch (err) {
      await response.body?.cancel().catch(() => {});
      if (request.signal.aborted) throw err;
      throw classifyEHBP(err, "failed to open the response");
    }
    const classified = withClassifiedBody(opened, request.signal);
    recoveryContexts.set(classified, sealed.context);
    return classified;
  }
  // An error status may come from a proxy or from the peer before it could seal.
  if (response.status >= 400) return response;
  await response.body?.cancel().catch(() => {});
  // A success without a nonce may not come from the attested key at all.
  const missing = new MissingResponseNonceError(`missing ${PROTOCOL.RESPONSE_NONCE_HEADER} header`);
  throw new AttestationError(`sealed exchange answered without the ${PROTOCOL.RESPONSE_NONCE_HEADER} header`, { cause: missing });
}

/**
 * `err`, a failure to open or read a sealed response, as an attestation
 * error when it means that the response did not authenticate, and as a
 * network error otherwise; `err` is the cause either way.
 */
function classifyEHBP(err: unknown, what: string): TinfoilError {
  const code = codeOf(err);
  const message = `${what}: ${messageOf(err)}`;
  if (code !== undefined && UNAUTHENTICATED.has(code)) return new AttestationError(message, { cause: err });
  return new NetworkError(message, { cause: err });
}

/**
 * `opened` with a body whose EHBP failures, such as a later chunk that does
 * not authenticate, are classified as {@link classifyEHBP} does. Any other
 * error, such as the runtime's own failure to read, and any error once
 * `signal`, the caller's, has aborted, passes through unchanged. Cancelling
 * the body cancels the sealed body.
 */
function withClassifiedBody(opened: Response, signal: AbortSignal): Response {
  const source = opened.body;
  if (source === null) return opened;
  const reader = source.getReader();
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      let result;
      try {
        result = await reader.read();
      } catch (err) {
        controller.error(signal.aborted || codeOf(err) === undefined ? err : classifyEHBP(err, "failed to read the response"));
        return;
      }
      if (result.done) controller.close();
      else controller.enqueue(result.value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return new Response(body, { status: opened.status, statusText: opened.statusText, headers: opened.headers });
}

/**
 * Sends `sealed`, the request built from `request` by the sealing, under
 * `request`'s signal and redirect handling: a redirect is handed back, not
 * followed, since following would carry the request wherever it points. A
 * failure of the fetch itself is a network error; an aborted request
 * surfaces its own reason.
 */
async function deliver(send: Fetch, sealed: Request, request: Request): Promise<Response> {
  let response: Response;
  try {
    response = await send(sealed, { signal: request.signal, redirect: noFollow(request.redirect) });
  } catch (err) {
    if (err instanceof TinfoilError || request.signal.aborted) throw err;
    throw new NetworkError(messageOf(err), { cause: err });
  }
  // A runtime that hides redirects (a browser) answers with an opaque response that tells nothing of where the request would have gone.
  if (response.type === "opaqueredirect") {
    await response.body?.cancel().catch(() => {});
    throw new NetworkError(REDIRECTED);
  }
  return response;
}

/** A 422 problem-details response naming the key-configuration problem means the peer no longer holds the key. */
async function rejectKeyMismatch(response: Response): Promise<void> {
  if (response.status !== 422 || !isProblemJSON(response.headers.get("content-type"))) return;
  let problem: { type?: unknown; title?: unknown } | undefined;
  try {
    const bytes = await readBounded(response.clone(), MAX_PROBLEM_BYTES);
    if (bytes === undefined) return;
    problem = JSON.parse(new TextDecoder().decode(bytes)) as { type?: unknown; title?: unknown };
  } catch {
    return;
  }
  if (problem?.type !== PROTOCOL.KEY_CONFIG_PROBLEM_TYPE) return;
  await response.body?.cancel().catch(() => {});
  throw new PeerLacksKeyError(typeof problem.title === "string" ? problem.title : "key configuration mismatch; re-verify the enclave");
}

function isProblemJSON(contentType: string | null): boolean {
  if (contentType === null) return false;
  return contentType.split(";", 1)[0]!.trim().toLowerCase() === PROTOCOL.PROBLEM_JSON_MEDIA_TYPE;
}

/** The body up to `limit` bytes, or undefined when it is larger or absent. */
async function readBounded(response: Response, limit: number): Promise<Uint8Array | undefined> {
  if (response.body === null) return undefined;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      return undefined;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}
