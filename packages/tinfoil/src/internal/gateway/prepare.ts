/**
 * What a request needs before the gateway can route it: the model it names,
 * in a header the gateway reads, taken from a JSON body's `model` field or a
 * multipart upload's `model` part when the caller didn't set the header; and
 * for the endpoints that prefix-cache, the cache scope. The scope is derived
 * client side from a root secret that never leaves the client: the body
 * gets the secret and the salt derived from it, as on the router route, and
 * the gateway gets the cache hints, keyed on it over what the model router
 * keys a request on, which let it keep a conversation on one replica.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { ConfigurationError } from "../../errors.js";
import { readAll } from "../body.js";
import { CACHE_SALT_FIELD, objectMembers, pathEligible, scopeCache, USER_CACHE_SECRET_FIELD, type Member } from "../cachesecret.js";
import type { RequestShape } from "../transport/transport.js";
import { CACHE_HINTS_HEADER, cacheHints } from "./cache-hints.js";

export const MODEL_HEADER = "X-Tinfoil-Model";
/** The most of a JSON body or a multipart upload that is read to route it. */
export const MAX_BODY_BYTES = 64 << 20;

/** A request's body as the gateway transport sends it: the caller's, or the bytes it read and may send again. */
export type PreparedBody = BodyInit | null | undefined;

export interface Prepared {
  readonly headers: Headers;
  readonly body: PreparedBody;
  /** Whether the body can be sent more than once. */
  readonly replayable: boolean;
}

/**
 * The headers and body to send: a JSON body with the model header set from
 * its `model` field and, on a prefix-caching endpoint, its cache scope
 * under `secret` set in it, and the cache hints header set, which replaces
 * a caller's; a multipart upload with the model header set from its `model`
 * part. A JSON object body that repeats its `model`, `user_cache_secret`
 * or `cache_salt` member is refused, since a server could read a different
 * repeat from the one that the client routed on, whether or not the caller
 * set the model header. A streamed request that already names its model
 * and needs no cache scope passes through unread, as does any other
 * request. Reading a body makes it replayable; a body over `limit` bytes is
 * refused.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function prepare(shape: RequestShape, headers: Headers, body: PreparedBody, secret: string, limit = MAX_BODY_BYTES, signal?: AbortSignal): Promise<Prepared> {
  const passthrough: Prepared = { headers, body, replayable: !(body instanceof ReadableStream) };
  if (shape.method !== "POST" || body === undefined || body === null) return passthrough;
  const mediaType = mediaTypeOf(headers.get("content-type") ?? "");
  const explicitModel = headers.get(MODEL_HEADER) !== null;
  // A form body is multipart whatever the header says; fetch sets the header from it.
  if (body instanceof FormData || mediaType.type === "multipart/form-data") {
    // Explicit routing keeps uploads streaming.
    if (explicitModel) return passthrough;
    return prepareMultipart(headers, body, mediaType.params.get("boundary") ?? "", limit, signal);
  }
  if (mediaType.type !== "application/json") return passthrough;
  const scoped = pathEligible(shape);
  // A body in memory is read to check it for repeats; a stream keeps streaming.
  if (explicitModel && !scoped && body instanceof ReadableStream) return passthrough;
  const bytes = await readAll(body, limit, "JSON body", signal);
  let text: string | undefined;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { headers, body: bytes, replayable: true };
  }
  const members = objectMembers(text);
  if (members === null) return { headers, body: bytes, replayable: true };
  refuseRepeatedMembers(members, ["model", USER_CACHE_SECRET_FIELD, CACHE_SALT_FIELD]);
  if (!explicitModel) {
    const model = members.find((m) => m.key === "model");
    const value = model === undefined ? undefined : (JSON.parse(text.slice(model.valueStart, model.valueEnd)) as unknown);
    if (typeof value === "string" && value !== "") headers.set(MODEL_HEADER, value);
  }
  const scope = scoped ? await scopeCache(text, secret, members) : null;
  if (scope === null) return { headers, body: text, replayable: true };
  headers.set(CACHE_HINTS_HEADER, await cacheHints(scope.root, shape.url.pathname, text, members, bytes.length));
  return { headers, body: scope.text, replayable: true };
}

/** Throws a {@link ConfigurationError} that names each of `keys` that appears more than once among `members`. */
function refuseRepeatedMembers(members: readonly Member[], keys: readonly string[]): void {
  const repeated = keys.filter((key) => members.filter((m) => m.key === key).length > 1);
  if (repeated.length === 0) return;
  const names = repeated.map((key) => `"${key}"`).join(", ");
  throw new ConfigurationError(`request body repeats the ${names} member${repeated.length > 1 ? "s" : ""}`);
}

/** A multipart upload's model header from its `model` part, which must be exactly one non-empty field. */
async function prepareMultipart(headers: Headers, body: BodyInit, boundary: string, limit: number, signal?: AbortSignal): Promise<Prepared> {
  if (body instanceof FormData) {
    const values = body.getAll("model");
    if (values.length !== 1 || typeof values[0] !== "string" || values[0].trim() === "") {
      throw new ConfigurationError("multipart upload must contain exactly one non-empty model field");
    }
    headers.set(MODEL_HEADER, values[0]);
    return { headers, body, replayable: true };
  }
  if (boundary === "") throw new ConfigurationError("multipart upload is missing its boundary");
  const bytes = await readAll(body, limit, "multipart upload", signal);
  headers.set(MODEL_HEADER, multipartModel(bytes, boundary));
  return { headers, body: bytes, replayable: true };
}

const CR = 13;
const LF = 10;
const DASH = 45;

/**
 * The value of the one non-empty `model` field in a multipart body; a
 * {@link ConfigurationError} otherwise. Delimiters count only at the start
 * of the body or after a line break, so a boundary string inside a field's
 * value doesn't split it, and only the model field's bytes are decoded.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function multipartModel(bytes: Uint8Array, boundary: string): string {
  const delimiter = new TextEncoder().encode(`--${boundary}`);
  const models: string[] = [];
  let fileNamedModel = false;
  let at = nextDelimiter(bytes, delimiter, 0);
  if (at < 0) throw new ConfigurationError("invalid multipart upload: no boundary delimiter");
  for (;;) {
    const after = at + delimiter.length;
    if (bytes[after] === DASH && bytes[after + 1] === DASH) break;
    if (bytes[after] !== CR || bytes[after + 1] !== LF) throw new ConfigurationError("invalid multipart upload: malformed boundary delimiter");
    const partStart = after + 2;
    const next = nextDelimiter(bytes, delimiter, partStart);
    if (next < 0) throw new ConfigurationError("invalid multipart upload: unterminated part");
    // The line break before the next delimiter belongs to the delimiter, not the value.
    const partEnd = next - 2;
    const headersEnd = indexOf(bytes, [CR, LF, CR, LF], partStart, partEnd);
    if (headersEnd < 0) throw new ConfigurationError("invalid multipart upload: part without headers");
    const partHeaders = new TextDecoder("iso-8859-1").decode(bytes.subarray(partStart, headersEnd));
    const disposition = /^content-disposition:[ \t]*(.*)$/im.exec(partHeaders)?.[1] ?? "";
    const name = /;\s*name="([^"]*)"/i.exec(disposition)?.[1];
    if (name === "model") {
      if (/;\s*filename=/i.test(disposition)) fileNamedModel = true;
      else {
        try {
          models.push(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(headersEnd + 4, partEnd)));
        } catch {
          throw new ConfigurationError("invalid multipart upload: model field is not UTF-8");
        }
      }
    }
    at = next;
  }
  if (models.length !== 1 || models[0]!.trim() === "" || fileNamedModel) {
    throw new ConfigurationError("multipart upload must contain exactly one non-empty model field");
  }
  return models[0]!;
}

/** The index of the next delimiter at a valid position: the start of the body, or right after a CRLF. */
function nextDelimiter(bytes: Uint8Array, delimiter: Uint8Array, from: number): number {
  let index = from;
  for (;;) {
    index = indexOf(bytes, delimiter, index, bytes.length);
    if (index < 0) return -1;
    if (index === 0 || (index >= 2 && bytes[index - 2] === CR && bytes[index - 1] === LF)) return index;
    index += 1;
  }
}

/** The index of `needle` in `bytes` within [from, end), or -1. */
function indexOf(bytes: Uint8Array, needle: ArrayLike<number>, from: number, end: number): number {
  outer: for (let i = from; i + needle.length <= end; i++) {
    for (let j = 0; j < needle.length; j++) if (bytes[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/** A media type and its parameters, lower-cased, from a Content-Type value. */
function mediaTypeOf(contentType: string): { type: string; params: Map<string, string> } {
  const [type = "", ...rest] = contentType.split(";");
  const params = new Map<string, string>();
  for (const param of rest) {
    const eq = param.indexOf("=");
    if (eq < 0) continue;
    const name = param.slice(0, eq).trim().toLowerCase();
    let value = param.slice(eq + 1).trim();
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    params.set(name, value);
  }
  return { type: type.trim().toLowerCase(), params };
}
