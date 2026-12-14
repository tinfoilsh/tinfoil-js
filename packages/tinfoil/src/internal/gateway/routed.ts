/**
 * What a transport knows of a gateway that picks replicas itself: for each
 * caller, the replicas that the gateway named and that verified, and how the
 * gateway is asked for one. The gateway names a replica by a label, which
 * stands where a catalog's host stands and is never resolved or connected to.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { NONCE_SIZE, toHex } from "@tinfoilsh/verifier";
import { ConfigurationError, messageOf, NetworkError, TinfoilError } from "../../errors.js";
import type { CatalogEntry, Fetch } from "../../options.js";
import { SDK_NAME, SDK_VERSION } from "../../version.js";
import { ATTESTATION_FETCH_TIMEOUT_MS, isAuthority, MAX_ATTESTATION_BYTES, readBounded, SDK_NAME_HEADER, SDK_VERSION_HEADER } from "../fetch.js";
import { replicaKey, type Replica } from "./policy.js";
import { CACHE_PREFIX_HEADER, MODEL_HEADER } from "./prepare.js";

export const AUTHORIZATION_HEADER = "Authorization";
export const SEAL_HEADER = "X-Tinfoil-Seal";
export const PROJECT_HEADER = "X-Tinfoil-Project";
export const REPO_HEADER = "X-Tinfoil-Repo";
/** The path of the replica attestation endpoint, under the gateway's URL. */
export const REPLICA_ATTESTATION_PATH = "replica-attestation";
/** How many callers' replicas a transport keeps. */
export const MAX_CALLERS = 1024;
/** How many replicas of one caller a transport keeps. */
export const MAX_CALLER_REPLICAS = 64;
/** How many replicas a transport keeps verification state for, whichever callers they belong to. */
export const MAX_REPLICAS = 256;
/** How many replicas a request asks the gateway for while each one fails verification. */
export const MAX_PICK_ATTEMPTS = 3;

/**
 * Who a gateway picks replicas for: the requests for one model under one
 * `Authorization` header, which is "" for a request without one.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface Caller {
  readonly model: string;
  readonly authorization: string;
}

/**
 * What a caller's replicas are kept under: the SHA-256 digest, in hex, of
 * the caller's `Authorization` header and model, so that nothing keeps the
 * header itself after the request that carried it.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function callerKey(caller: Caller): Promise<string> {
  // A header value holds no NUL, so the model starts after the first one.
  const identity = new TextEncoder().encode(`${caller.authorization}\0${caller.model}`);
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", identity)));
}

/**
 * For each caller, by its {@link callerKey}, the replicas that the gateway
 * named and that verified.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export class Routes {
  /** Each caller's replicas, oldest first, with the callers in the order that they were first given one. */
  readonly #known = new Map<string, readonly Replica[]>();

  /** The replicas known for the caller of `key`. */
  of(key: string): readonly Replica[] {
    return this.#known.get(key) ?? [];
  }

  /**
   * Adds `replica` to the replicas known for the caller of `key`. A full
   * table gives up the replicas of its oldest caller, and a caller's full
   * list its oldest replica.
   */
  learn(key: string, replica: Replica): void {
    const known = this.of(key);
    if (known.some((r) => replicaKey(r) === replicaKey(replica))) return;
    if (known.length === 0 && this.#known.size >= MAX_CALLERS) {
      for (const oldest of this.#known.keys()) {
        this.#known.delete(oldest);
        break;
      }
    }
    this.#known.set(key, [...known.slice(known.length >= MAX_CALLER_REPLICAS ? 1 : 0), replica]);
  }

  /** Drops `replica` from the replicas known for the caller of `key`; a caller with none left takes no place in the table. */
  forget(key: string, replica: Replica): void {
    const rest = this.of(key).filter((r) => replicaKey(r) !== replicaKey(replica));
    if (rest.length === 0) this.#known.delete(key);
    else this.#known.set(key, rest);
  }

  /** Drops `replica` from the replicas known for every caller. */
  giveUp(replica: Replica): void {
    const given = replicaKey(replica);
    for (const [key, known] of this.#known) {
      if (known.some((r) => replicaKey(r) === given)) this.forget(key, replica);
    }
  }
}

/**
 * A gateway's answer to a request for a replica: the replica's label, what
 * the gateway says to verify it against, as a catalog entry whose one host
 * is the label, and the replica's attestation document. All of it is
 * untrusted.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface PickedReplica {
  readonly label: string;
  readonly entry: CatalogEntry;
  readonly document: Uint8Array;
}

/**
 * Where the gateway at `baseURL`, a validated base URL ending with `/`, is
 * asked for a replica: `replica-attestation` joined under its path, with
 * `nonce` in lowercase hex and, when `exclude` isn't empty, the labels to
 * leave out, each encoded as a query value and joined by commas.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function replicaAttestationURL(baseURL: string, nonce: Uint8Array, exclude: readonly string[]): string {
  let query = `nonce=${toHex(nonce)}`;
  if (exclude.length > 0) query += `&exclude=${exclude.map((label) => encodeURIComponent(label)).join(",")}`;
  return `${baseURL}${REPLICA_ATTESTATION_PATH}?${query}`;
}

/**
 * Asks the gateway at `baseURL` for a replica for `caller`'s request with
 * `prefix`, leaving out the replicas labeled in `exclude`, within the time
 * and size bounds of an attestation fetch. The request carries the model,
 * the caller's `Authorization` header and the cache prefix, each when there
 * is one, and the SDK's identity headers, and no cookies or other
 * credentials of the runtime's. Because it carries the caller's credential,
 * a redirect of it is never followed: nothing is sent to the redirect's
 * target. The answer's label, project and repository are response headers,
 * read through the standard `Headers` API, so a browser reads them from
 * another origin only when the response exposes them with
 * `Access-Control-Expose-Headers`. A model that the gateway doesn't serve,
 * which it answers with 404, is a {@link ConfigurationError}; any other
 * failure, including a redirect and a label that is missing, repeated or
 * not a host name, is a {@link NetworkError}, except that a fetch that stops
 * because `signal` aborted rejects with the signal's reason.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function fetchReplica(baseURL: string, caller: Caller, prefix: string, nonce: Uint8Array, exclude: readonly string[], fetchImpl: Fetch, signal?: AbortSignal): Promise<PickedReplica> {
  if (nonce.length !== NONCE_SIZE) throw new ConfigurationError(`nonce must be ${NONCE_SIZE} bytes, got ${nonce.length}`);
  const target = replicaAttestationURL(baseURL, nonce, exclude);
  const headers: Record<string, string> = { [MODEL_HEADER]: caller.model, [SDK_NAME_HEADER]: SDK_NAME, [SDK_VERSION_HEADER]: SDK_VERSION };
  if (caller.authorization !== "") headers[AUTHORIZATION_HEADER] = caller.authorization;
  if (prefix !== "") headers[CACHE_PREFIX_HEADER] = prefix;
  const timeout = AbortSignal.timeout(ATTESTATION_FETCH_TIMEOUT_MS);
  const combined = signal === undefined ? timeout : AbortSignal.any([signal, timeout]);
  try {
    const response = await fetchImpl(target, { method: "GET", redirect: "manual", credentials: "omit", headers, signal: combined });
    // A runtime that hides redirects (a browser) answers with an opaque response; any other hands the redirect back.
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status <= 399)) {
      await response.body?.cancel();
      throw new Error(`HTTP GET ${target}: redirected, which a request for a replica does not follow`);
    }
    if (response.status > 299) {
      await response.body?.cancel();
      if (response.status === 404) throw new ConfigurationError(`model ${JSON.stringify(caller.model)} is not served by the gateway`);
      throw new Error(`HTTP GET ${target}: ${response.status} ${response.statusText}`);
    }
    // A repeated header reads as one value that holds every label, which is no host name.
    const label = response.headers.get(SEAL_HEADER) ?? "";
    if (!isAuthority(label)) {
      // The body is never read, so its stream and connection are released.
      await response.body?.cancel();
      throw new Error(label === "" ? `gateway named no replica: missing ${SEAL_HEADER}` : `gateway named a replica by an invalid label ${JSON.stringify(label)}: want a host name`);
    }
    const document = await readBounded(response, MAX_ATTESTATION_BYTES, "replica attestation document");
    return { label, entry: { repo: response.headers.get(REPO_HEADER) ?? "", project: response.headers.get(PROJECT_HEADER) ?? "", hosts: [label] }, document };
  } catch (err) {
    // The caller's cancellation passes through, with no category.
    if (signal?.aborted) throw signal.reason;
    if (err instanceof TinfoilError) throw err;
    throw new NetworkError(messageOf(err), { cause: err });
  }
}
