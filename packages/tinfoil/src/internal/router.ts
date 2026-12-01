/**
 * Discovers Tinfoil's router: each candidate comes together with its
 * attestation document for a fresh nonce, from Tinfoil's router endpoint or
 * from the caller's fetcher, and the first candidate that verifies under the
 * policy and passes the caller's check is chosen. A rejected candidate is
 * excluded from the next fetch. A fetch that fails ends discovery with the
 * fallback, inference.tinfoil.sh, left to be verified on first use, and so
 * does the 30-second deadline that bounds every fetch and verification
 * together.
 */
import { NONCE_SIZE, randomNonce, toHex, type Pin, type Verifier } from "@tinfoilsh/verifier";
import { ConfigurationError, messageOf, NetworkError } from "../errors.js";
import type { AttestationFetcher, Fetch, OnVerificationAttempt, RouterAttestation, RouterAttestationFetcher, VerificationCheck } from "../options.js";
import { Enclave, type EnclaveConfig } from "./enclave.js";
import { ATTESTATION_FETCH_TIMEOUT_MS, getFollowingRedirects, MAX_ATTESTATION_BYTES, readBounded, untilAborted } from "./fetch.js";
import { KeyedTransport, type Mode } from "./transport/transport.js";

// Tinfoil owns the router's name in both namespaces.
export const DEFAULT_ROUTER_NAME = "tinfoilsh/confidential-model-router";
export const DEFAULT_ROUTER_PIN: Pin = Object.freeze({ repo: DEFAULT_ROUTER_NAME, project: DEFAULT_ROUTER_NAME });
/** The base URL of Tinfoil's router endpoint, ending with `/`. */
export const DEFAULT_ROUTER_BASE_URL = "https://atc.tinfoil.sh/";
/** The path of the router endpoint, under Tinfoil's origin or a relay's URL. */
export const ROUTER_ATTESTATION_PATH = "router-attestation";
/** The response header that names the router whose document a router fetch returns. */
export const ROUTER_HOST_HEADER = "Tinfoil-Router-Host";
export const FALLBACK_ROUTER_HOST = "inference.tinfoil.sh";
export const DISCOVERY_TIMEOUT_MS = 30_000;

export interface DiscoveryConfig {
  readonly verifier?: Verifier;
  readonly verificationCheck?: VerificationCheck;
  /** Called with the outcome of each attempt to verify a router: each candidate, and the fallback once it is verified. */
  readonly onVerificationAttempt?: OnVerificationAttempt;
  readonly mode: Mode;
  readonly signal?: AbortSignal;
  /** How the fallback's and the chosen router's later attestation documents are obtained; undefined fetches them directly. */
  readonly fetchAttestation?: AttestationFetcher;
  /** How each candidate and its document are obtained; undefined fetches them from Tinfoil's router endpoint. */
  readonly fetchRouterAttestation?: RouterAttestationFetcher;
  /** Seams for tests: the fetch for Tinfoil's router endpoint, and the enclave's seams. */
  readonly routerFetch?: Fetch;
  readonly documentFetch?: Fetch;
  readonly clock?: () => Date;
  readonly nonce?: () => Uint8Array;
  readonly sleep?: EnclaveConfig["sleep"];
}

/**
 * The transport for the first candidate router that verifies, already
 * verified, or for the fallback, unverified. Each candidate comes with a
 * fresh nonce and the hosts that discovery has rejected so far, and its
 * document is verified against that nonce as the document of the host that
 * the fetch named. A rejected candidate is excluded from the next fetch and
 * never retried. A fetch that fails, that names no valid host or that names
 * a host that was excluded ends discovery with the fallback, as does the
 * deadline. When `signal` aborts, discovery rejects with its reason rather
 * than fall back. Only a policy that can't be used, or a nonce that can't be
 * generated, stops discovery with an error of its own.
 */
export async function discoverRouter(config: DiscoveryConfig): Promise<KeyedTransport> {
  const clock = config.clock ?? (() => new Date());
  const nonceOf = config.nonce ?? randomNonce;
  const enclaveFor = (host: string, verifier: Verifier | undefined): Promise<Enclave> =>
    Enclave.create({
      host,
      pin: DEFAULT_ROUTER_PIN,
      verifier,
      verificationCheck: config.verificationCheck,
      onVerificationAttempt: config.onVerificationAttempt,
      fetchAttestation: config.fetchAttestation,
      fetch: config.documentFetch,
      clock: config.clock,
      nonce: config.nonce,
      sleep: config.sleep,
    });
  // Checks the policy before any network I/O; the candidates share its verifier.
  const fallback = await enclaveFor(FALLBACK_ROUTER_HOST, config.verifier);
  const fetchRouter = config.fetchRouterAttestation ?? tinfoilFetcher(config.routerFetch);
  const deadline = clock().getTime() + DISCOVERY_TIMEOUT_MS;
  const budget = AbortSignal.timeout(DISCOVERY_TIMEOUT_MS);
  const discovering = config.signal === undefined ? budget : AbortSignal.any([config.signal, budget]);
  const excluded: string[] = [];
  // The deadline can pass before the budget's timer fires.
  while (!discovering.aborted && clock().getTime() < deadline) {
    const nonce = nonceOf();
    let fetched: RouterAttestation;
    try {
      fetched = await fetchCandidate(fetchRouter, nonce, excluded, discovering);
    } catch {
      // A failed fetch is not an error: discovery falls back.
      break;
    }
    // The candidate keeps its verification, so the client doesn't repeat it,
    // and a router whose keys the mode can't use is rejected.
    const candidate = new KeyedTransport(await enclaveFor(fetched.host, fallback.verifier()), config.mode, config.clock);
    try {
      await candidate.verifyDocument(fetched.document, nonce, discovering);
      return candidate;
    } catch {
      // A verification that the deadline or the caller's signal cut short
      // goes on inside the candidate. Closing the candidate releases what
      // that verification binds once it finishes, instead of leaving it to
      // a transport that nobody holds.
      candidate.close();
      excluded.push(fetched.host);
    }
  }
  config.signal?.throwIfAborted();
  return new KeyedTransport(fallback, config.mode, config.clock);
}

/**
 * What `fetcher` returns for `nonce` and `exclude`, each passed as a copy,
 * with a signal that ends after an attestation fetch's timeout or when
 * `signal` does; the wait ends with that signal even if the fetcher ignores
 * it. A result that names no valid host, names a host that `exclude` names
 * (compared without regard to case), or holds a document that isn't a
 * `Uint8Array` of at most an attestation document's size is a failed fetch.
 */
async function fetchCandidate(fetcher: RouterAttestationFetcher, nonce: Uint8Array, exclude: readonly string[], signal: AbortSignal): Promise<RouterAttestation> {
  const combined = AbortSignal.any([signal, AbortSignal.timeout(ATTESTATION_FETCH_TIMEOUT_MS)]);
  const fetched: unknown = await untilAborted(
    Promise.resolve().then(() => fetcher(nonce.slice(), Object.freeze([...exclude]), { signal: combined })),
    combined,
  );
  if (typeof fetched !== "object" || fetched === null) throw new Error("router fetch returned no router");
  const { host, document } = fetched as Partial<RouterAttestation>;
  checkRouterHost(host);
  const folded = host.toLowerCase();
  if (exclude.some((h) => h.toLowerCase() === folded)) throw new Error(`router fetch named ${host}, which discovery excluded`);
  if (!(document instanceof Uint8Array)) throw new Error("router fetch returned no document");
  if (document.length > MAX_ATTESTATION_BYTES) throw new Error(`router attestation document exceeds ${MAX_ATTESTATION_BYTES} bytes`);
  return { host, document };
}

/**
 * Requires `host` to be a router host in its one spelling; see
 * {@link isRouterHost}. A router named another way is a failed fetch, so an
 * excluded router can't come back under an alias.
 */
function checkRouterHost(host: unknown): asserts host is string {
  if (host === undefined || host === null || host === "") throw new Error(`router fetch named no router: missing ${ROUTER_HOST_HEADER}`);
  if (typeof host !== "string" || !isRouterHost(host)) throw new Error(`invalid router host ${quoteHost(host)}: want a DNS name or IP address with an optional port`);
}

/** How many characters of an invalid router host its error quotes. */
const QUOTED_HOST_CHARS = 256;

/**
 * `host` quoted for an error message: a string up to its first
 * {@link QUOTED_HOST_CHARS} characters, followed by "…" when it is longer,
 * since a caller's fetcher can name a host of any length, and anything else
 * by its type.
 */
function quoteHost(host: unknown): string {
  if (typeof host !== "string") return `of type ${typeof host}`;
  return JSON.stringify(host.length > QUOTED_HOST_CHARS ? `${host.slice(0, QUOTED_HOST_CHARS)}…` : host);
}

const LABEL = /^[A-Za-z0-9-]{1,63}$/;

/**
 * Whether `host` is a DNS name or IPv4 address (labels of ASCII letters,
 * digits and `-`, separated by single dots, each of at most 63 characters,
 * at most 253 characters in all; a name whose last label is all digits or
 * begins with `0x` must be an IPv4 address in dotted-decimal form, four
 * labels from 0 to 255 with no leading zero), or a bracketed IPv6 address in its
 * canonical RFC 5952 form, compared without regard to case, with no zone
 * and not IPv4-mapped, optionally followed by `:` and a port from 1 to
 * 65535 with no leading zero, other than 443, which is left out.
 */
export function isRouterHost(host: string): boolean {
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    if (end < 0) return false;
    const literal = host.slice(1, end);
    const rest = host.slice(end + 1);
    if (!/^[0-9A-Fa-f:.]+$/.test(literal)) return false;
    let canonical: string;
    try {
      // The URL parser serializes an IPv6 address in its RFC 5952 form.
      canonical = new URL(`https://[${literal}]/`).hostname;
    } catch {
      return false;
    }
    // An IPv4-mapped address (::ffff:0:0/96) is refused in any form, since
    // URL parsers write its canonical form differently.
    if (/^\[::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}\]$/.test(canonical)) return false;
    if (canonical !== `[${literal.toLowerCase()}]`) return false;
    return rest === "" || (rest.startsWith(":") && isPort(rest.slice(1)));
  }
  let name = host;
  const colon = host.lastIndexOf(":");
  if (colon >= 0) {
    if (!isPort(host.slice(colon + 1))) return false;
    name = host.slice(0, colon);
  }
  const labels = name.split(".");
  if (name.length > 253 || !labels.every((label) => LABEL.test(label))) return false;
  // A URL parser reads a name that ends in a number as an IPv4 address in
  // one of several spellings (127.1, 0x7f.0.0.1), so such a name must be
  // the dotted-decimal one.
  const last = labels[labels.length - 1]!;
  if (/^[0-9]+$/.test(last) || /^0x/i.test(last)) return labels.length === 4 && labels.every((label) => /^(0|[1-9][0-9]{0,2})$/.test(label) && Number(label) <= 255);
  return true;
}

/** Whether `s` is a port from 1 to 65535 in decimal digits with no leading zero, other than 443, the default, which is left out. */
function isPort(s: string): boolean {
  return /^[1-9][0-9]{0,4}$/.test(s) && Number(s) <= 65535 && s !== "443";
}

/** The fetcher for Tinfoil's router endpoint. */
function tinfoilFetcher(fetchImpl: Fetch | undefined): RouterAttestationFetcher {
  const send = fetchImpl ?? ((input, init) => fetch(input, init));
  return (nonce, exclude, { signal }) => fetchRouterAttestationFrom(DEFAULT_ROUTER_BASE_URL, nonce, exclude, send, signal);
}

/**
 * Where a candidate router is fetched from the router endpoint at `base`, a
 * validated base URL ending with `/`: `router-attestation` joined under its
 * path, with `nonce` in lowercase hex and, when `exclude` isn't empty, the
 * excluded hosts, each encoded as a query value and joined by commas.
 */
export function routerAttestationURL(base: string, nonce: Uint8Array, exclude: readonly string[]): string {
  let query = `nonce=${toHex(nonce)}`;
  if (exclude.length > 0) query += `&exclude=${exclude.map((h) => encodeURIComponent(h)).join(",")}`;
  return `${base}${ROUTER_ATTESTATION_PATH}?${query}`;
}

/**
 * Fetches a candidate router and its document for `nonce` from the router
 * endpoint at `base`, a validated base URL ending with `/`, with the SDK's
 * identity headers, under the bounds of an attestation fetch: 30 seconds, a
 * body of at most 32 MiB, and no redirect to a URL that isn't HTTPS. The
 * router's host is the {@link ROUTER_HOST_HEADER} response header, read
 * through the standard `Headers` API, so a browser reads it from another
 * origin only when the response exposes it with
 * `Access-Control-Expose-Headers`. Any failure, including an error status
 * or a missing, repeated or invalid host, is a {@link NetworkError}, except that a
 * fetch that stops because `signal` aborted rejects with the signal's
 * reason. A nonce that isn't a challenge is a {@link ConfigurationError}.
 */
export async function fetchRouterAttestationFrom(base: string, nonce: Uint8Array, exclude: readonly string[], fetchImpl: Fetch, signal?: AbortSignal): Promise<RouterAttestation> {
  if (nonce.length !== NONCE_SIZE) throw new ConfigurationError(`nonce must be ${NONCE_SIZE} bytes, got ${nonce.length}`);
  const target = routerAttestationURL(base, nonce, exclude);
  try {
    const response = await getFollowingRedirects(target, fetchImpl, signal);
    if (response.status > 299) {
      await response.body?.cancel();
      throw new Error(`HTTP GET ${target}: ${response.status} ${response.statusText}`);
    }
    const host = response.headers.get(ROUTER_HOST_HEADER) ?? "";
    try {
      checkRouterHost(host);
    } catch (err) {
      // The body is never read, so its stream and connection are released.
      await response.body?.cancel();
      throw err;
    }
    const document = await readBounded(response, MAX_ATTESTATION_BYTES, "router attestation document");
    return { host, document };
  } catch (err) {
    // The caller's cancellation passes through, with no category.
    if (signal?.aborted) throw signal.reason;
    throw new NetworkError(messageOf(err), { cause: err });
  }
}
