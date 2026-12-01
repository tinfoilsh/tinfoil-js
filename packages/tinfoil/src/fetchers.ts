/**
 * Relay helpers for the `fetchAttestation` and `fetchRouterAttestation`
 * options: fetchers that reach an enclave's attestation document, and a
 * candidate router together with its document, through a relay, such as an
 * endpoint on the application's own origin that forwards each request. With an EHBP `proxyURL` on the same origin, a
 * client in a browser then contacts nothing else, as a strict content
 * security policy requires.
 */
import { ConfigurationError } from "./errors.js";
import { fetchRelayedDocument } from "./internal/fetch.js";
import { fetchRouterAttestationFrom } from "./internal/router.js";
import { normalizeBaseURL, validateBaseURL } from "./internal/transport/base-url.js";
import type { AttestationFetcher, Fetch, RouterAttestationFetcher } from "./options.js";

/** Configures a relay helper. */
export interface RelayOptions {
  /**
   * The fetch that sends the relay's requests; undefined selects the
   * runtime's fetch, looked up when each request is sent.
   */
  readonly fetch?: Fetch;
}

/** `url` checked under the route URL rules and ending with `/`; a bad one is a {@link ConfigurationError}. */
function relayBase(url: string, name: string): string {
  if (typeof url !== "string" || url === "") throw new ConfigurationError(`invalid ${name}: it must be a non-empty string`);
  validateBaseURL(url, name);
  return normalizeBaseURL(url);
}

/** The fetch that `options` select. */
function fetchOf(options: RelayOptions | undefined): Fetch {
  const given = options?.fetch;
  if (given !== undefined && typeof given !== "function") throw new ConfigurationError("the relay's fetch must be a function");
  return given ?? ((input, init) => fetch(input, init));
}

/**
 * An {@link AttestationFetcher} that fetches documents through the relay at
 * `url`. For each document it sends
 * `GET {url}/.well-known/tinfoil-attestation?nonce={nonce}&enclave={host}`,
 * where `nonce` is the challenge in lowercase hex and `host` is the enclave's
 * host, with its port when it has one, encoded as a query value. The path
 * joins under the path of `url`, whether or not that path ends with `/`. The
 * request carries the SDK identity headers that a direct fetch carries, and
 * nothing that identifies the caller, such as the API key. A `2xx`
 * response's body is the document; the fetch has the bounds of a direct
 * fetch: 30 seconds, 32 MiB, and no redirect to a URL that isn't HTTPS. The
 * relay isn't trusted: the client verifies each document that it returns.
 *
 * `url` must use HTTPS, or HTTP to localhost or a loopback IP address, and
 * must carry no user information, query or fragment, even an empty one; a
 * bad one is a {@link ConfigurationError}, thrown here, before any network
 * I/O. The relay forwards each request to
 * `https://{enclave}/.well-known/tinfoil-attestation?nonce={nonce}`, and
 * should forward only to the enclave hosts that the application expects.
 */
export function attestationRelay(url: string, options?: RelayOptions): AttestationFetcher {
  const base = relayBase(url, "attestation relay URL");
  const fetchImpl = fetchOf(options);
  return (host, nonce, { signal }) => fetchRelayedDocument(base, host, nonce, fetchImpl, signal);
}

/**
 * A {@link RouterAttestationFetcher} that fetches candidate routers through
 * the relay at `url`, which should forward each request to
 * `https://atc.tinfoil.sh/router-attestation` with the same query, and
 * return the status, the body and the `Tinfoil-Router-Host` header
 * unchanged. For each candidate it sends
 * `GET {url}/router-attestation?nonce={nonce}&exclude={hosts}`, the path
 * joined under the path of `url` as {@link attestationRelay} joins its own,
 * where `nonce` is the challenge in lowercase hex and `hosts` are the
 * excluded hosts, each encoded as a query value and joined by commas, with
 * `exclude` left out when there are none. The request carries the SDK
 * identity headers that a direct fetch carries, and nothing that identifies
 * the caller, such as the API key. A `2xx` response's body is the document
 * and its `Tinfoil-Router-Host` header the router's host, with the bounds
 * of a direct fetch: 30 seconds, 32 MiB, and no redirect to a URL that
 * isn't HTTPS. The host must be the router's one spelling, as
 * {@link RouterAttestationFetcher} describes. Any failure, including an
 * error status or a missing, repeated or invalid host, is a
 * {@link NetworkError}, except that the caller's
 * cancellation rejects with the signal's reason. The relay isn't trusted to
 * make a router pass verification; see {@link RouterAttestationFetcher} for
 * what it is trusted with.
 *
 * The header is read through the standard `Headers` API, so in a browser a
 * relay on another origin than the page must expose it with
 * `Access-Control-Expose-Headers: Tinfoil-Router-Host`, as Tinfoil's
 * endpoint does; without it, every fetch fails and discovery falls back.
 * `url` follows the rules of {@link attestationRelay}, checked here.
 */
export function routerAttestationRelay(url: string, options?: RelayOptions): RouterAttestationFetcher {
  const base = relayBase(url, "router attestation relay URL");
  const fetchImpl = fetchOf(options);
  return (nonce, exclude, { signal }) => fetchRouterAttestationFrom(base, nonce, exclude, fetchImpl, signal);
}
