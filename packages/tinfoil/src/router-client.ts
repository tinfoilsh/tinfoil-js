/**
 * An HTTP client whose requests reach only the attested router it discovered:
 * the first candidate router that passes verification, and otherwise
 * inference.tinfoil.sh. Candidates come from Tinfoil's router endpoint, or
 * from the `fetchRouterAttestation` option, each together with its
 * attestation document for a fresh nonce; a candidate that fails
 * verification is excluded from the next fetch. A fetch that fails ends
 * discovery with the fallback, as do 30 seconds of discovery. Discovery runs
 * again each time a client is created; the client verifies its router again
 * by itself, without discovery, when the verification expires or is
 * rejected.
 */
import type { VerificationReport } from "@tinfoilsh/verifier";
import { attestedFetch, buildVerifier, checkFetcher, modeFor, resolveTransport, type EnclaveClientSeams } from "./enclave-client.js";
import { ConfigurationError } from "./errors.js";
import { resolveUserCacheSecret } from "./internal/cachesecret.js";
import { registerRoute } from "./internal/api-path.js";
import { asyncDispose } from "./internal/dispose.js";
import { discoverRouter } from "./internal/router.js";
import type { KeyedTransport } from "./internal/transport/transport.js";
import { registerWebSocketAccess } from "./internal/websocket.js";
import type { CallOptions, Fetch, RouterOptions, VerificationAttempt } from "./options.js";

/** @internal Seams for tests: the enclave client's, and the fetch for Tinfoil's router endpoint. */
export interface RouterClientSeams extends EnclaveClientSeams {
  readonly routerFetch?: Fetch;
  /** Resolves the cache secret when the option is empty. */
  readonly resolveSecret?: (explicit: string | undefined) => string;
}

/** Only this module holds the token the constructor requires, so untyped code that calls it is refused. */
const TOKEN: unique symbol = Symbol("RouterHTTPClient");

/** Calls the private constructor; the class assigns it, as the only place the constructor can be called. */
let construct: (transport: KeyedTransport, baseURL: string, fetchImpl: Fetch) => RouterHTTPClient;

/** @internal The factory with its test seams; {@link RouterHTTPClient.create} is this without them. */
export async function createRouterHTTPClient(options: RouterOptions, seams: RouterClientSeams): Promise<RouterHTTPClient> {
  const resolved = resolveTransport(options.transport, seams.globals);
  checkFetcher("fetchAttestation", options.fetchAttestation);
  checkFetcher("fetchRouterAttestation", options.fetchRouterAttestation);
  // Resolved before discovery, so a failure to generate it leaves nothing open.
  const secret = (seams.resolveSecret ?? resolveUserCacheSecret)(options.userCacheSecret);
  const verifier = await buildVerifier(undefined, options.policy, seams);
  const transport = await discoverRouter({
    verifier,
    verificationCheck: options.verificationCheck,
    onVerificationAttempt: options.onVerificationAttempt,
    mode: modeFor(resolved, seams),
    signal: options.signal,
    fetchAttestation: options.fetchAttestation,
    fetchRouterAttestation: options.fetchRouterAttestation,
    routerFetch: seams.routerFetch,
    documentFetch: seams.documentFetch,
    clock: seams.clock,
    nonce: seams.nonce,
    sleep: seams.sleep,
  });
  const host = transport.enclave().host();
  const proxyURL = resolved.proxyURL;
  const client = construct(
    transport,
    proxyURL !== "" ? proxyURL : `https://${host}/`,
    attestedFetch(transport, host, proxyURL, secret),
  );
  registerWebSocketAccess(client, transport, seams.tls ?? {});
  // Discovery leaves its fallback unverified. A verification that the
  // signal cuts short goes on inside the transport, so the transport is
  // closed when the client isn't returned: what that verification binds
  // when it finishes is then released instead of kept by a client no one
  // holds.
  try {
    await client.ensureVerified({ signal: options.signal });
  } catch (err) {
    await client.close();
    throw err;
  }
  return client;
}

/**
 * An HTTP client bound to the attested router it discovered; see the module
 * header. The constructor is private: type-checked code cannot call it, and
 * a call from untyped code is refused at runtime. Clients come from
 * {@link RouterHTTPClient.create}, and from the factories built over it:
 * `createClient` from `tinfoil/openai` and the AI SDK provider. An
 * `OpenAIClient` from `tinfoil/openai` can be built over one.
 */
export class RouterHTTPClient {
  /** As {@link EnclaveHTTPClient.fetch}. */
  readonly fetch: Fetch;
  /** Where requests go: the EHBP proxy, or the router's own origin. Always ends with `/`, so a relative path resolves against it with `new URL(path, client.baseURL)`. */
  readonly baseURL: string;
  /** The host of the verified router, even when `baseURL` is a proxy. */
  readonly enclave: string;
  readonly #transport: KeyedTransport;

  private constructor(token: typeof TOKEN, transport: KeyedTransport, baseURL: string, fetchImpl: Fetch) {
    if (token !== TOKEN) throw new ConfigurationError("RouterHTTPClient is created with RouterHTTPClient.create");
    this.#transport = transport;
    this.fetch = fetchImpl;
    this.baseURL = baseURL;
    this.enclave = transport.enclave().host();
    registerRoute(this, "router");
    // The client's state lives in the transport; the client itself never changes once created.
    Object.freeze(this);
  }

  static {
    construct = (...parts) => new RouterHTTPClient(TOKEN, ...parts);
  }

  /**
   * A client for the discovered router. Options are checked before any
   * network I/O; the router is verified before the client is returned.
   * When the signal aborts, the promise rejects with its reason rather than
   * fall back. When
   * the user cache secret option is empty, the client uses the secret that is
   * generated once for the current runtime: the process, or the page in a
   * browser. When that secret can't be generated, because
   * `crypto.getRandomValues` throws, the promise rejects with that error
   * unchanged, before any network I/O.
   */
  static create(options?: RouterOptions): Promise<RouterHTTPClient> {
    return createRouterHTTPClient(options ?? {}, {});
  }

  /**
   * The report of the verification of the router that the client chose that
   * its requests are bound to now, without network I/O, or undefined, as
   * {@link EnclaveHTTPClient.currentVerification} describes.
   */
  currentVerification(): VerificationReport | undefined {
    return this.#transport.currentVerification();
  }

  /**
   * The outcome of the most recent attempt to verify the router that the
   * client chose, as {@link EnclaveHTTPClient.lastVerificationAttempt}
   * describes. The routers that discovery tried and skipped are reported
   * only to the `onVerificationAttempt` option.
   */
  lastVerificationAttempt(): VerificationAttempt | undefined {
    return this.#transport.lastVerificationAttempt();
  }

  /** The report of a verification valid now, verifying first only if the cached one has expired or been rejected. */
  ensureVerified(options?: CallOptions): Promise<VerificationReport> {
    return this.#transport.ensureVerified(options?.signal);
  }

  /**
   * Verifies the same router again even if the cached verification is still
   * valid, without discovering a router again. A failure is handled as
   * {@link EnclaveHTTPClient.reverify} handles it: an {@link AttestationError}
   * discards the cached verification, so the next request verifies again,
   * while any other failure keeps a cached verification that is still valid.
   */
  reverify(options?: CallOptions): Promise<VerificationReport> {
    return this.#transport.reverify(options?.signal);
  }

  /** Releases what the client holds and refuses further use, as {@link EnclaveHTTPClient.close} does. */
  async close(): Promise<void> {
    this.#transport.close();
  }

  /** Closes the client at the end of an `await using` block; see {@link close}. */
  [asyncDispose](): Promise<void> {
    return this.close();
  }
}
