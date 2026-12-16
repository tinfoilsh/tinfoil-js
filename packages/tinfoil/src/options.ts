/**
 * The options the clients take, and the types their facts are reported in.
 * Every client checks its options before any network I/O, so a misconfigured
 * client fails at creation rather than on its first request.
 */
import type { Policy, VerificationReport, VerifiedFacts } from "@tinfoilsh/verifier";
import type { TinfoilError } from "./errors.js";

export type { ArtifactTrust, EmbeddedArtifacts, EndorsedArtifacts, Policy } from "@tinfoilsh/verifier";
import type { ClientOptions as WsClientOptions } from "ws";

/**
 * A client's `fetch`: the call signature of the global `fetch`, bound to the
 * client's attested transport, so it can be handed to any library that takes
 * a `fetch`. It is declared from the global so it follows the `fetch` of the
 * caller's own typings; a function with this signature is assignable to
 * `typeof fetch` wherever that is a plain function type.
 */
export type Fetch = (...args: Parameters<typeof globalThis.fetch>) => ReturnType<typeof globalThis.fetch>;

/**
 * How a client protects its traffic to an enclave: {@link TLS} or
 * {@link EHBP}, told apart by `kind`. Undefined selects the platform's
 * default: `{ kind: "tls" }` on Node, Bun 1.4.0 or later and Deno 2.9.0 or
 * later, which check a connection before they send over it, and
 * `{ kind: "ehbp" }` in browsers, on an older Bun or Deno, and where the
 * runtime's TLS library lacks the hybrid key exchange that {@link TLS}
 * requires. `{ kind: "tls" }` is a {@link ConfigurationError} where the
 * platform can't pin a connection as {@link TLS} requires, and so is an
 * unknown `kind`.
 */
export type Transport = TLS | EHBP;

/**
 * Pins each connection to the attested TLS key. It protects the whole
 * request and response, and needs a direct connection to the enclave, so it
 * takes no URL: requests go to the enclave's own HTTPS origin.
 *
 * Each pinned connection offers TLS 1.3 only, and only the hybrid
 * post-quantum key exchange groups `X25519MLKEM768`, `SecP256r1MLKEM768`
 * and `SecP384r1MLKEM1024`, in that order, leaving out those that the
 * runtime's TLS library lacks (Bun offers only `X25519MLKEM768`). Against a
 * server that doesn't accept TLS 1.3 with one of these groups, the
 * handshake fails with a {@link NetworkError} before the request is sent.
 * A runtime whose TLS library lacks `X25519MLKEM768`, such as a Node linked
 * against an OpenSSL older than 3.5, can't use this transport: choosing it
 * there is a {@link ConfigurationError} at construction, and the default
 * there is EHBP. Deno applies the TLS version but not the groups, so on
 * Deno a pinned connection offers Deno's default groups, classical ones
 * included. The settings are the connection's own: the client doesn't
 * change the process-wide TLS defaults, and a weaker default doesn't apply
 * to a pinned connection.
 */
export interface TLS {
  readonly kind: "tls";
}

/**
 * Seals request and response bodies to the attested HPKE key, so that they
 * stay private through a proxy. The method, URL and headers aren't sealed,
 * and neither is a request without a body or its response. It refuses
 * protocol upgrades and CONNECT tunnels, because nothing after the handshake
 * would be sealed.
 */
export interface EHBP {
  readonly kind: "ehbp";
  /**
   * A proxy that forwards requests to the enclave, and that requests are
   * sent to; undefined or "" sends them directly to the enclave. Its path, if
   * any, is where the proxy is mounted, not the API path: an OpenAI client
   * joins its API path under it. Requests to the proxy carry
   * `X-Tinfoil-Enclave-Url` so that it can forward them. The proxy must use
   * HTTPS, since EHBP doesn't seal headers such as the API key; `http://` is
   * accepted only when its host is localhost or a loopback IP address. A URL
   * with a username or password, a query or a fragment, even an empty one,
   * is a {@link ConfigurationError}, and so is an enclave client's proxy on
   * the enclave's own origin, which is no proxy: leave it unset to connect
   * directly.
   */
  readonly proxyURL?: string;
  /**
   * The network implementation that sends the sealed requests, for a native
   * HTTP bridge or a trusted relay. It receives each request after its body
   * is sealed, and the response that it returns is opened by the client; a
   * request without a body passes through it unsealed, as EHBP leaves it.
   * The method, URL and headers aren't sealed, so a relay sees them, the API
   * key included. Attestation documents and candidate routers are fetched
   * with the runtime's fetch unless `fetchAttestation` or
   * `fetchRouterAttestation` is set. Undefined selects the runtime's fetch.
   */
  readonly fetch?: Fetch;
}

/**
 * Obtains the attestation document of an enclave for a challenge nonce, in
 * place of the client's direct fetch from the enclave; {@link attestationRelay}
 * returns one that fetches through a relay. `host` is the enclave's host,
 * with an optional port, and `nonce` is the fresh 32-byte challenge that the
 * document must answer. The client verifies whatever it returns as it
 * verifies a document that it fetched itself, so a fetcher isn't trusted: it
 * can make verification fail, but it can't make an enclave pass that
 * wouldn't pass otherwise.
 *
 * A client calls it for every verification that fetches a document: when
 * it is created, whenever it verifies again after an expiry or a key
 * rotation, and, on the router route, for the fallback. On the router
 * route, the documents of the candidates that discovery tries come with
 * each candidate instead (see {@link RouterAttestationFetcher}).
 * `signal` ends after 30 seconds. A verification can serve many requests,
 * so it isn't any one caller's: a caller's cancellation ends only that
 * caller's wait, and the fetch goes on until it settles or the 30 seconds
 * pass. The client stops waiting when `signal` ends, even if the fetcher
 * ignores it. A thrown
 * error is reported as a {@link NetworkError} that wraps it, unless it
 * already is an SDK error. It may be called concurrently.
 */
export type AttestationFetcher = (host: string, nonce: Uint8Array, options: { readonly signal: AbortSignal }) => Promise<Uint8Array>;

/**
 * A candidate router and its attestation document, which a
 * {@link RouterAttestationFetcher} returns.
 */
export interface RouterAttestation {
  /** The router's host, with its port when it has one. */
  readonly host: string;
  /** The router's attestation document for the nonce, exactly as the router served it. */
  readonly document: Uint8Array;
}

/**
 * Obtains a candidate router for router discovery together with that
 * router's attestation document, in place of the client's fetch from
 * `https://atc.tinfoil.sh/router-attestation`;
 * {@link routerAttestationRelay} returns one that fetches through a relay.
 *
 * Discovery calls it with a fresh 32-byte challenge `nonce` for each
 * candidate, and with the hosts that it has rejected so far in `exclude`, in
 * the order that it rejected them. It resolves to the host of a router that
 * `exclude` doesn't name, and that router's document for `nonce`. The host
 * is the router's one spelling: a DNS name or IPv4 address (labels of ASCII
 * letters, digits and `-`, separated by single dots, with no trailing dot;
 * a name whose last label is all digits or begins with `0x` must be an IPv4
 * address in dotted-decimal form, with no leading zero)
 * or a bracketed IPv6 address in its canonical RFC 5952 form, compared
 * without regard to case, with no zone and not IPv4-mapped, optionally
 * followed by `:` and a port from 1 to 65535 with no leading zero, other
 * than the default 443, which is left out. Discovery verifies the document against `nonce` as the
 * document of that host, so the fetcher only proposes a candidate: it can
 * make verification fail, but it can't make a router pass that wouldn't
 * pass otherwise. A router that fails verification is excluded from the
 * next call. A thrown error, a host in any other form, a host that was
 * excluded, or a document that isn't a `Uint8Array` of at most 32 MiB ends
 * discovery with the fallback, inference.tinfoil.sh, and isn't reported.
 * The fallback, and the chosen router whenever the client verifies it
 * again, are verified through the client's `fetchAttestation`, or directly,
 * never through this fetcher.
 *
 * An attestation document doesn't name the host that serves it, so the
 * fetcher is trusted not to pair a host with another router's document:
 * with EHBP, such a host would receive the request headers, including the
 * API key, although not the sealed bodies. With TLS, it could only pass the
 * connection through to the router that the document attests.
 *
 * `signal` ends when the caller's signal does, after 30 seconds, or when
 * discovery's own 30-second deadline passes, and discovery stops waiting
 * when it ends, even if the fetcher ignores it. When the caller's signal
 * aborts, discovery rejects with its reason rather than fall back.
 */
export type RouterAttestationFetcher = (nonce: Uint8Array, exclude: readonly string[], options: { readonly signal: AbortSignal }) => Promise<RouterAttestation>;

/**
 * Called with the verified facts of each verification that passes the
 * verifier, before the client uses the enclave's keys: when the client is
 * created and whenever it verifies again. It never sees a failed
 * verification. Throw to reject the enclave; verification then fails with
 * an {@link AttestationError} wrapping the thrown value and isn't retried.
 * Requests wait while it runs, so keep it fast; it may run concurrently.
 */
export type VerificationCheck = (facts: VerifiedFacts) => void | Promise<void>;

/**
 * The outcome of one attempt to verify an enclave: the report of a
 * verification that passed, or the error that the client reported for an
 * attempt that failed. Exactly one of `report` and `error` is set, so
 * `if (attempt.error)` tells them apart.
 *
 * The error is the categorised error that the client threw or would have
 * thrown, such as a {@link NetworkError} for a failed attestation fetch,
 * which has no report. When the verifier rejected the document, the error
 * is an {@link AttestationError} whose `cause` chain holds the verifier's
 * `VerificationError`, which `tinfoil` re-exports, and that error's
 * `report` shows the step that failed and the partial facts. Every report
 * names the host that the client contacted in `metadata.host`, which is not
 * attested. A report is for showing or logging what happened; only the
 * client decides whether it admits requests.
 */
export type VerificationAttempt = { readonly report: VerificationReport; readonly error?: undefined } | { readonly report?: undefined; readonly error: TinfoilError };

/**
 * Called once for every attempt to verify an enclave, whether it passed or
 * failed: the first verification, a retry, a re-verification after an
 * expiry or a key rotation, an explicit `reverify`, each router that
 * discovery tries, and each gateway replica. It is called once the
 * verification that made the attempt is over, so that an attempt that was
 * retried is reported together with its retry, in order.
 * `host` is the enclave that the attempt verified, and `attempt` is its
 * outcome, the same {@link VerificationAttempt} that `lastVerificationAttempt()`
 * returned once the attempt was decided: `attempt.report` is set for a
 * verification that passed, and `attempt.error` for one that failed. The
 * type narrows on either, so that in `if (attempt.report) ...; else
 * attempt.error.category`, the error is a `TinfoilError`. The attempt is
 * frozen and its report is a copy that no one else holds, so that a
 * callback can store or forward the attempt as it is.
 *
 * A verification that concurrent requests share is one attempt. A
 * verification that passes after the client was closed is abandoned before
 * it is used, so it has no outcome: it isn't reported and doesn't change
 * `lastVerificationAttempt()`. A caller whose signal aborts only stops
 * waiting, and the attempt runs on to its outcome; but a factory whose
 * signal aborts closes the client that it was creating, so the same rule
 * applies to the attempt that it abandons.
 *
 * It is called without any of the client's state held, so it may call the
 * client, for example `lastVerificationAttempt()`, which returns the most recent
 * attempt: for an attempt that was retried, that is already its retry. It
 * returns nothing and can't change the attempt's outcome; a decision about
 * trust belongs in a {@link VerificationCheck}. A value that it throws
 * doesn't change the attempt's outcome or reach any caller waiting for the
 * attempt, and later attempts are still reported: the client catches it
 * and rethrows it asynchronously, to the runtime's handler for uncaught
 * errors.
 */
export type OnVerificationAttempt = (host: string, attempt: VerificationAttempt) => void;

/**
 * The options of one call on a client, such as `ensureVerified` or
 * `reverify`. Any setting a call takes later is a field here rather than a
 * parameter, so callers that pass none are unaffected.
 */
export interface CallOptions {
  /**
   * Stops the call waiting and rejects it with the signal's reason. A
   * verification that other callers share keeps running.
   */
  readonly signal?: AbortSignal;
}

/**
 * The `ws` client settings that a pinned connection owns, so that a caller
 * that sets one gets a {@link ConfigurationError}: those that choose the
 * peer, check its certificate, set the TLS version, the key exchange groups
 * or the TLS context, or shape the handshake's headers (`headers` itself,
 * `origin` and `auth`, which become headers, and `finishRequest`, which
 * hands the caller the request), and `protocol`, the request's URL scheme.
 */
export type ReservedWsOption =
  | "agent"
  | "createConnection"
  | "followRedirects"
  | "session"
  | "socket"
  | "servername"
  | "pskCallback"
  | "checkServerIdentity"
  | "rejectUnauthorized"
  | "ca"
  | "minVersion"
  | "maxVersion"
  | "ecdhCurve"
  | "secureProtocol"
  | "secureOptions"
  | "secureContext"
  | "auth"
  | "headers"
  | "origin"
  | "finishRequest"
  | "protocol";

/** The `ws` client settings that a caller may set: the library's own, less the {@link ReservedWsOption}s. */
export type WsOptions = Readonly<Omit<WsClientOptions, ReservedWsOption>>;

/** Configures a WebSocket opened by {@link createWebSocket}. */
export interface WebSocketOptions {
  /** The subprotocols offered in the handshake. */
  readonly protocols?: string | readonly string[];
  /** Headers sent with the handshake, such as `Authorization`. */
  readonly headers?: Readonly<Record<string, string>>;
  /**
   * Settings for the `ws` client on Node, such as `perMessageDeflate` or
   * `maxPayload`. A setting that would change which peer is connected to,
   * how its certificate is checked, the TLS version or key exchange groups
   * that the connection offers (`minVersion`, `maxVersion`, `ecdhCurve`,
   * `secureProtocol`, `secureOptions` and `secureContext`), or the
   * handshake's headers (`headers`, `origin`, `auth` and `finishRequest`),
   * or `protocol`, is a
   * {@link ConfigurationError}, raised before anything is sent: the
   * handshake's headers, `Origin` and `Authorization` included, come from the
   * top-level `headers`, and its subprotocols from `protocols`. Bun's
   * WebSocket takes no such settings, so any setting here is a
   * {@link ConfigurationError} on Bun.
   */
  readonly wsOptions?: WsOptions;
  /** Aborts the verification the call performs before connecting. */
  readonly signal?: AbortSignal;
}

/** Configures a realtime session opened by {@link createRealtimeWebSocket}. */
export interface RealtimeOptions {
  /** The realtime model to start a session with. */
  readonly model: string;
  /**
   * As {@link WebSocketOptions.wsOptions}, except that there is no
   * top-level `headers` or `protocols`: the session authenticates with the
   * client's credential, and takes no other headers.
   */
  readonly wsOptions?: WsOptions;
  /** Aborts the verification the call performs before connecting. */
  readonly signal?: AbortSignal;
}

/** How long a listener added to a {@link PinnedWebSocket} stays. */
export interface WebSocketListenerOptions {
  /** Removes the listener after its first call. */
  readonly once?: boolean;
  /**
   * Removes the listener when the signal aborts. A signal that has already
   * aborted adds no listener at all.
   */
  readonly signal?: AbortSignal;
}

/**
 * A WebSocket whose connection is pinned to the attested TLS key, in the
 * CONNECTING state when returned. A pin failure surfaces as an `error`
 * event whose error is an {@link AttestationError}; a failure of the
 * runtime's own certificate check surfaces as that runtime's error. Either
 * makes the client verify again before its next connection. The socket
 * supports the standard event-target API, with the `once` and `signal`
 * listener options on every runtime; on Node it is a `ws` WebSocket and
 * also supports that library's `on` listeners.
 */
export interface PinnedWebSocket {
  readonly readyState: number;
  readonly url: string;
  readonly protocol: string;
  send(data: string | ArrayBufferLike | ArrayBufferView): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: (event: unknown) => void, options?: WebSocketListenerOptions): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void, options?: WebSocketListenerOptions): void;
  addEventListener(type: "error", listener: (event: { readonly error?: unknown; readonly message?: string }) => void, options?: WebSocketListenerOptions): void;
  addEventListener(type: "close", listener: (event: { readonly code: number; readonly reason: string }) => void, options?: WebSocketListenerOptions): void;
  removeEventListener(type: "open", listener: (event: unknown) => void): void;
  removeEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  removeEventListener(type: "error", listener: (event: { readonly error?: unknown; readonly message?: string }) => void): void;
  removeEventListener(type: "close", listener: (event: { readonly code: number; readonly reason: string }) => void): void;
}

/**
 * Configures an {@link EnclaveHTTPClient}. It has no prompt-cache option:
 * an enclave client sends request bodies as they are, and never adds or
 * changes a `user_cache_secret` member. A caller that points one at
 * Tinfoil's router and wants a scoped prompt cache sets that member in each
 * request body.
 */
export interface EnclaveOptions {
  /**
   * How requests to the enclave are protected: {@link TLS} or {@link EHBP}.
   * Undefined selects the platform's default: `{ kind: "tls" }` on Node,
   * Bun 1.4.0 or later and Deno 2.9.0 or later, which check a connection
   * before they send over it, and `{ kind: "ehbp" }` in browsers, on an
   * older Bun or Deno, and where the runtime's TLS library lacks the hybrid
   * key exchange that {@link TLS} requires. `{ kind: "tls" }` is a
   * {@link ConfigurationError} where the platform can't pin a connection as
   * {@link TLS} requires: in a browser, on a Bun older than 1.4.0 or a Deno
   * older than 2.9.0, and without that key exchange.
   */
  readonly transport?: Transport;
  /**
   * The verification policy, as plain data; undefined selects the defaults.
   * The client builds its verifier from the trust argument and this policy,
   * so an invalid field is a {@link ConfigurationError}.
   */
  readonly policy?: Policy;
  readonly verificationCheck?: VerificationCheck;
  /** Called with the outcome of each attempt to verify the enclave; see {@link OnVerificationAttempt}. */
  readonly onVerificationAttempt?: OnVerificationAttempt;
  /**
   * How the client obtains each attestation document; undefined fetches it
   * directly from the enclave. Use {@link attestationRelay} to fetch through
   * a relay, or a function of your own; see {@link AttestationFetcher}.
   */
  readonly fetchAttestation?: AttestationFetcher;
  /** Aborts the verification the factory performs before it returns. */
  readonly signal?: AbortSignal;
}

/** Configures a {@link RouterHTTPClient}. */
export interface RouterOptions {
  /**
   * How requests to the router are protected: {@link TLS} or {@link EHBP}.
   * An EHBP proxy forwards requests to the router that discovery chooses.
   * Undefined selects the platform's default: `{ kind: "tls" }` on Node,
   * Bun 1.4.0 or later and Deno 2.9.0 or later, which check a connection
   * before they send over it, and `{ kind: "ehbp" }` in browsers, on an
   * older Bun or Deno, and where the runtime's TLS library lacks the hybrid
   * key exchange that {@link TLS} requires. `{ kind: "tls" }` is a
   * {@link ConfigurationError} where the platform can't pin a connection as
   * {@link TLS} requires: in a browser, on a Bun older than 1.4.0 or a Deno
   * older than 2.9.0, and without that key exchange.
   */
  readonly transport?: Transport;
  /**
   * The verification policy, as plain data; undefined selects the defaults.
   * The router's config trust is fixed to its repository.
   */
  readonly policy?: Policy;
  /**
   * Called for each router tried during discovery and whenever the client
   * verifies again. A rejection during discovery excludes that router and
   * obtains another candidate; otherwise it fails verification as for an
   * enclave client.
   */
  readonly verificationCheck?: VerificationCheck;
  /**
   * Called with the outcome of each attempt to verify a router: each router
   * that discovery tries, the fallback, and the chosen router whenever it is
   * verified again, each with its own host. See {@link OnVerificationAttempt}.
   */
  readonly onVerificationAttempt?: OnVerificationAttempt;
  /**
   * How the client obtains the attestation documents of the fallback and of
   * the chosen router whenever it verifies it again; undefined fetches them
   * directly from the router. The documents of the candidates that
   * discovery tries come from `fetchRouterAttestation` instead. See
   * {@link AttestationFetcher}.
   */
  readonly fetchAttestation?: AttestationFetcher;
  /**
   * How the client obtains each candidate router together with its
   * attestation document; undefined fetches them from
   * `https://atc.tinfoil.sh/router-attestation`. Use
   * {@link routerAttestationRelay} to fetch through a relay, or a function
   * of your own; see {@link RouterAttestationFetcher}. Discovery runs on its
   * candidates as on Tinfoil's: it verifies each one, excludes the ones that
   * fail from the next fetch, and falls back to inference.tinfoil.sh.
   */
  readonly fetchRouterAttestation?: RouterAttestationFetcher;
  /**
   * The default prompt-cache scope. A non-empty `user_cache_secret` string
   * in a request's JSON body overrides it. The secret is never sent: a
   * request's body carries two values that are derived from it and from
   * nothing else, not from the credential either, so give one secret only
   * to requests that may share a prompt cache. Undefined or empty selects a
   * random secret that is generated in memory once for the current runtime
   * (the process, or the page in a browser) and shared by every client in
   * it, so prompt-cache hits aren't shared across processes; pass a secret here to keep one that is stable across
   * processes or machines. The SDK reads no environment variable or file
   * for it. Use an opaque random value, not a raw user ID or API key.
   */
  readonly userCacheSecret?: string;
  /** Aborts discovery and the verification the factory performs before it returns. */
  readonly signal?: AbortSignal;
}

/**
 * Pins a model to the config registry project
 * `tinfoil-inference/name[@revision][@sha256:digest]` that its replicas
 * attest through, or, deprecated, to the GitHub repository
 * `tinfoilsh/name[@tag][@sha256:digest]`. A pin names exactly one of them,
 * and its own namespace only: a replica that attests through the other
 * namespace under the same name doesn't satisfy it.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface ModelPin {
  /**
   * The config registry project that the model's replicas are verified
   * against, with any revision and digest that they must match.
   */
  readonly project?: string;
  /**
   * The GitHub repository that the model's replicas are verified against.
   *
   * @deprecated A repository pin matches only repository (v2) collateral,
   * and Tinfoil's model enclaves attest through `tinfoil-inference/`
   * config registry projects. Use {@link ModelPin.project}; `repo` will be
   * removed together with support for repository collateral.
   */
  readonly repo?: string;
  /**
   * The pin's policy: undefined inherits {@link GatewayOptions.policy}, and a
   * policy replaces it entirely, so an unset field takes the SDK's default
   * rather than the gateway's.
   */
  readonly policy?: Policy;
}

/**
 * One model's untrusted repository, config registry project and replica hosts from a gateway catalog.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface CatalogEntry {
  readonly repo: string;
  /** Absent or "" names none. */
  readonly project?: string;
  readonly hosts: readonly string[];
}

/**
 * Model name → untrusted repository, project and replica entry.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export type Catalog = ReadonlyMap<string, CatalogEntry>;

/**
 * A gateway replica that the client has tried to verify: the verification
 * that its requests are bound to now, if any, and its last attempt at
 * verification.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface ReplicaVerification {
  /** The replica's host in a catalog, or the label that a gateway that picks replicas names it by. */
  readonly host: string;
  /** The model names that requests through the replica named, sorted; they are not attested identities. */
  readonly models: readonly string[];
  /** The repository or project that the replica is verified against. */
  readonly reference: string;
  /** The model that the replica serves: a pinned one, or one served from the project that the gateway, or the catalog, names for it. */
  readonly pinnedModel: string;
  /**
   * The report of the replica's verification that requests are bound to now:
   * set while that verification is fresh and has not been discarded, and
   * undefined otherwise, as for an enclave client's `currentVerification()`.
   */
  readonly current: VerificationReport | undefined;
  /**
   * The replica's most recent attempt at verification, as
   * {@link VerificationAttempt} describes. A failed attempt replaces an
   * earlier success here, though `current` keeps that success while a
   * failure of a category other than {@link AttestationError} leaves it
   * valid.
   */
  readonly lastAttempt: VerificationAttempt;
}

/**
 * Configures a {@link GatewayHTTPClient}.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface GatewayOptions {
  /**
   * Pins models to config registry projects, or, deprecated, to
   * repositories. A model without a pin is served only from
   * the `tinfoil-inference` config registry project that the gateway, or
   * the `catalog`, names for it, which its replicas are verified against; a
   * request for any other model is a {@link ConfigurationError}, before
   * anything is verified or sealed.
   */
  readonly modelPins?: ReadonlyMap<string, ModelPin>;
  /** The policy for models without a pin and for pins that set none; undefined selects the defaults. It is checked even when every pin sets its own. */
  readonly policy?: Policy;
  /** Called with each replica's verified facts. A rejected replica is skipped for the next replica of the model. */
  readonly verificationCheck?: VerificationCheck;
  /** Called with the outcome of each attempt to verify a replica, with the replica's host; see {@link OnVerificationAttempt}. */
  readonly onVerificationAttempt?: OnVerificationAttempt;
  /** As for {@link RouterOptions.userCacheSecret}. */
  readonly userCacheSecret?: string;
  /**
   * The gateway's URL: its origin, or the URL that it is mounted under;
   * undefined selects Tinfoil's gateway, `https://inference-gateway.tinfoil.sh/`.
   * Its path, if any, is where the gateway is mounted, not the API path, as
   * for an EHBP `proxyURL`: the attestation fetches and an
   * `OpenAIClient`'s API path, `/v1/` by default, all join under it, whether
   * or not it ends with `/`, so that `https://gateway.example/tinfoil` sends
   * chat completions to `https://gateway.example/tinfoil/v1/chat/completions`.
   * It must use HTTPS, and a query string or fragment is a
   * {@link ConfigurationError}.
   */
  readonly url?: string;
  /**
   * When set, read on every request, and must return an immutable catalog:
   * the client picks each request's replica among the hosts that it lists,
   * whatever the request's credential. With undefined the gateway picks.
   * The client asks it for a replica, which comes with its attestation, when
   * it knows none for a request's model and `Authorization` header, verifies
   * the replica before it seals anything to it, and then uses the replicas
   * that the gateway names.
   */
  readonly catalog?: () => Catalog;
  /**
   * As {@link EHBP.fetch}: the network implementation that sends the
   * client's sealed requests to the gateway, which always uses EHBP. The
   * attestation documents are still fetched with the runtime's fetch, a
   * replica's first one together with the gateway's choice of it.
   */
  readonly fetch?: Fetch;
}
