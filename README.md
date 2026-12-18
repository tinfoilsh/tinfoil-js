# Tinfoil TypeScript Client

[![Build Status](https://github.com/tinfoilsh/tinfoil-js/actions/workflows/test.yml/badge.svg)](https://github.com/tinfoilsh/tinfoil-js/actions)
[![NPM version](https://img.shields.io/npm/v/tinfoil.svg)](https://npmjs.org/package/tinfoil)
[![Documentation](https://img.shields.io/badge/docs-tinfoil.sh-blue)](https://docs.tinfoil.sh/sdk/javascript-sdk)

A TypeScript client for verifiably private AI inference with Tinfoil. It wraps the [OpenAI Node client](https://github.com/openai/openai-node) with the same API. A client verifies the enclave's attestation before it is returned, and every request it sends is bound to the verified enclave: on Node and Bun the TLS connection is pinned to the attested key, and in browsers the request body is encrypted to the attested key with [EHBP](https://docs.tinfoil.sh/resources/ehbp), so only the verified enclave can read it. Works in Node (22.23.4+, 24.22.1+, or 26.12.1+), browsers, Electron, Bun (1.4.0+ for the pinned TLS connection; see below), and Deno (2.9.0+ for the pinned TLS connection), and supports the [Vercel AI SDK](https://sdk.vercel.ai/).

## Installation

```bash
npm install tinfoil
```

What to install depends on the entry point that you import:

| Entry point | Install |
|---|---|
| `tinfoil` (the attested HTTP clients and pinned WebSockets) and `tinfoil/unsafe` | `npm install tinfoil` |
| `tinfoil/openai` (the OpenAI client) | `npm install tinfoil openai` |
| `tinfoil/ai-sdk` (the Vercel AI SDK provider) | `npm install tinfoil ai @ai-sdk/openai-compatible` |

`openai`, `ai` and `@ai-sdk/openai-compatible` are optional peer dependencies, so installing `tinfoil` doesn't install them. `tinfoil/openai` imports `openai`, and `tinfoil/ai-sdk` imports `@ai-sdk/openai-compatible`; `ai` is what your own code calls with the provider. Importing either entry without its package fails with a module-not-found error that names the package.

## Quick Start

```typescript
import { createClient } from "tinfoil/openai";

// Discovers Tinfoil's inference router and verifies it before returning.
const client = await createClient({ apiKey: "<YOUR_API_KEY>" });

const completion = await client.chat.completions.create({
  messages: [{ role: "user", content: "Hello!" }],
  model: "gpt-oss-120b", // see https://docs.tinfoil.sh/models/chat
});
```

Router and enclave clients are async factories that verify before returning, and they verify again by themselves when the verification expires or the enclave's key changes. Gateway clients are async factories too, but verify a model's replica before its first request. `createClient` takes the OpenAI client's own options (except `baseURL` and `fetch`, which the attested transport owns) plus `bearerToken`, and returns an `OpenAIClient` with the same API as `new OpenAI(...)`, over a `RouterHTTPClient` created with the default options. For anything about the route itself, create the HTTP client and then an `OpenAIClient` over it:

```typescript
import { EnclaveHTTPClient, GatewayHTTPClient, RouterHTTPClient } from "tinfoil";
import { OpenAIClient } from "tinfoil/openai";

// One enclave, verified against a GitHub repository.
const enclave = await EnclaveHTTPClient.create("enclave.example.com", { kind: "repoPin", repo: "owner/name" });
const client = new OpenAIClient(enclave, { apiKey: "<YOUR_API_KEY>" });

// The discovered router, with a verification policy of your own.
const router = await RouterHTTPClient.create({ policy: { freshnessMaxAgeMs: 24 * 60 * 60 * 1000 } });

// Tinfoil's gateway, which seals each request to a verified replica of its model.
const gateway = await GatewayHTTPClient.create();
```

`new OpenAIClient(httpClient, options?)` takes an `EnclaveHTTPClient`, `RouterHTTPClient` or `GatewayHTTPClient` and does no network I/O. `options` are the OpenAI client's own options, with `bearerToken` and `apiPath` beside them, as in `new OpenAIClient(httpClient, { apiKey, apiPath: "/openai/v1/" })`; the client takes `apiPath` out before the rest reach the OpenAI client. It sets the OpenAI base URL itself, after your OpenAI options, so a `baseURL`, `OPENAI_BASE_URL` in the environment and `dataResidency` have no effect: the base URL is `apiPath` (`/v1/` when you leave it out; an empty `apiPath` is a `ConfigurationError`) joined under the HTTP client's `baseURL`: the EHBP proxy or the enclave's origin, or the gateway's `url`, which is the gateway's origin (`https://inference-gateway.tinfoil.sh/` by default) or the URL that it is mounted under, never the API path. A gateway mounted under a path serves its replica attestation and its attestation relay under that path too. A gateway client sends a request for the model list, a `GET` whose path ends with `/models`, to the gateway as it is, so `models.list()` returns the gateway's own list, which is not attested and doesn't decide what the client serves. An HTTP client's `close()` releases its pooled connections and refuses further use, and both kinds of client support `await using` (an OpenAI client closes the HTTP client under it).

### Trust, policy and transport

`EnclaveHTTPClient.create(host, trust, options?)` takes a required `trust`, which names who vouches for the config that the enclave runs, as one object told apart by `kind`:

| `trust` | Accepts |
|---|---|
| `{ kind: "repoPin", repo }` | v2 collateral for a GitHub repository `owner/name[@tag][@sha256:digest]` |
| `{ kind: "projectPin", project, registryIDs? }` | v3 collateral for a config registry project `org/project[@revision][@sha256:digest]`, endorsed by the public registry, or by exactly the `registryIDs` given (list `PUBLIC_REGISTRY_ID` from `@tinfoilsh/verifier` to keep it); an empty list is a `ConfigurationError` |
| `{ kind: "signedBy", keys, project? }` | v3 configs that your PEM-encoded P-256 `keys` sign, optionally for one `project` |
| `{ kind: "authorizedBy", authorize }` | v3 configs that your `authorize` callback accepts |
| `{ kind: "embeddedConfig", bytes, name? }` | v3 collateral for exactly these config bytes, which must be a JSON config |
| `{ kind: "eitherPin", repo, project }` | either of `repoPin` and `projectPin`, for the migration from v2 to v3 collateral |

The router's trust is fixed to its repository, and the gateway client takes optional `modelPins` instead, which maps each model name to a pin: a `tinfoil-inference/` config registry project, `{ project: "tinfoil-inference/<name>[@revision][@sha256:digest]" }`, and an optional `policy`. The model's replicas are verified against the complete reference, so that a revision or digest in it must match the replica's config. The gateway names the project, and may name the repository, that it serves a model from. When it names another project than the pin's, a request fails with an `AttestationError`, and when it names no usable `tinfoil-inference/` project, with a `ConfigurationError`, in both cases before anything is verified or sealed; a `repo` pin is held to the repository that the gateway names in the same way. A pin names its own namespace only: a replica that attests through a GitHub repository of the same name fails with an `AttestationError` before the request body is sent. A pin may instead name a `tinfoilsh/` GitHub repository as `repo`, but `repo` is deprecated: it matches only repository collateral, Tinfoil's model enclaves attest through `tinfoil-inference/` projects, and it will be removed together with support for repository collateral. A pin that names both `project` and `repo`, or neither, is a `ConfigurationError`. A gateway client serves the models that it has pins for, and a model without a pin only from the `tinfoil-inference` config registry project that the gateway names for it; a request or `ensureVerified` for any other model fails with a `ConfigurationError` before anything is verified or sealed. Every HTTP client takes `policy`, the verifier's policy as plain data: `pinnedRegisters`, `freshnessMaxAgeMs` and `artifacts` (`{ kind: "endorsedArtifacts", freshnessKeys? }` or `{ kind: "embeddedArtifacts", runtime?, platform?, freshnessKeys? }`). The enclave and router clients take `transport`: `{ kind: "tls" }`, which pins each connection to the attested key, or `{ kind: "ehbp", proxyURL?, fetch? }`, which seals request and response bodies to the attested key so that they stay private through a proxy. The default depends on the platform:

| Platform | Default `transport` | `{ kind: "tls" }` |
|---|---|---|
| Node with OpenSSL 3.5 or later (as every supported Node bundles); Bun 1.4.0 or later; Deno 2.9.0 or later | TLS | accepted |
| Browsers; Bun before 1.4.0; Deno before 2.9.0 | EHBP | a `ConfigurationError`, since the platform can't pin the connection |
| Node linked against an OpenSSL older than 3.5 | EHBP | a `ConfigurationError`, since its TLS library lacks the hybrid key exchange that a pinned connection requires (see below) |

A pinned connection, under the TLS transport or as a WebSocket, offers TLS 1.3 only, and only the hybrid post-quantum key exchange groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, in that order, leaving out those that the runtime's TLS library lacks. Against a server that doesn't accept TLS 1.3 with one of these groups, the handshake fails before anything is sent: a request rejects with a `NetworkError`, and a WebSocket reports the failure through its `error` event. The settings are the connection's own: the client doesn't change Node's process-wide TLS defaults, such as `tls.DEFAULT_MIN_VERSION`, and a weaker default that the application sets doesn't apply to a pinned connection. Every other connection that the client opens with the runtime's fetch, such as the attestation fetch, router discovery, a gateway's replica attestation and model list, and EHBP requests, keeps the runtime's default TLS settings: those connections carry public data that is verified by signature, bodies that EHBP seals, or a gateway's model list, which is public and which nothing relies on. What a request carries besides its body, which is its method, URL and headers, with its credential and, to a gateway, its model and cache hints, has the protection of those TLS settings alone.

On Node, the TLS transport and pinned WebSockets follow Node's environment proxy (`NODE_USE_ENV_PROXY=1`, `HTTPS_PROXY`); the proxy only tunnels the connection, so the pin still applies.

An enclave's document endorses its HPKE key as an `hpke` item, in the X25519 or the MLKEM768-X25519 format, and may endorse a second key as an `hpke-pq` item, in the MLKEM768-X25519 format only. EHBP seals bodies to the `hpke-pq` key when the document endorses one, and to the `hpke` key otherwise, with the KEM that the key's format names: DHKEM(X25519, HKDF-SHA256) for a key in the X25519 format, or the hybrid post-quantum MLKEM768-X25519 (X-Wing) for a key in the MLKEM768-X25519 format. It never takes the KEM, or a key, from the enclave's EHBP key discovery. An `hpke` key in any other format, or an `hpke-pq` key in any format but MLKEM768-X25519, is an `AttestationError` under either transport. A document without an `hpke` item gives EHBP no key, even when it endorses an `hpke-pq` key, so that it is an `AttestationError` under EHBP; the TLS transport doesn't need one. A hybrid key that EHBP would seal to and whose ML-KEM part fails the encapsulation key check of FIPS 203 is an `AttestationError` too: nothing is sealed to it, and the client doesn't fall back to the `hpke` key. Both KEMs are implemented in JavaScript, so that every supported runtime, browsers included, can seal to either key.

| Runtime | Pinned connections |
|---|---|
| Node 22.23.4+, 24.22.1+ or 26.12.1+, with its bundled OpenSSL 3.5 or later | TLS 1.3 with the three hybrid groups |
| Node linked against an OpenSSL older than 3.5, which lacks ML-KEM | no pinned connections: the default transport is EHBP, and `transport: { kind: "tls" }` and `createWebSocket` are a `ConfigurationError` |
| Bun 1.4.0+ (BoringSSL; pinned WebSockets from 1.4.4) | TLS 1.3 with `X25519MLKEM768`, the one hybrid group that BoringSSL implements |
| Deno 2.9.0+ | TLS 1.3 only, but the groups can't be restricted: Deno applies the TLS version and ignores the group setting, so a pinned connection offers Deno's default groups, which include `X25519MLKEM768` but also classical groups, and a server that accepts only classical groups is still reached |
| Browsers | not applicable: a browser can't pin a connection, so it uses EHBP |

The trust, the policy and the options are checked before any network I/O: an invalid value, or an unknown `kind`, is a `ConfigurationError`.

Never put `apiKey` in browser code: the OpenAI clients and the AI SDK provider refuse it outside Node and Bun, `dangerouslyAllowBrowser` or not. Route browser requests through a [proxy server](https://docs.tinfoil.sh/guides/proxy-server) that adds the key, and authenticate the browser with a token of your own:

```typescript
import { RouterHTTPClient } from "tinfoil";
import { OpenAIClient } from "tinfoil/openai";

const router = await RouterHTTPClient.create({ transport: { kind: "ehbp", proxyURL: "https://proxy.example.com/" } });
const client = new OpenAIClient(router, { bearerToken: "<SESSION_TOKEN>" });
```

### A page that contacts only your own origin

By default a client also fetches each enclave's attestation document directly from the enclave, and the router client fetches each candidate router together with its attestation document from `https://atc.tinfoil.sh/router-attestation`. A page under a strict content security policy, or one that shouldn't reveal its users' IP addresses to enclaves, can send all three kinds of request to your own origin instead:

```typescript
import { attestationRelay, RouterHTTPClient, routerAttestationRelay } from "tinfoil";
import { OpenAIClient } from "tinfoil/openai";

const router = await RouterHTTPClient.create({
  // Requests, with bodies sealed to the verified router's key.
  transport: { kind: "ehbp", proxyURL: "https://app.example/tinfoil/proxy" },
  // GET /tinfoil/.well-known/tinfoil-attestation?nonce=…&enclave=…
  fetchAttestation: attestationRelay("https://app.example/tinfoil"),
  // GET /tinfoil/router-attestation?nonce=…&exclude=…
  fetchRouterAttestation: routerAttestationRelay("https://app.example/tinfoil"),
});
const client = new OpenAIClient(router, { bearerToken: "<SESSION_TOKEN>" });
```

Your server implements three endpoints:

| Endpoint | Forwards to |
|---|---|
| The proxy (`proxyURL`) | The router named in the `X-Tinfoil-Enclave-Url` header, adding your API key. Forward only to the router hosts that you expect (Tinfoil's routers and `inference.tinfoil.sh`), since the header comes from the page and your API key goes wherever it names. Request and response bodies stay sealed |
| `{relay}/.well-known/tinfoil-attestation?nonce={hex}&enclave={host}` | `https://{host}/.well-known/tinfoil-attestation?nonce={hex}`, returning the body unchanged. Forward only to the enclave hosts that you expect, so that the relay isn't an open proxy |
| `{relay}/router-attestation?nonce={hex}[&exclude={hosts}]` | `https://atc.tinfoil.sh/router-attestation` with the same query, returning the status, the body and the `Tinfoil-Router-Host` header unchanged. A relay on another origin than the page must also send `Access-Control-Expose-Headers: Tinfoil-Router-Host`, as Tinfoil's endpoint does, since a browser hides any other response header from the page; without it, discovery falls back to `inference.tinfoil.sh` |

An attestation relay or a router attestation relay on another origin than the page also needs CORS for its requests to run at all: each of their requests is a `GET` that carries the `Tinfoil-SDK` and `Tinfoil-SDK-Version` headers, so the browser sends a preflight `OPTIONS` request first. Answer the preflight and the `GET` with `Access-Control-Allow-Origin` naming the page's origin, and the preflight with `Access-Control-Allow-Methods: GET` and `Access-Control-Allow-Headers: Tinfoil-SDK, Tinfoil-SDK-Version`. A proxy on another origin needs a CORS policy of its own, for the API's methods and every header that the client sends, including `Authorization`, `X-Tinfoil-Enclave-Url` and the EHBP headers. Endpoints on the page's own origin need none of this.

The relays aren't trusted to make anything pass: the client verifies every document that a relay returns, as it verifies one that it fetched itself: the document must answer the client's fresh nonce and pass the router's trust and policy. The router attestation relay only proposes candidates: discovery verifies each one, asks for another while excluding each router that fails, and falls back to `inference.tinfoil.sh` when a fetch fails or 30 seconds pass; when the caller's `signal` aborts, the client rejects with its reason instead. The chosen router's later verifications, and the fallback's, go through `fetchAttestation`. The proxy is trusted with what EHBP leaves unsealed: it sees the method, URL and headers of each request, including the page's bearer token, and adds your API key, so it is part of your own trusted server. One residual trust in the router source remains: a document doesn't name the host that served it, so the source, Tinfoil's endpoint or your relay, is trusted not to pair a host with another router's document; that host would then receive the request headers, including the bearer token, although not the sealed bodies. Relay URLs follow the proxy URL's rules: HTTPS, or HTTP only to localhost or a loopback address, with no user information, query or fragment; `attestationRelay` and `routerAttestationRelay` throw a `ConfigurationError` for a bad one when they are called. `fetchAttestation` and `fetchRouterAttestation` also take a function of your own: `(host, nonce, { signal }) => Promise<Uint8Array>` and `(nonce, exclude, { signal }) => Promise<{ host, document }>`. A `fetchRouterAttestation` function that throws, or that returns an invalid or excluded host, ends discovery with the fallback, and its error isn't reported. An `EnclaveHTTPClient` takes `fetchAttestation` too.

Browsers use the EHBP transport, the default and the only one available there. The package's type declarations are shared with the Node build, so a browser project type-checks a few names that throw a `ConfigurationError` when called: `createWebSocket` and `pinnedWebSocketOptions` (a verified WebSocket pins the server certificate, which browsers don't expose to scripts), `createRealtimeWebSocket` (a realtime session runs over such a WebSocket), and `transport: { kind: "tls" }` (the TLS transport pins the server certificate too; EHBP seals request and response bodies to the enclave's key instead).

Bun pins the TLS connection from Bun 1.4.0, the first release whose `fetch` checks the server certificate before it sends the request; on an older Bun the default transport is EHBP and `transport: { kind: "tls" }` is refused with a `ConfigurationError`. `createWebSocket` needs Bun 1.4.4 or later, the first release whose WebSocket runs the certificate check at all, and is refused on an older Bun before anything is sent. Bun's WebSocket takes none of the `ws` client's settings, so a non-empty `wsOptions` is a `ConfigurationError` there. `pinnedWebSocketOptions` and `createRealtimeWebSocket` hand settings to the `ws` library, which Bun replaces with its own WebSocket, so they are available on Node only.

Deno pins the TLS connection from Deno 2.9.0, the first release of the 2.9 LTS line, which the SDK supports for pinned connections: its Node compatibility layer runs the certificate check for both requests and WebSockets, and applies the TLS version that a connection asks for. On an older Deno the default transport is EHBP, and `transport: { kind: "tls" }` and `createWebSocket` are refused with a `ConfigurationError`.

**WebSockets from the `openai` package aren't pinned.** The `openai` package's WebSocket classes (`ResponsesWS`, `LiveWS` and its sideband and forks, `OpenAIRealtimeWS`, `OpenAIRealtimeWebSocket` and `OpenAIRealtimeTranslationWS`) take an OpenAI client and open their own WebSocket. Given a Tinfoil client, they connect to its base URL with its API key or bearer token, but without the TLS pin, so the connection isn't bound to the verified enclave. With an enclave or router client:

- For a realtime session, use `createRealtimeWebSocket` instead of `OpenAIRealtimeWS`. It always connects to the verified enclave, even when the client sends its requests through an EHBP proxy.
- For a WebSocket that you drive yourself, `createWebSocket` opens a raw pinned WebSocket to a path on the verified enclave. Pass the handshake's headers, such as `Authorization` or `Origin`, in its `headers` option and its subprotocols in `protocols`. Its `wsOptions` (and those of `createRealtimeWebSocket`) take the `ws` client's other settings, such as `perMessageDeflate` or `maxPayload`; a setting that the pinned connection owns (`headers`, `origin`, `auth`, `protocol`, `finishRequest`, those that choose the peer or check its certificate, such as `agent` or `ca`, and those that set the TLS version, the key exchange groups or the TLS context: `minVersion`, `maxVersion`, `ecdhCurve`, `secureProtocol`, `secureOptions` and `secureContext`) is a `ConfigurationError` that names it, raised before anything is sent.
- `ResponsesWS`, `LiveWS` and its sideband and forks, and `OpenAIRealtimeTranslationWS` have no Tinfoil replacement. On Node, pass them the pinned settings, for example `new ResponsesWS(client, await pinnedWebSocketOptions(client.httpClient))`. That pins the connection only when the HTTP client has no EHBP proxy, because the class connects to the client's base URL: then it connects to the enclave itself over `wss://`. Behind a proxy, the pinned handshake fails, because the proxy doesn't hold the enclave's key, and over an `http://` proxy there is no TLS to pin at all.

`OpenAIRealtimeWebSocket` uses the runtime's built-in WebSocket and can't be pinned. The gateway client offers no pinned WebSocket, so don't give it to any of these classes.

The request body is still encrypted to the verified enclave's key; the proxy only forwards it, to the enclave named in the `X-Tinfoil-Enclave-Url` header. A `proxyURL`'s path is where the proxy is mounted, not the API path: an `OpenAIClient` joins its `apiPath` (`/v1/` by default) under it, so `https://proxy.example.com/relay` and `https://proxy.example.com/relay/` both give `https://proxy.example.com/relay/v1/`. Multi-user services must scope prompt caches to each end user with the router client's `userCacheSecret` or a per-request `user_cache_secret`; an enclave client never adds one. A router or gateway client never sends the secret: on the endpoints that prefix-cache, which are chat completions, completions and responses, a request's JSON body carries two values that the client derives from it and from nothing else, in `user_cache_secret` and `cache_salt`, in place of any value that the caller wrote there. No credential enters them, so give one secret only to requests that may share a prompt cache. See [Prompt caching](https://docs.tinfoil.sh/sdk/prompt-caching).

### HTTP clients and lazy imports

If you supply your own API client and need only the verified HTTP transport, import from `tinfoil`. Its root entry exports the `RouterHTTPClient`, `EnclaveHTTPClient` and `GatewayHTTPClient` classes, their options, Tinfoil errors, catalog and session-recovery helpers, and the pinned WebSockets, and imports neither the OpenAI client nor the AI SDK. The package's browser mappings select the browser transport.

```typescript
import { RouterHTTPClient, type RouterOptions } from "tinfoil";

const options: RouterOptions = { transport: { kind: "ehbp" } };
const client = await RouterHTTPClient.create(options);
// Pass client.fetch to your API client, and close it when finished.
```

To defer downloading and evaluating the transport until a user needs it, dynamically import the same entry inside that action:

```typescript
const { RouterHTTPClient } = await import("tinfoil");
const client = await RouterHTTPClient.create({ transport: { kind: "ehbp" } });
```

A bundler can put this dynamic import in a separate chunk, provided the transport isn't also imported eagerly elsewhere in the application. `tinfoil/openai` is the OpenAI client's entry, and `tinfoil/ai-sdk` the AI SDK's.

### Custom network transport

The EHBP transport of `RouterHTTPClient.create` and `EnclaveHTTPClient.create` takes a `fetch`: a fetch-compatible network implementation that carries their sealed requests, for a native HTTP bridge (such as Tauri's) or a trusted relay. `GatewayHTTPClient.create`, which always uses EHBP, takes it as its `fetch` option, and the AI SDK provider's `createTinfoil` takes it in its `transport`. `createClient` takes only the OpenAI options, so it doesn't take it; build an `OpenAIClient` over an HTTP client instead.

```typescript
import { RouterHTTPClient } from "tinfoil";

// nativeFetch: a fetch-compatible function that sends the sealed requests.
const client = await RouterHTTPClient.create({ transport: { kind: "ehbp", fetch: nativeFetch } });
```

The client verifies the enclave and seals each request body before calling it, and opens the response that it returns; attestation documents and candidate routers are still fetched with the runtime's fetch, unless `fetchAttestation` or `fetchRouterAttestation` is set, and a gateway's replica attestation is always fetched with it. The function must return a standard `Response` and honour the request's signal, and a relay must pass the sealed body and the protocol headers through unchanged. The method, URL and headers aren't sealed, so a relay sees the API key: use only a relay that you trust, over HTTPS. A request without a body passes through it unsealed, as EHBP leaves it. The TLS transport has no `fetch`, since it pins the connection itself.

## Errors

The clients throw three error classes, each a `TinfoilError` with a `category`, and with the underlying failure as `cause` when there is one: `ConfigurationError` (invalid options, or a closed client), `NetworkError` (the enclave or its attestation couldn't be reached) and `AttestationError` (the enclave couldn't be trusted: when verification rejected the document, `cause` is the verifier's `VerificationError`, exported from `tinfoil`, whose `layer` names the rejecting check and whose `report` shows the step that failed and what the steps before it established; a key that doesn't match the attested one, or one the enclave no longer holds after rotation, is an `AttestationError` too, and so is a sealed EHBP response that doesn't authenticate: a success without a valid response nonce, or a chunk that doesn't decrypt or that exceeds the protocol's size limit, whether the `fetch` call opens it or its body is read later. A sealed response that ends early is a `NetworkError`, and in each case `cause` is the EHBP library's error). Switch on `category` (`"configuration"`, `"network"` or `"attestation"`), which is the stable discriminant; each error's `name` matches its class, for logs and stack traces. The factories, `ensureVerified()`, `reverify()` and an HTTP client's `fetch` throw them directly. A call through the OpenAI API surface, such as `client.chat.completions.create(...)`, goes through the OpenAI client's request loop, which catches whatever the attested `fetch` throws, retries the request `maxRetries` times (2 by default, with backoff; only a request whose body is a stream isn't retried) and then throws `APIConnectionError` with the client's error as its `cause`. So an enclave that fails to verify again on a request surfaces as an `APIConnectionError` whose `cause` is an `AttestationError`, after three verification attempts; pass `maxRetries: 0` to the client or the request to see the first failure. `findTinfoilError(err)` from `tinfoil` follows `cause` and returns the SDK error behind an OpenAI error, or undefined when there is none, as for an error from the API itself:

```typescript
import { findTinfoilError } from "tinfoil";

try {
  await client.chat.completions.create({ model: "gpt-oss-120b", messages });
} catch (err) {
  const sdkError = findTinfoilError(err);
  if (sdkError?.category === "attestation") {
    // The enclave couldn't be trusted: don't send it more data.
  }
  throw err;
}
```
 Errors from the API itself (`AuthenticationError`, `RateLimitError` and the rest) keep the OpenAI client's types; all of them are re-exported from `tinfoil/openai`.

## Verification reports

A router or enclave client's `ensureVerified()` returns the report of a verification that admits requests now, verifying first if needed, and `reverify()` verifies again and returns the new report: a `VerificationReport`, whose `steps` show each layer's outcome (`passed`, or `skipped` for a layer that had nothing to check) and whose `verifiedFacts` hold what the enclave proved, such as `codeDigest`, `enclaveMeasurement` and `tlsPublicKeyFP`. Without network I/O, `currentVerification()` returns the report of the verification that the client's requests are bound to now, or `undefined`, and `lastVerificationAttempt()` returns the most recent attempt: `{ report }` if it passed, or `{ error }` with the error that the client reported if it failed, so that a later failure replaces an earlier success. When the verifier rejected the document, that error is an `AttestationError` whose `cause` is the verifier's `VerificationError`, and its `report` shows the step that failed and the partial facts, such as the expected and measured registers side by side; a failed fetch is a `NetworkError` with no report. The `onVerificationAttempt(host, attempt)` option is called once for every attempt, including the retry, a re-verification after an expiry or a key rotation, each router that discovery tries (though a probe that discovery abandons when its time budget or the caller's signal runs out, and that then passes, has no outcome and isn't reported), and each gateway replica. `attempt` is the same `{ report }` or `{ error }` that `lastVerificationAttempt()` returns, so that checking one narrows the other, and a callback can store or forward the attempt as it is:

```typescript
import { RouterHTTPClient, VerificationError } from "tinfoil";

const client = await RouterHTTPClient.create({
  onVerificationAttempt: (host, attempt) => {
    if (attempt.report !== undefined) console.log(host, attempt.report.steps);
    else if (attempt.error.cause instanceof VerificationError) console.log(host, attempt.error.cause.report.failedStep());
    else console.log(host, attempt.error);
  },
});
const last = client.lastVerificationAttempt();
```

The clients separate the verification in use from the attempts that produced it:

| Call | Network I/O | Returns |
|---|---|---|
| `ensureVerified()` | Only if needed | The report of a verification that is valid now, verifying first if the cached one has expired or been discarded |
| `reverify()` | Always | The report of a new verification, or rejects with its error |
| `currentVerification()` | None | The report of the verification that requests are bound to now: fresh and not discarded. `undefined` before the first success, after an `AttestationError` or a key rejection discarded it, and once it has expired |
| `lastVerificationAttempt()` | None | The most recent attempt: `{ report }` if it passed, `{ error }` if it failed |
| `onVerificationAttempt` option | Push | Each attempt as it is decided, failed attempts included |

The two getters differ after a `reverify()` that fails for a reason other than attestation, such as a `NetworkError`: `lastVerificationAttempt()` returns the error, while `currentVerification()` still returns the cached report, under which requests still go through until it expires. A `reverify()` that fails with an `AttestationError` discards the cached verification, so `currentVerification()` returns `undefined` and the next request verifies again.

- Health and readiness checks call `ensureVerified()`. It returns at once while the cached verification is valid, and verifies when it isn't. Clients don't verify again in the background, so `currentVerification()` is `undefined` between the expiry of a verification and the next request; don't treat that as a failure.
- Status displays show `currentVerification()` for the verification in use, and `lastVerificationAttempt()` for the outcome of the latest attempt, which may be a failure.
- Live status and logging use `onVerificationAttempt`, which sees every attempt, including retries that `lastVerificationAttempt()` has already moved past.

`tinfoil` exports the verifier's `VerificationError` and `REPORT_SCHEMA_VERSION`, and the types that a report holds: `VerificationReport`, `VerifiedFacts`, `PartialFacts`, `ExpectedFacts`, `MeasuredFacts`, `CPUEvidence`, `Step`, `StepStatus`, `Layer`, `VerificationMetadata`, the measurement and reference types that they name, and the JSON form's `VerificationReportJSON` and the `*JSON` types within it. Import them from `tinfoil` rather than from `@tinfoilsh/verifier`, so that an app needs no direct dependency on the verifier to show a verification. `tinfoil` pins an exact verifier version, and a direct dependency on any other version installs a second copy: `instanceof VerificationError` is then false for the errors that a client throws, and that copy's `VerificationReport` isn't the type that a client returns.

The gateway client verifies each model's replicas separately, and remembers one replica for each conversation. A request to an endpoint that prefix-caches carries the `X-Tinfoil-Cache-Hints` header: a keyed hash, under a key derived from the request's cache secret, of the `prompt_cache_key`, of the tools, of the system message and of the first user message, each within 1024 bytes of its own, and of the whole first user message, with the size of the body. From these the gateway can tell which requests share a prompt prefix, and nothing of what they say. The client remembers a replica under a request's model and its hints without the size, or under the model alone for a request without hints, and never under its credential. For a request that it remembers no replica for, the client asks the gateway for one, and the answer carries a label for the replica, the project or repository to verify it against, and the replica's attestation document. The client verifies the document under its own pins and policy before it seals anything to the replica, and asks for another replica when the verification fails: after three answers that fail, the request fails with the last verification error. Later requests with the same model and hints, such as the later turns of a conversation, are sealed to that replica without asking, and when the gateway moves a request to another replica, the client remembers that one in its place. It remembers a replica for at most 1024 such pairs of a model and hints, and gives up the one that it used least recently for a new one. The client keeps at most 256 replicas, whichever requests it remembers them for: beyond that, it gives up the one that it used least recently, with what it remembers of it, and verifies it again when a later request needs it. A label names a replica to the gateway only: the client never resolves it or connects to it. Every request to the gateway names the SDK and its version, in `Tinfoil-SDK` and `Tinfoil-SDK-Version`. `GatewayHTTPClient.create` therefore does no network I/O. When the gateway answers the request for a replica with an error status, such as 404 for a model that it doesn't serve or 503 for one without a healthy replica, that answer is the response of the request that asked: `fetch` returns it with its status, headers and body, nothing is verified or sealed, and an `OpenAIClient` reports it as an API error of its own, such as `NotFoundError`, not as an SDK error. The answer comes from the gateway, not from an enclave, and nothing authenticates it. Once a replica has failed verification for a request, such an answer to the request for another replica doesn't replace that failure: the request fails with the verification error. `ensureVerified(model)` and `reverify(model)` have no response to return it as, and reject with a `ConfigurationError` for a 404 and a `NetworkError` for any other error status. A request that names no model is a `ConfigurationError`, and the gateway is asked nothing. With the `catalog` option, a request that the client remembers no replica for takes a host of its model's entry in a catalog that you supply, such as one that `fetchCatalog` reads: the first that verifies, in a random order, which spreads requests over the entry's hosts. The client then never asks the gateway to pick. Its `ensureVerified(model)` and `reverify(model)` take the model, and `reverify(model)` verifies again the replica that `ensureVerified(model)` would return. When that replica fails with an `AttestationError`, its verification is discarded and `reverify` moves on to the next replica, as `ensureVerified` then does; when no replica passes or keeps a valid verification, it rejects with the last failure. `replicas()` returns an entry for each replica that the client has tried to verify and still keeps, with its `host` (a catalog's host, or the gateway's label), the `models` requested through it, its `reference` and `pinnedModel`, `current`, which follows `currentVerification()`'s rule for that replica, and `lastAttempt`, the replica's last attempt as `{ report }` or `{ error }`. A gateway client's `policy` applies to the models without a pin and to the pins that set none; a pin's own `policy` replaces it entirely. A `verificationCheck` receives only the verified facts of a verification that passed.

`JSON.stringify(report)` writes a report in the JSON form that every Tinfoil SDK exports, to show it or to pass it on, for example to a browser; the [verifier's README](packages/verifier/README.md#the-json-form) describes the form. A report that a client hands out names the host that the client contacted in `metadata.host`: the enclave, even when requests go through an EHBP proxy, the router that the client chose, or the gateway replica, so that a proxy that passes a report on needn't add the host itself. The host is what the client connected to, not an attested fact. A report from the verifier itself has no host; `report.withHost(host)` returns a copy with one. The JSON authorizes nothing: nothing reads it back into a report, and a client never binds a channel to a key read from it.

## Documentation

- [JavaScript SDK documentation](https://docs.tinfoil.sh/sdk/javascript-sdk)
- Realtime transcription over WebSockets uses `createRealtimeWebSocket(client, { model })` from `tinfoil/openai`, which opens a session over a WebSocket pinned to the attested key.
- [Examples](packages/tinfoil/examples/), including the Vercel AI SDK provider (`createTinfoil` from `tinfoil/ai-sdk`) on the server and in React.
- [Migrating from 1.x to 2.0](https://github.com/tinfoilsh/tinfoil-js/blob/main/MIGRATION.md).
- The resources a client exposes, such as `chat`, `responses`, `embeddings`, and `audio`, keep the OpenAI methods and types; see the [OpenAI Node client documentation](https://github.com/openai/openai-node).
- `tinfoil/unsafe` exports `UnverifiedClient`, which skips attestation: for development against a local server only, never for real data.

## Development

This is a monorepo: `packages/tinfoil` is the SDK (published as `tinfoil`) and `packages/verifier` is the attestation verifier (published as `@tinfoilsh/verifier`).

```bash
npm install
npm run build
npm test                    # unit tests
npm run test:all            # unit, integration, and browser tests
```

Run `npm run build` before testing: the published-entry and bundle tests inspect the emitted package artifacts and fail if they are missing. Rebuild after changing source files or package exports.

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
