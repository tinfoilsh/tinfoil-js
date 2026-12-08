/**
 * What the platform allows of the transport modes. Node and Bun expose the
 * TLS connection, so both modes are available and TLS pinning is the
 * default; a Bun too old to check a connection before it sends over it
 * gets the browser default. Anywhere else, a browser page or a worker
 * reached by a bundler that ignored the browser build, this module behaves
 * as the browser build does: a runtime is a server only when it says so.
 */
import { ConfigurationError } from "../errors.js";
import type { TransportMode } from "./transport/transport.js";

/** Which build this module belongs to; the browser build's bundling is checked against it. */
export const PLATFORM: "node" | "browser" = "node";

/** Why the TLS mode is refused in a browser. */
export const TLS_UNAVAILABLE_IN_BROWSERS = 'the TLS transport ({ kind: "tls" }) pins the server certificate, which browsers don\'t expose to scripts; use the EHBP transport ({ kind: "ehbp" }), the browser default, which seals request and response bodies to the enclave\'s key instead';

/**
 * The oldest Bun whose fetch runs a caller's certificate check before it
 * writes the request. An older one writes the request first and runs the
 * check once the response arrives, so a peer without the attested key would
 * receive the request in full.
 */
export const MIN_BUN_FOR_TLS_MODE = "1.4.0";

/**
 * The oldest Bun whose WebSocket runs a caller's certificate check at all.
 * An older one opens the connection, upgrade request and all, whatever the
 * check would have said.
 */
export const MIN_BUN_FOR_PINNED_WEBSOCKETS = "1.4.4";

/**
 * The oldest Deno that the SDK pins connections on, the first of the 2.9
 * LTS line. Through 2.7.0 `node:https` never runs a caller's certificate
 * check, so a peer without the attested key would receive the request;
 * 2.7.14 runs it for `node:https` and crashes on a rejected `ws`
 * connection; from 2.8.0 `node:tls` runs the check and applies the TLS
 * version that a connection asks for, but the SDK supports only the LTS
 * line from there.
 */
export const MIN_DENO_FOR_TLS_MODE = "2.9.0";

/** Why the TLS mode and a pinned WebSocket are refused on a Deno older than {@link MIN_DENO_FOR_TLS_MODE}. */
export function pinningUnavailableOnDeno(version: string): string {
  return `pinning the server certificate needs Deno ${MIN_DENO_FOR_TLS_MODE} or later, and this is Deno ${version}; for requests, the EHBP transport ({ kind: "ehbp" }) seals request and response bodies to the enclave's key instead`;
}

/** Why the TLS mode is refused on a Bun older than {@link MIN_BUN_FOR_TLS_MODE}. */
export function tlsUnavailableOnBun(version: string): string {
  return `the TLS transport ({ kind: "tls" }) pins the server certificate, which Bun ${version} checks only after sending the request; use Bun ${MIN_BUN_FOR_TLS_MODE} or later, or the EHBP transport ({ kind: "ehbp" }), which seals request and response bodies to the enclave's key instead`;
}

/** Why a pinned WebSocket is refused on a Bun older than {@link MIN_BUN_FOR_PINNED_WEBSOCKETS}. */
export function webSocketsUnavailableOnBun(version: string): string {
  return `a pinned WebSocket needs Bun ${MIN_BUN_FOR_PINNED_WEBSOCKETS} or later: Bun ${version} opens a WebSocket without running the caller's certificate check`;
}

/** The globals a runtime identifies itself by. */
export interface RuntimeGlobals {
  readonly process?: { readonly versions?: { readonly node?: string; readonly bun?: string } };
  readonly Bun?: unknown;
  readonly Deno?: { readonly version?: { readonly deno?: string } };
}

/** Whether `globals` belong to Node or Bun, the runtimes that expose the TLS connection; anything else is treated as a browser. */
export function isServerRuntime(globals: RuntimeGlobals = globalThis as RuntimeGlobals): boolean {
  const versions = globals.process?.versions;
  return Boolean(versions?.node) || Boolean(versions?.bun) || globals.Bun !== undefined;
}

/** Whether `globals` belong to Bun, which pins TLS connections through its own fetch and WebSocket rather than Node's. */
export function isBun(globals: RuntimeGlobals = globalThis as RuntimeGlobals): boolean {
  return Boolean(globals.process?.versions?.bun);
}

/**
 * The version of the Bun that `globals` describe when it is older than
 * `floor`; undefined on a Bun at least that new, and on any other runtime.
 * Versions compare as major.minor.patch; what follows the patch (a canary
 * tag) is ignored, and a version that doesn't parse as three numbers
 * counts as older.
 */
export function bunOlderThan(floor: string, globals: RuntimeGlobals = globalThis as RuntimeGlobals): string | undefined {
  return olderThan(globals.process?.versions?.bun, floor);
}

/** {@link bunOlderThan} for the Deno that `globals` describe. */
export function denoOlderThan(floor: string, globals: RuntimeGlobals = globalThis as RuntimeGlobals): string | undefined {
  return olderThan(globals.Deno?.version?.deno, floor);
}

function olderThan(version: string | undefined, floor: string): string | undefined {
  if (version === undefined || version === "") return undefined;
  const have = parseVersion(version);
  if (have === undefined) return version;
  const want = parseVersion(floor);
  if (want === undefined) throw new Error(`not a version: ${JSON.stringify(floor)}`);
  for (let i = 0; i < 3; i++) {
    if (have[i] !== want[i]) return have[i]! < want[i]! ? version : undefined;
  }
  return undefined;
}

/** The major, minor and patch of `v`, or undefined unless each is a decimal number; a tag after the patch is ignored. */
function parseVersion(v: string): readonly [number, number, number] | undefined {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/.exec(v);
  return match === null ? undefined : [Number(match[1]), Number(match[2]), Number(match[3])];
}

/**
 * TLS pinning where the runtime checks a connection before it sends over it
 * (Node, Bun from {@link MIN_BUN_FOR_TLS_MODE}, Deno from
 * {@link MIN_DENO_FOR_TLS_MODE}) and its TLS library has the hybrid key
 * exchange that {@link pinnedGroups} requires; EHBP anywhere else, such as
 * on a Node linked against an OpenSSL older than 3.5.
 */
export function defaultTransportMode(globals: RuntimeGlobals = globalThis as RuntimeGlobals): TransportMode {
  const pins = bunOlderThan(MIN_BUN_FOR_TLS_MODE, globals) === undefined && denoOlderThan(MIN_DENO_FOR_TLS_MODE, globals) === undefined;
  return isServerRuntime(globals) && pins && hasHybridKeyExchange() ? "tls" : "ehbp";
}

/** Whether the runtime's TLS library has the hybrid key exchange that {@link pinnedGroups} requires. */
function hasHybridKeyExchange(): boolean {
  try {
    pinnedGroups();
    return true;
  } catch {
    return false;
  }
}

/** Rejects a mode the platform can't provide. */
export function checkTransportMode(mode: TransportMode, globals: RuntimeGlobals = globalThis as RuntimeGlobals): void {
  if (mode !== "tls") return;
  if (!isServerRuntime(globals)) throw new ConfigurationError(TLS_UNAVAILABLE_IN_BROWSERS);
  const old = bunOlderThan(MIN_BUN_FOR_TLS_MODE, globals);
  if (old !== undefined) throw new ConfigurationError(tlsUnavailableOnBun(old));
  checkPinning(globals);
}

/**
 * Rejects a runtime that can't open a pinned connection as one must be
 * opened: a Deno older than {@link MIN_DENO_FOR_TLS_MODE}, which pins no
 * connection, and a TLS library without the hybrid key exchange that
 * {@link pinnedGroups} requires.
 */
export function checkPinning(globals: RuntimeGlobals = globalThis as RuntimeGlobals): void {
  const old = denoOlderThan(MIN_DENO_FOR_TLS_MODE, globals);
  if (old !== undefined) throw new ConfigurationError(pinningUnavailableOnDeno(old));
  // `globals` tell which runtime this is; the groups are probed in the TLS
  // library that the pinned connections will actually use, the runtime's own.
  pinnedGroups();
}

/**
 * The hybrid post-quantum key exchange groups that a pinned connection
 * offers, in order of preference. The first is required; the others are
 * offered where the runtime's TLS library implements them (Bun's BoringSSL
 * implements only the first).
 */
export const HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const;

/** The start of the error that refuses a runtime without the hybrid key exchange. */
const NO_HYBRID_KEX = "a pinned connection requires TLS 1.3 with the hybrid post-quantum key exchange " + HYBRID_GROUPS[0];

/** The TLS version that a pinned connection offers and accepts, and no other. */
export const PINNED_TLS_VERSION = "TLSv1.3";

/** {@link PINNED_TLS_VERSION} as Bun's own fetch and WebSocket take it: the protocol's version number. */
export const PINNED_TLS_VERSION_NUMBER = 0x0304;

/** The part of `node:tls` that tells which key exchange groups the runtime's TLS library implements. */
export interface TLSLibrary {
  createSecureContext(options: { ecdhCurve: string }): unknown;
}

/**
 * The `ecdhCurve` setting of a pinned connection: the {@link HYBRID_GROUPS}
 * that the runtime's TLS library implements, separated by colons, and no
 * group that is not hybrid, so that a server without a hybrid group fails
 * the handshake rather than falling back to a classical one. A library
 * without `X25519MLKEM768`, such as a Node linked against an OpenSSL older
 * than 3.5, is a {@link ConfigurationError}.
 *
 * Deno's TLS stack accepts any group name and ignores the setting, so on
 * Deno the connection offers Deno's default groups, classical ones
 * included; it does apply the TLS version.
 */
export function pinnedGroups(tls: TLSLibrary | undefined = runtimeTLS()): string {
  if (tls === undefined) throw new ConfigurationError(`${NO_HYBRID_KEX}: the runtime has no node:tls module to configure the connection with`);
  const groups = HYBRID_GROUPS.filter((group) => {
    try {
      tls.createSecureContext({ ecdhCurve: group });
      return true;
    } catch {
      return false;
    }
  });
  if (groups[0] !== HYBRID_GROUPS[0]) throw new ConfigurationError(`${NO_HYBRID_KEX}: the runtime's TLS library (${tlsLibraryName()}) doesn't implement ${HYBRID_GROUPS[0]}; use a Node built with OpenSSL 3.5 or later, or the EHBP transport ({ kind: "ehbp" }), which seals request and response bodies to the enclave's key instead`);
  return groups.join(":");
}

/** The runtime's own `node:tls`, loaded without an import so that this module stays loadable where there is none. */
function runtimeTLS(): TLSLibrary | undefined {
  const process = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process;
  return process?.getBuiltinModule?.("node:tls") as TLSLibrary | undefined;
}

/** The runtime's TLS library and its version, as the runtime reports them. */
function tlsLibraryName(): string {
  const versions = (globalThis as { process?: { versions?: Record<string, string | undefined> } }).process?.versions;
  if (versions?.boringssl !== undefined) return "BoringSSL";
  if (versions?.openssl !== undefined) return `OpenSSL ${versions.openssl}`;
  return "unknown";
}
