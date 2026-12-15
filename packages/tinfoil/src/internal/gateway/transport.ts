/**
 * Routes requests through Tinfoil's inference gateway, sealing each to a
 * verified replica of the model it names. The gateway sees the method, URL
 * and headers and forwards the sealed body to the replica named in the
 * enclave header; a replica is verified, through the gateway, before
 * anything is sealed to it. The gateway picks the replica of a caller that
 * knows none, and answers with the replica's attestation; with a caller's
 * catalog the transport picks among the hosts that it lists. Cache prefixes
 * keep a conversation on the same replica across requests, and a gateway
 * that routes a request elsewhere answers 412 naming the replica it chose,
 * which the request follows after verifying it. A request for the model
 * list is the one request that involves no replica: the gateway answers it.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { randomNonce, type VerificationReport } from "@tinfoilsh/verifier";
import { AttestationError, ConfigurationError, messageOf, NetworkError, type TinfoilError } from "../../errors.js";
import type { Catalog, Fetch, OnVerificationAttempt, ReplicaVerification, VerificationCheck } from "../../options.js";
import { closedError } from "../dispose.js";
import { Enclave, type EnclaveConfig } from "../enclave.js";
import { checkEHBP, ehbpMode, unsealedFetch, type EHBPOptions } from "../transport/ehbp.js";
import { withEnclaveURL } from "../transport/header.js";
import { withReplay } from "../transport/replay.js";
import { isKeyRejection, KeyedTransport, optionsOf, shapeOf, type RequestShape } from "../transport/transport.js";
import { GatewayPolicy, replicaKey, replicaPin, type Replica } from "./policy.js";
import { CACHE_PREFIX_HEADER, MODEL_HEADER, prepare } from "./prepare.js";
import { AUTHORIZATION_HEADER, callerKey, fetchReplica, MAX_PICK_ATTEMPTS, MAX_REPLICAS, refusalError, Routes, SEAL_HEADER, type Caller } from "./routed.js";

export const MAX_SEAL_REDIRECTS = 3;
export const MAX_REROUTED = 1024;
/** What the path of a request for the model list ends with. */
const MODELS_PATH = "/models";

/** @experimental The gateway route is new; this API may change without a major version. */
export interface GatewayTransportConfig {
  /**
   * The gateway's URL, ending with `/`: requests are sent under it, and the
   * replica attestation and the attestation relay join under it.
   */
  readonly baseURL: string;
  /**
   * Read on every request: the transport picks each request's replica among
   * the hosts that it lists. With undefined the gateway picks: the transport
   * asks it for a replica when it knows none for a request.
   */
  readonly catalog?: () => Catalog;
  readonly policy: GatewayPolicy;
  readonly verificationCheck?: VerificationCheck;
  /** Called with the outcome of each attempt to verify a replica. */
  readonly onVerificationAttempt?: OnVerificationAttempt;
  /** The resolved client-level cache secret; "" scopes nothing. */
  readonly secret: string;
  /** Seams for tests. */
  readonly documentFetch?: Fetch;
  readonly clock?: () => Date;
  readonly nonce?: () => Uint8Array;
  readonly sleep?: EnclaveConfig["sleep"];
  readonly ehbp?: EHBPOptions;
}

/** One replica's verified transport, and the models requests to it named. */
interface ReplicaTransport {
  readonly replica: Replica;
  readonly keyed: KeyedTransport;
  readonly fetch: Fetch;
  readonly models: Set<string>;
}

/** A replica that verified, to seal a request to, and its transport. */
interface Candidate {
  readonly replica: Replica;
  readonly rt: ReplicaTransport;
  /** What the caller's replicas are kept under, when the gateway picks them; a catalog keeps none for a caller. */
  readonly key?: string;
}

/** @experimental The gateway route is new; this API may change without a major version. */
export class GatewayTransport {
  readonly #config: GatewayTransportConfig;
  /** What the gateway has named for each caller, by a digest of the caller; unused with a caller's catalog. */
  readonly #routes = new Routes();
  /**
   * Each replica's transport while it is being built, then once built: at
   * most {@link MAX_REPLICAS} of them, from the least recently used.
   */
  readonly #pending = new Map<string, Promise<ReplicaTransport>>();
  readonly #replicas = new Map<string, ReplicaTransport>();
  /** Cache prefix to the host the gateway last routed it to. */
  #rerouted = new Map<string, string>();
  #closed = false;
  /** Sends a request to a verified replica of the model it names. */
  readonly fetch: Fetch;

  constructor(config: GatewayTransportConfig) {
    this.#config = config;
    this.fetch = (input, init) => this.#send(input, init);
  }

  /**
   * The report of a valid verification of a replica serving `model`. From a
   * catalog it tries the model's hosts in a fixed order for the model, so
   * repeated calls verify the same replica while it stays valid. When the
   * gateway picks, it takes a replica that the gateway has named for a
   * caller without a credential, asking for one when it knows none. Stops
   * once `signal` aborts.
   */
  async ensureVerified(model: string, signal?: AbortSignal): Promise<VerificationReport> {
    return this.#verifyModel(model, signal, false);
  }

  /**
   * Verifies again the replica that {@link ensureVerified} would return for
   * `model`. It tries the replicas in the same order, verifying each again,
   * and stops at the first that passes, or that fails but keeps a valid
   * verification, which requests for `model` still use; it then throws that
   * failure. A replica whose verification the failure discarded, or that
   * had none, is passed over, as `ensureVerified` passes it over.
   */
  async reverify(model: string, signal?: AbortSignal): Promise<VerificationReport> {
    return this.#verifyModel(model, signal, true);
  }

  /**
   * An entry for each replica that the transport has tried to verify and
   * still keeps, failed replicas included, without verifying anything, in
   * host order.
   */
  replicas(): ReplicaVerification[] {
    const results: ReplicaVerification[] = [];
    for (const [key, rt] of this.#replicas) {
      // Read the current verification first: an attempt that completes in
      // between then shows as the last attempt, which can only be newer.
      const current = rt.keyed.currentVerification();
      const lastAttempt = rt.keyed.lastVerificationAttempt();
      if (lastAttempt === undefined) continue;
      const [host, reference, pinnedModel] = key.split("\0") as [string, string, string];
      results.push(Object.freeze({ host, models: Object.freeze([...rt.models].sort()), reference, pinnedModel, current, lastAttempt }));
    }
    return results.sort((a, b) => compare(a.host, b.host) || compare(a.reference, b.reference) || compare(a.pinnedModel, b.pinnedModel));
  }

  async #verifyModel(model: string, signal: AbortSignal | undefined, force: boolean): Promise<VerificationReport> {
    if (this.#closed) throw closedError();
    const catalog = this.#config.catalog;
    if (catalog === undefined) return this.#verifyPicked(model, signal, force);
    const { hosts, replica } = this.#config.policy.resolve(model, catalog());
    let failure: unknown;
    for (const host of await rank(hosts, model, undefined)) {
      if (this.#closed) throw closedError();
      signal?.throwIfAborted();
      let rt: ReplicaTransport;
      try {
        rt = await this.#replica({ ...replica, host });
      } catch (err) {
        failure = err;
        continue;
      }
      try {
        // The verification that was checked valid, not the replica's current
        // one, which a concurrent refresh can have replaced since.
        return force ? await rt.keyed.reverify(signal) : await rt.keyed.ensureVerified(signal);
      } catch (err) {
        failure = err;
        // A failure that keeps a valid verification leaves requests for the
        // model on this replica, so it is the outcome to report.
        if (force && rt.keyed.currentVerification() !== undefined) throw err;
      }
    }
    throw failure;
  }

  /**
   * {@link #verifyModel} when the gateway picks. No request means no caller:
   * the replica is one that the gateway gives a caller without a credential.
   * As with a catalog, a failure to verify again that keeps a valid
   * verification is the outcome, and one that discards it moves on to
   * another replica, which the gateway is asked for. An error answer of the
   * gateway has no response to be returned as, and is the failure.
   */
  async #verifyPicked(model: string, signal: AbortSignal | undefined, force: boolean): Promise<VerificationReport> {
    const caller: Caller = { model, authorization: "" };
    const key = await callerKey(caller);
    let failure: unknown;
    for (let attempt = 0; attempt < MAX_PICK_ATTEMPTS; attempt++) {
      const named = await this.#named(caller, key, "", signal);
      if (named instanceof Response) throw refusalError(model, named);
      const { replica, rt } = named;
      if (!force) return rt.keyed.ensureVerified(signal);
      try {
        return await rt.keyed.reverify(signal);
      } catch (err) {
        if (rt.keyed.currentVerification() !== undefined || signal?.aborted) throw err;
        failure = err;
        this.#routes.forget(key, replica);
      }
    }
    throw failure;
  }

  /**
   * Closes every replica's transport, including one still being built, and
   * refuses further use: requests and verification calls reject as closed,
   * while {@link replicas} still reports the replicas.
   * Closing again does nothing.
   */
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    for (const rt of this.#replicas.values()) rt.keyed.close();
  }

  async #send(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    const shape = shapeOf(input, init);
    // Each replica's EHBP transport makes the same check; making it here
    // refuses a request before the catalog is read or a replica verified.
    checkEHBP(shape);
    if (this.#closed) throw closedError();
    if (listsModels(shape)) return unsealedFetch(this.#config.ehbp ?? {}, input, init);
    const request = input instanceof Request ? input : undefined;
    // A Request carries a signal of its own; the init's takes precedence, as fetch has it.
    const signal = init?.signal ?? request?.signal;
    const original = init?.body !== undefined ? init.body : request?.body;
    const prepared = await prepare(shape, shape.headers, original, this.#config.secret, undefined, signal);
    const model = prepared.headers.get(MODEL_HEADER) ?? "";
    const caller: Caller = { model, authorization: prepared.headers.get(AUTHORIZATION_HEADER) ?? "" };
    const prefix = prepared.headers.get(CACHE_PREFIX_HEADER) ?? "";
    const catalog = this.#config.catalog;
    const candidate = catalog !== undefined ? await this.#listed(catalog, model, prefix, signal) : await this.#named(caller, await callerKey(caller), prefix, signal);
    // The gateway's refusal to pick a replica is its answer to the request: nothing was verified or sealed.
    if (candidate instanceof Response) return candidate;
    let { replica, rt } = candidate;
    const url = shape.url.toString();
    for (let redirects = 0; ; redirects++) {
      const headers = new Headers(prepared.headers);
      headers.set(SEAL_HEADER, replica.host);
      rt.models.add(model);
      // A Request input's other options travel with the rebuilt request.
      const forwarded: RequestInit = { ...(request === undefined ? {} : optionsOf(request)), ...init, method: shape.method, headers, body: prepared.body, signal };
      const response = await rt.fetch(url, forwarded);
      const routed = response.headers.get(SEAL_HEADER) ?? "";
      if (response.status !== 412 || routed === "" || routed === replica.host || !prepared.replayable) return response;
      await response.body?.cancel();
      if (redirects === MAX_SEAL_REDIRECTS) {
        throw new NetworkError(`gateway kept routing away from the enclave the request was sealed to (last: ${routed})`);
      }
      replica = { ...replica, host: routed };
      try {
        rt = await this.#verified(replica, signal);
      } catch (err) {
        // A caller that gave up during the reroute gets its own reason back.
        if (signal?.aborted) throw err;
        throw rewrap(err, `following gateway route to enclave ${routed}: ${messageOf(err)}`);
      }
      this.#remember(prefix, routed);
      if (candidate.key !== undefined) this.#routes.learn(candidate.key, replica);
    }
  }

  /**
   * A verified replica of `model` for a request with `prefix`, from the
   * caller's catalog, and its transport: the first of the model's hosts, in
   * the prefix's order, that verifies.
   */
  async #listed(catalog: () => Catalog, model: string, prefix: string, signal: AbortSignal | undefined): Promise<Candidate> {
    const { hosts, replica } = this.#config.policy.resolve(model, catalog());
    let failure: unknown;
    for (const host of await rank(hosts, prefix, this.#rerouted.get(prefix))) {
      try {
        return { replica: { ...replica, host }, rt: await this.#verified({ ...replica, host }, signal) };
      } catch (err) {
        failure = err;
      }
    }
    throw failure;
  }

  /**
   * A verified replica for `caller`'s request with `prefix`, when the
   * gateway picks, and its transport: the first that verifies of the
   * replicas that the gateway has named for the caller, which are kept
   * under `key`, in the prefix's order, and with none of those the replica
   * that the gateway picks, or the error answer that it gives instead. A
   * replica of the caller that no longer verifies is forgotten. A caller
   * that names no model is a {@link ConfigurationError}, and the gateway is
   * asked nothing.
   */
  async #named(caller: Caller, key: string, prefix: string, signal: AbortSignal | undefined): Promise<Candidate | Response> {
    if (caller.model.trim() === "") throw new ConfigurationError("request names no model");
    const known = this.#routes.of(key);
    // Two answers can name one label for different references, so a label can stand for more than one replica.
    for (const label of await rank([...new Set(known.map((replica) => replica.host))], prefix, this.#rerouted.get(prefix))) {
      for (const replica of known.filter((r) => r.host === label)) {
        try {
          return { replica, rt: await this.#verified(replica, signal), key };
        } catch (err) {
          if (signal?.aborted) throw err;
          this.#routes.forget(key, replica);
        }
      }
    }
    return this.#picked(caller, key, prefix, signal);
  }

  /**
   * Asks the gateway for a replica for `caller`'s request with `prefix`, and
   * returns it once its attestation, which comes with the answer, verifies
   * under the policy resolved for the model from what the answer names. A
   * replica that fails is left out of the next answer, up to
   * {@link MAX_PICK_ATTEMPTS} answers, and nothing is sealed to it. An error
   * answer of the gateway is returned as it is, unless a replica has failed
   * before it: that failure stays the outcome. The request for a replica
   * carries the caller's credential; what is kept of the caller is `key`.
   */
  async #picked(caller: Caller, key: string, prefix: string, signal: AbortSignal | undefined): Promise<Candidate | Response> {
    const c = this.#config;
    const exclude: string[] = [];
    let failure: unknown;
    for (let attempt = 0; attempt < MAX_PICK_ATTEMPTS; attempt++) {
      if (this.#closed) throw closedError();
      signal?.throwIfAborted();
      const nonce = (c.nonce ?? randomNonce)();
      const picked = await fetchReplica(c.baseURL, caller, prefix, nonce, exclude, c.documentFetch ?? ((input, init) => fetch(input, init)), signal);
      if (picked instanceof Response) {
        if (failure !== undefined) throw failure;
        return picked;
      }
      const replica: Replica = { ...c.policy.resolve(caller.model, new Map([[caller.model, picked.entry]])).replica, host: picked.label };
      const rt = await this.#replica(replica);
      // A replica that another caller's requests verified needs no more.
      if (rt.keyed.currentVerification() === undefined) {
        try {
          await rt.keyed.verifyDocument(picked.document, nonce, signal);
        } catch (err) {
          if (signal?.aborted) throw err;
          failure = err;
          exclude.push(picked.label);
          continue;
        }
      }
      this.#routes.learn(key, replica);
      return { replica, rt, key };
    }
    throw failure;
  }

  /** `r`'s transport once its replica verifies, so a caller can fall over to another replica before sealing anything to it. */
  async #verified(r: Replica, signal: AbortSignal | undefined): Promise<ReplicaTransport> {
    const rt = await this.#replica(r);
    await rt.keyed.ensureVerified(signal);
    return rt;
  }

  /**
   * One transport per replica, shared by concurrent first uses; a replica
   * that can't be built is retried on its next use. Each use makes the
   * replica the most recently used one.
   */
  #replica(r: Replica): Promise<ReplicaTransport> {
    const key = replicaKey(r);
    const built = this.#replicas.get(key);
    if (built !== undefined) {
      this.#keep(key, built);
      return Promise.resolve(built);
    }
    let pending = this.#pending.get(key);
    if (pending === undefined) {
      pending = this.#build(r);
      pending
        .then((rt) => {
          this.#keep(key, rt);
          // A replica built after the close is closed with the rest.
          if (this.#closed) rt.keyed.close();
        })
        .catch(() => {})
        .finally(() => this.#pending.delete(key));
      this.#pending.set(key, pending);
    }
    return pending;
  }

  /**
   * Keeps `rt` as the most recently used replica. Beyond the bound, the
   * replicas used least recently are given up, for every caller: a later
   * request for one builds its transport, and so verifies it, again. A
   * transport that is given up holds no connection to close, and a request
   * that is already on it finishes there.
   */
  #keep(key: string, rt: ReplicaTransport): void {
    this.#replicas.delete(key);
    this.#replicas.set(key, rt);
    for (const [oldest, given] of this.#replicas) {
      if (this.#replicas.size <= MAX_REPLICAS) break;
      this.#replicas.delete(oldest);
      this.#routes.giveUp(given.replica);
    }
  }

  async #build(r: Replica): Promise<ReplicaTransport> {
    const c = this.#config;
    const enclave = await Enclave.create({
      host: r.host,
      // The gateway relays attestation under its own URL.
      relayURL: c.baseURL,
      pin: replicaPin(r),
      verifier: c.policy.verifierFor(r),
      verificationCheck: c.verificationCheck,
      onVerificationAttempt: c.onVerificationAttempt,
      fetch: c.documentFetch,
      clock: c.clock,
      nonce: c.nonce,
      sleep: c.sleep,
    });
    const keyed = new KeyedTransport(enclave, ehbpMode(c.ehbp), c.clock);
    return { replica: r, keyed, fetch: replicaChain(keyed.fetch, r.host, c.baseURL), models: new Set() };
  }

  #remember(prefix: string, host: string): void {
    if (prefix === "") return;
    if (this.#rerouted.size >= MAX_REROUTED) this.#rerouted = new Map();
    this.#rerouted.set(prefix, host);
  }
}

/**
 * Whether a request asks for the model list: a `GET` without a body whose
 * path ends with `/models`. Such a request names no model to pick a replica
 * of and has nothing to seal: the gateway answers it itself, as a router
 * answers it on the router route, and it is sent as it is. A request that is
 * handed a body is never one, whatever its method and path, so that no body
 * is sent unsealed. The list is not attested, and what it lists changes
 * nothing in how a request for a model is resolved.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function listsModels(request: RequestShape): boolean {
  return request.method === "GET" && !request.hasBody && request.url.pathname.endsWith(MODELS_PATH);
}

/**
 * What a replica's requests go through around `keyed`, from the inside out: the proxy header, then one replay after a key rejection.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function replicaChain(keyed: Fetch, host: string, baseURL: string): Fetch {
  return withReplay(withEnclaveURL(keyed, host, baseURL), isKeyRejection);
}

/**
 * Orders hosts by rendezvous score for a cache prefix, with `first` moved to the front, or randomly without a prefix.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function rank(hosts: readonly string[], prefix: string, first: string | undefined): Promise<string[]> {
  const ranked = [...hosts];
  if (prefix === "") {
    for (let i = ranked.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [ranked[i], ranked[j]] = [ranked[j]!, ranked[i]!];
    }
    return ranked;
  }
  const scores = new Map<string, bigint>();
  for (const host of ranked) {
    const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${prefix}\0${host}`)));
    scores.set(host, new DataView(sum.buffer).getBigUint64(0, false));
  }
  ranked.sort((a, b) => (scores.get(b)! < scores.get(a)! ? -1 : scores.get(b)! > scores.get(a)! ? 1 : 0));
  const index = first === undefined ? -1 : ranked.indexOf(first);
  if (index > 0) {
    ranked.splice(index, 1);
    ranked.unshift(first!);
  }
  return ranked;
}

/** `err` as a categorized error with `message`, in the category it already has, or configuration when it has none. */
function rewrap(err: unknown, message: string): TinfoilError {
  if (err instanceof NetworkError) return new NetworkError(message, { cause: err });
  if (err instanceof AttestationError) return new AttestationError(message, { cause: err });
  return new ConfigurationError(message, { cause: err });
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

