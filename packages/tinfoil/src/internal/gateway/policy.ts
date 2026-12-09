/**
 * What a model's replicas are verified against, and under which policy: the
 * pin that the caller set for the model, or without one the trusted project
 * that the catalog names. The untrusted catalog supplies the replica hosts.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { parseReference, Verifier, type Pin, type Policy } from "@tinfoilsh/verifier";
import { AttestationError, ConfigurationError, messageOf } from "../../errors.js";
import type { Catalog, ModelPin } from "../../options.js";
import { TRUSTED_PROJECT_NAMESPACE, TRUSTED_REPO_OWNER, trustedProject, trustedRepo } from "./catalog.js";

/**
 * A replica to verify: its host, the reference it is verified against, and the model that the reference was resolved for.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export interface Replica {
  readonly host: string;
  readonly ref: string;
  readonly model: string;
}

/**
 * The key under which a replica's transport is kept.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function replicaKey(r: Replica): string {
  return `${r.host}\0${r.ref}\0${r.model}`;
}

/**
 * What a replica of `r` is verified against: the config registry project
 * that the catalog names for a model without a pin, or the GitHub repository
 * that the caller pinned. A pinned repository names that repository only: a
 * replica that attests through a registry project of the same name doesn't
 * satisfy it, because the two namespaces have unrelated owners.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function replicaPin(r: Omit<Replica, "host">): Pin {
  if (r.ref.startsWith(TRUSTED_PROJECT_NAMESPACE)) return { project: r.ref };
  return { repo: r.ref };
}

interface ResolvedPin {
  readonly repo: string;
  readonly verifier: Verifier;
}

/** @experimental The gateway route is new; this API may change without a major version. */
export class GatewayPolicy {
  readonly #pins: ReadonlyMap<string, ResolvedPin>;
  /** The policy for models without a pin. */
  readonly #verifier: Verifier;

  private constructor(pins: ReadonlyMap<string, ResolvedPin>, verifier: Verifier) {
    this.#pins = pins;
    this.#verifier = verifier;
  }

  /**
   * Checks the pins and builds a verifier for each policy, the gateway's
   * and each pin's own, so that later changes by the caller have no effect;
   * every failure is a {@link ConfigurationError}. The gateway's policy
   * applies to models without a pin and to the pins that set none, and it
   * is checked even when every pin sets its own. `build` builds a verifier
   * from a policy; tests replace it.
   */
  static async create(
    modelPins: ReadonlyMap<string, ModelPin> | undefined,
    policy: Policy | undefined,
    build: (policy: Policy | undefined) => Promise<Verifier> = defaultVerifier,
  ): Promise<GatewayPolicy> {
    const verifier = await built(build, policy, "gateway policy");
    const resolved = new Map<string, ResolvedPin>();
    for (const [model, pin] of modelPins ?? []) {
      if (model.trim() === "" || !pin.repo.startsWith(TRUSTED_REPO_OWNER)) {
        throw new ConfigurationError(`model pin ${JSON.stringify(model)} repository ${JSON.stringify(pin.repo)} must belong to ${TRUSTED_REPO_OWNER}`);
      }
      try {
        parseReference(pin.repo);
      } catch (err) {
        throw new ConfigurationError(`model ${JSON.stringify(model)}: ${messageOf(err)}`, { cause: err });
      }
      const pinVerifier = pin.policy === undefined ? verifier : await built(build, pin.policy, `model ${JSON.stringify(model)} policy`);
      resolved.set(model, { repo: pin.repo, verifier: pinVerifier });
    }
    return new GatewayPolicy(resolved, verifier);
  }

  /**
   * The replica hosts serving `model` and what they are verified against. A
   * model without a pin that the catalog names no trusted project for, or a
   * pinned model that it names no trusted repository for, is a
   * {@link ConfigurationError}; a catalog that offers a pinned model from
   * another repository is an {@link AttestationError}.
   */
  resolve(model: string, catalog: Catalog): { hosts: readonly string[]; replica: Omit<Replica, "host"> } {
    const pin = this.#pins.get(model);
    const entry = catalog.get(model);
    if (pin === undefined) {
      if (!trustedProject(entry)) {
        throw new ConfigurationError(`model ${JSON.stringify(model)} is not pinned and has no valid bare ${TRUSTED_PROJECT_NAMESPACE} project with replicas in the gateway catalog`);
      }
      return { hosts: entry.hosts, replica: { ref: entry.project, model } };
    }
    if (!trustedRepo(entry)) {
      throw new ConfigurationError(`model ${JSON.stringify(model)} has no valid bare ${TRUSTED_REPO_OWNER} repository with replicas in the gateway catalog`);
    }
    const repo = pin.repo.split("@", 1)[0]!;
    if (entry.repo !== repo) {
      throw new AttestationError(`model ${JSON.stringify(model)}: expected repository ${JSON.stringify(repo)}, gateway offered ${JSON.stringify(entry.repo)}`);
    }
    return { hosts: entry.hosts, replica: { ref: pin.repo, model } };
  }

  /** Whether the policy serves `model` from `catalog`. */
  serves(model: string, catalog: Catalog): boolean {
    try {
      this.resolve(model, catalog);
      return true;
    } catch {
      return false;
    }
  }

  /** The policy that a replica of `r` is verified under: the policy of `r`'s pin, or the gateway's without one. */
  verifierFor(r: Omit<Replica, "host">): Verifier {
    return this.#pins.get(r.model)?.verifier ?? this.#verifier;
  }
}

/** A verifier for `policy` under the public registry, whose config trust a gateway can't change. */
function defaultVerifier(policy: Policy | undefined): Promise<Verifier> {
  return Verifier.create(undefined, policy);
}

/** `build(policy)`, with a failure as a {@link ConfigurationError} that names `what`. */
async function built(build: (policy: Policy | undefined) => Promise<Verifier>, policy: Policy | undefined, what: string): Promise<Verifier> {
  try {
    return await build(policy);
  } catch (err) {
    if (err instanceof ConfigurationError) throw err;
    throw new ConfigurationError(`${what}: ${messageOf(err)}`, { cause: err });
  }
}
