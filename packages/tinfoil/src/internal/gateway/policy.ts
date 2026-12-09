/**
 * What a model's replicas are verified against, and under which policy: the
 * project or repository that the caller pinned for the model, or without a
 * pin the trusted project that the catalog names. The untrusted catalog
 * supplies the replica hosts.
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
 * What a replica of `r` is verified against: a config registry project,
 * which the caller pinned or the catalog names for a model without a pin, or
 * a GitHub repository that the caller pinned. Each names its own namespace
 * only: a replica that attests through the other namespace under the same
 * name doesn't satisfy it, because the two namespaces have unrelated owners.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function replicaPin(r: Omit<Replica, "host">): Pin {
  if (r.ref.startsWith(TRUSTED_PROJECT_NAMESPACE)) return { project: r.ref };
  return { repo: r.ref };
}

interface ResolvedPin {
  /** Which namespace `ref` belongs to. */
  readonly kind: "project" | "repo";
  /** The complete pinned reference. */
  readonly ref: string;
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
      const { kind, ref } = pinnedReference(model, pin);
      try {
        parseReference(ref);
      } catch (err) {
        throw new ConfigurationError(`model ${JSON.stringify(model)}: ${messageOf(err)}`, { cause: err });
      }
      const pinVerifier = pin.policy === undefined ? verifier : await built(build, pin.policy, `model ${JSON.stringify(model)} policy`);
      resolved.set(model, { kind, ref, verifier: pinVerifier });
    }
    return new GatewayPolicy(resolved, verifier);
  }

  /**
   * The replica hosts serving `model` and what they are verified against. A
   * model without a pin, or pinned to a project, that the catalog names no
   * trusted project for, or a model pinned to a repository that it names no
   * trusted repository for, is a {@link ConfigurationError}; a catalog that
   * offers a pinned model from another project or repository is an
   * {@link AttestationError}.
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
    const name = pin.ref.split("@", 1)[0]!;
    if (pin.kind === "project") {
      if (!trustedProject(entry)) {
        throw new ConfigurationError(`model ${JSON.stringify(model)} has no valid bare ${TRUSTED_PROJECT_NAMESPACE} project with replicas in the gateway catalog`);
      }
      if (entry.project !== name) {
        throw new AttestationError(`model ${JSON.stringify(model)}: expected project ${JSON.stringify(name)}, gateway offered ${JSON.stringify(entry.project)}`);
      }
      return { hosts: entry.hosts, replica: { ref: pin.ref, model } };
    }
    if (!trustedRepo(entry)) {
      throw new ConfigurationError(`model ${JSON.stringify(model)} has no valid bare ${TRUSTED_REPO_OWNER} repository with replicas in the gateway catalog`);
    }
    if (entry.repo !== name) {
      throw new AttestationError(`model ${JSON.stringify(model)}: expected repository ${JSON.stringify(name)}, gateway offered ${JSON.stringify(entry.repo)}`);
    }
    return { hosts: entry.hosts, replica: { ref: pin.ref, model } };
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

/**
 * The reference that `pin` names for `model`: exactly one of a
 * `tinfoil-inference/` project and a `tinfoilsh/` repository, or a
 * {@link ConfigurationError}. Untyped callers may pass anything, so the
 * fields' types are checked too.
 */
function pinnedReference(model: string, pin: ModelPin): Pick<ResolvedPin, "kind" | "ref"> {
  if (model.trim() === "") throw new ConfigurationError("model pin names an empty model");
  if (typeof pin !== "object" || pin === null) throw new ConfigurationError(`model pin ${JSON.stringify(model)} must be an object`);
  const { project, repo } = pin;
  if ((project === undefined) === (repo === undefined)) {
    throw new ConfigurationError(`model pin ${JSON.stringify(model)} must name exactly one of a project and a repository`);
  }
  if (project !== undefined) {
    if (typeof project !== "string" || !project.startsWith(TRUSTED_PROJECT_NAMESPACE)) {
      throw new ConfigurationError(`model pin ${JSON.stringify(model)} project ${JSON.stringify(project)} must belong to ${TRUSTED_PROJECT_NAMESPACE}`);
    }
    return { kind: "project", ref: project };
  }
  if (typeof repo !== "string" || !repo.startsWith(TRUSTED_REPO_OWNER)) {
    throw new ConfigurationError(`model pin ${JSON.stringify(model)} repository ${JSON.stringify(repo)} must belong to ${TRUSTED_REPO_OWNER}`);
  }
  return { kind: "repo", ref: repo };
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
