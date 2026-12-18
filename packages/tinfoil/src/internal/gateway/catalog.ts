/**
 * The gateway's catalog: which models it serves, from which repository or
 * project, on which replica hosts. It is untrusted; replicas are verified
 * when used.
 * A client uses one only when its caller supplies it.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { parseReference } from "@tinfoilsh/verifier";
import { messageOf, NetworkError, TinfoilError } from "../../errors.js";
import type { Catalog, CatalogEntry, Fetch } from "../../options.js";
import { getFollowingRedirects, isAuthority, readBounded } from "../fetch.js";

export const CATALOG_PATH = "catalog";
export const CATALOG_FETCH_TIMEOUT_MS = 10_000;
export const MAX_CATALOG_BYTES = 2 << 20;
export const TRUSTED_REPO_OWNER = "tinfoilsh/";
/** The config registry namespace of Tinfoil's model enclaves, which the client trusts without a pin. */
export const TRUSTED_PROJECT_NAMESPACE = "tinfoil-inference/";

/**
 * Reads the catalog of the gateway at `gatewayURL`, a validated HTTPS URL
 * (its origin, or the URL that it is mounted under, with or without a
 * trailing `/`), from `catalog` joined under it, with `fetchImpl`, keeping
 * only models with replicas of a bare `tinfoilsh/` repository or
 * `tinfoil-inference/` project, without a tag or digest. Anything but a 200
 * response, or a body over the size cap or not a JSON object of entries, is
 * a {@link NetworkError}; a call that `signal` aborts rejects with the
 * signal's own reason.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function fetchCatalogWith(gatewayURL: string, fetchImpl: Fetch, signal?: AbortSignal): Promise<Catalog> {
  const url = `${gatewayURL.endsWith("/") ? gatewayURL : `${gatewayURL}/`}${CATALOG_PATH}`;
  let response: Response;
  try {
    response = await getFollowingRedirects(url, fetchImpl, signal, CATALOG_FETCH_TIMEOUT_MS);
  } catch (err) {
    if (err instanceof TinfoilError || signal?.aborted) throw err;
    throw new NetworkError(`fetching gateway catalog: ${messageOf(err)}`, { cause: err });
  }
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    throw new NetworkError(`fetching gateway catalog: ${response.status} ${response.statusText}`);
  }
  let body: Uint8Array;
  try {
    body = await readBounded(response, MAX_CATALOG_BYTES, "gateway catalog");
  } catch (err) {
    if (err instanceof TinfoilError || signal?.aborted) throw err;
    throw new NetworkError(`reading gateway catalog: ${messageOf(err)}`, { cause: err });
  }
  return parseCatalog(body);
}

/**
 * Decodes a catalog's JSON, keeping the trusted entries; a malformed document is a {@link NetworkError}.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function parseCatalog(body: Uint8Array): Catalog {
  let decoded: unknown;
  try {
    decoded = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch (err) {
    throw new NetworkError(`decoding gateway catalog: ${messageOf(err)}`, { cause: err });
  }
  const catalog = new Map<string, CatalogEntry>();
  if (decoded === null) return catalog;
  if (typeof decoded !== "object" || Array.isArray(decoded)) throw new NetworkError("decoding gateway catalog: not a JSON object");
  for (const [model, value] of Object.entries(decoded as Record<string, unknown>)) {
    // A model can't be requested by an empty name.
    if (model === "") continue;
    const entry = catalogEntry(value);
    if (entry === undefined) throw new NetworkError(`decoding gateway catalog: model ${JSON.stringify(model)} has a malformed entry`);
    if (trusted(entry)) catalog.set(model, entry);
  }
  return catalog;
}

/** The entry `value` describes, with absent fields empty; undefined when a present field has the wrong type. */
function catalogEntry(value: unknown): CatalogEntry | undefined {
  if (value === null) return { repo: "", project: "", hosts: [] };
  if (typeof value !== "object" || Array.isArray(value)) return undefined;
  const { repo, project, hosts } = value as { repo?: unknown; project?: unknown; hosts?: unknown };
  if (repo !== undefined && repo !== null && typeof repo !== "string") return undefined;
  if (project !== undefined && project !== null && typeof project !== "string") return undefined;
  if (hosts !== undefined && hosts !== null && !(Array.isArray(hosts) && hosts.every((h) => typeof h === "string"))) return undefined;
  // Only a host with an optional port can be a replica to verify; anything else is dropped.
  return { repo: (repo as string | undefined) ?? "", project: (project as string | undefined) ?? "", hosts: Object.freeze(((hosts as string[] | undefined) ?? []).filter(isAuthority)) };
}

/**
 * Whether an entry is usable, by its repository or by its project.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function trusted(entry: CatalogEntry | undefined): entry is CatalogEntry {
  return trustedRepo(entry) || trustedProject(entry);
}

/**
 * Whether an entry names a bare repository of the trusted owner and at least one replica.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function trustedRepo(entry: CatalogEntry | undefined): entry is CatalogEntry {
  return entry !== undefined && bareUnder(entry.repo, TRUSTED_REPO_OWNER) && entry.hosts.length > 0;
}

/**
 * Whether an entry names a bare project of the trusted namespace and at least one replica.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function trustedProject(entry: CatalogEntry | undefined): entry is CatalogEntry & { readonly project: string } {
  return entry !== undefined && bareUnder(entry.project ?? "", TRUSTED_PROJECT_NAMESPACE) && entry.hosts.length > 0;
}

/** Whether `ref` is `owner`'s name, without a tag or digest. */
function bareUnder(ref: string, owner: string): boolean {
  try {
    return parseReference(ref).repo === ref && ref.startsWith(owner);
  } catch {
    return false;
  }
}
