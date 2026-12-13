/**
 * Test-only document builder.
 *
 * It serializes and hashes the endorsed sections, derives the REPORT_DATA they
 * bind, asks a quote generator to "sign" it, and assembles the document JSON,
 * so tests can make valid documents and then mutate them. The input is held
 * to the rules parse enforces before any quote is generated.
 *
 * Raw JSON members (collateral entry `data`, device `evidence`) are carried as
 * JSON text so tests can express malformed or missing data.
 */
import { sha256, toHex } from "../../src/internal/bytes.js";
import { strictParse } from "../../src/internal/json/index.js";
import { FORMAT_V2 } from "../../src/document/collateral/collateral.js";
import {
  ATTESTATION_V3_FORMAT,
  computeReportDataUnder,
  CRYPTO_MATERIAL_V1_FORMAT,
  type CryptoMaterialItem,
  decodeCollateral,
  DEVICE_EVIDENCE_V1_FORMAT,
  END_OF_YEAR_9999,
  InvalidInputError,
  ISSUED_AT_SIZE,
  NONCE_SIZE,
  parseCryptoMaterial,
  parseDeviceEvidence,
  REPORT_DATA_V1_ALGORITHM,
  REPORT_DATA_V2_ALGORITHM,
  SEV_SNP_REPORT_V1_FORMAT,
  TDX_QUOTE_V1_FORMAT,
  timestampNonce,
} from "../../src/document/document.js";

/** A wire collateral entry. `data` is raw JSON text; undefined omits the member. */
export interface WireEntry {
  id?: string;
  role?: string;
  format?: string;
  /** Omitted from the wire when empty. */
  subjects?: string[];
  data?: string;
}

/** A device_evidence item to build. `evidence` is raw JSON text; undefined is null. */
export interface BuildDeviceEvidenceItem {
  id?: string;
  kind?: string;
  vendor?: string;
  format?: string;
  evidence?: string;
}

/** What build needs: the nonce, and the sections and collateral to include. */
export interface BuildInput {
  nonce?: Uint8Array;
  /** When set, takes the place of `nonce`: the document is timestamped. */
  issuedAt?: Date;
  cryptoMaterial?: CryptoMaterialItem[];
  deviceEvidence?: BuildDeviceEvidenceItem[];
  collateral?: WireEntry[];
  /** Empty or absent means legacy (v2). */
  collateralFormat?: string;
}

/** Produces the CPU evidence for a REPORT_DATA: the evidence format and the raw report or quote. */
export type QuoteGenerator = (
  reportData: Uint8Array,
) => { format: string; report: Uint8Array } | Promise<{ format: string; report: Uint8Array }>;

/** The serialized document shape, as a plain object tests can mutate. */
export interface RawDocument {
  format: string;
  /** `nonce` and `issued_at` are omitted when empty. */
  challenge: { nonce: string; issued_at: string; report_data: string; report_data_algorithm: string };
  cpu_evidence: {
    format: string;
    report_base64: string;
    endorsed: { crypto_material_hash: string; device_evidence_hash: string };
  };
  crypto_material: string;
  device_evidence: string;
  /** Omitted when empty. */
  collateral_format?: string;
  collateral: WireEntry[];
}

const q = (s: string): string => JSON.stringify(s);
const omitEmpty = (name: string, value: string): string => (value === "" ? "" : `${q(name)}:${q(value)},`);

export function b64(bytes: Uint8Array | string): string {
  return Buffer.from(typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes).toString("base64");
}

/** Serializes one entry: id, role and format always; subjects when non-empty; data when defined. */
export function marshalEntry(e: WireEntry): string {
  let s = `{"id":${q(e.id ?? "")},"role":${q(e.role ?? "")},"format":${q(e.format ?? "")}`;
  if (e.subjects !== undefined && e.subjects.length > 0) s += `,"subjects":${JSON.stringify(e.subjects)}`;
  if (e.data !== undefined) s += `,"data":${e.data}`;
  return s + "}";
}

/** Serializes a collateral array; undefined serializes as []. */
export function marshalEntries(entries: readonly WireEntry[] | undefined): string {
  return `[${(entries ?? []).map(marshalEntry).join(",")}]`;
}

/** Serializes a document in wire member order (format, challenge, cpu_evidence, sections, collateral). */
export function marshalDocument(raw: RawDocument): Uint8Array {
  const c = raw.challenge;
  const cpu = raw.cpu_evidence;
  let s =
    `{"format":${q(raw.format)}` +
    `,"challenge":{${omitEmpty("nonce", c.nonce)}${omitEmpty("issued_at", c.issued_at)}"report_data":${q(c.report_data)},"report_data_algorithm":${q(c.report_data_algorithm)}}` +
    `,"cpu_evidence":{"format":${q(cpu.format)},"report_base64":${q(cpu.report_base64)}` +
    `,"endorsed":{"crypto_material_hash":${q(cpu.endorsed.crypto_material_hash)},"device_evidence_hash":${q(cpu.endorsed.device_evidence_hash)}}}` +
    `,"crypto_material":${q(raw.crypto_material)},"device_evidence":${q(raw.device_evidence)}`;
  if (raw.collateral_format !== undefined && raw.collateral_format !== "") {
    s += `,"collateral_format":${q(raw.collateral_format)}`;
  }
  s += `,"collateral":${marshalEntries(raw.collateral)}}`;
  return new TextEncoder().encode(s);
}

function marshalCryptoMaterial(items: readonly CryptoMaterialItem[]): Uint8Array {
  const list = items.map((i) => `{"id":${q(i.id)},"format":${q(i.format)},"data":${q(i.data)}}`).join(",");
  return new TextEncoder().encode(`{"format":${q(CRYPTO_MATERIAL_V1_FORMAT)},"items":[${list}]}`);
}

function marshalDeviceEvidence(items: readonly BuildDeviceEvidenceItem[]): Uint8Array {
  const list = items
    .map(
      (i) =>
        `{"id":${q(i.id ?? "")},"kind":${q(i.kind ?? "")},"vendor":${q(i.vendor ?? "")},"format":${q(i.format ?? "")},"evidence":${i.evidence ?? "null"}}`,
    )
    .join(",");
  return new TextEncoder().encode(`{"format":${q(DEVICE_EVIDENCE_V1_FORMAT)},"items":[${list}]}`);
}

interface Endorsed {
  cryptoMaterial: string;
  deviceEvidence: string;
  cryptoHash: Uint8Array;
  deviceHash: Uint8Array;
  reportData: Uint8Array;
}

/** Serializes each section once, holds it to parse's rules, and derives REPORT_DATA. */
async function endorse(
  algorithm: string,
  nonce: Uint8Array,
  cryptoMaterial: readonly CryptoMaterialItem[],
  deviceEvidence: readonly BuildDeviceEvidenceItem[],
): Promise<Endorsed> {
  if (nonce.length !== NONCE_SIZE) throw new Error(`nonce must be ${NONCE_SIZE} bytes, got ${nonce.length}`);
  const cryptoBytes = marshalCryptoMaterial(cryptoMaterial);
  const deviceBytes = marshalDeviceEvidence(deviceEvidence);
  const e = {
    cryptoMaterial: b64(cryptoBytes),
    deviceEvidence: b64(deviceBytes),
    cryptoHash: await sha256(cryptoBytes),
    deviceHash: await sha256(deviceBytes),
  };
  parseCryptoMaterial(e.cryptoMaterial);
  parseDeviceEvidence(e.deviceEvidence);
  return { ...e, reportData: await computeReportDataUnder(algorithm, nonce, e.cryptoHash, e.deviceHash) };
}

function invalid(err: unknown): InvalidInputError {
  return new InvalidInputError((err as Error).message);
}

/** Builds a document, also returning the assembled document object so tests can mutate and re-marshal it. */
export async function buildDocument(
  input: BuildInput,
  generateQuote: QuoteGenerator | undefined,
): Promise<{ raw: RawDocument; bytes: Uint8Array }> {
  if (generateQuote === undefined) throw new InvalidInputError("a quote generator is required");
  // Copied so a caller reusing its buffer cannot change the nonce mid-build.
  let nonce: Uint8Array = (input.nonce ?? new Uint8Array()).slice();
  let bound = { nonce: toHex(nonce), issued_at: "", report_data_algorithm: REPORT_DATA_V1_ALGORITHM };
  if (input.issuedAt !== undefined) {
    const seconds = Math.floor(input.issuedAt.getTime() / 1000);
    if (nonce.length !== 0 || !(seconds >= 0 && seconds <= END_OF_YEAR_9999)) {
      throw new InvalidInputError("a timestamped document takes no nonce and a time from 1970 to 9999");
    }
    nonce = timestampNonce(input.issuedAt);
    bound = { nonce: "", issued_at: toHex(nonce.slice(NONCE_SIZE - ISSUED_AT_SIZE)), report_data_algorithm: REPORT_DATA_V2_ALGORITHM };
  }
  const collateralFormat = input.collateralFormat ?? "";
  const entries = input.collateral ?? [];
  let sections: Endorsed;
  try {
    sections = await endorse(bound.report_data_algorithm, nonce, input.cryptoMaterial ?? [], input.deviceEvidence ?? []);
  } catch (err) {
    throw invalid(err);
  }
  // Reject collateral parse would refuse before it costs a hardware quote.
  try {
    decodeCollateral(collateralFormat, strictParse(new TextEncoder().encode(marshalEntries(entries))));
  } catch (err) {
    throw invalid(err);
  }
  const { format, report } = await generateQuote(sections.reportData.slice());
  if (format !== SEV_SNP_REPORT_V1_FORMAT && format !== TDX_QUOTE_V1_FORMAT) {
    throw new Error(`quote generator returned unsupported evidence format ${q(format)}`);
  }
  if (report.length === 0) throw new Error("quote generator returned an empty report");

  const raw: RawDocument = {
    format: ATTESTATION_V3_FORMAT,
    challenge: { ...bound, report_data: toHex(sections.reportData) },
    cpu_evidence: {
      format,
      report_base64: b64(report),
      endorsed: {
        crypto_material_hash: toHex(sections.cryptoHash),
        device_evidence_hash: toHex(sections.deviceHash),
      },
    },
    crypto_material: sections.cryptoMaterial,
    device_evidence: sections.deviceEvidence,
    // Preserve the wire shape accepted by legacy v3 verifiers.
    collateral_format: collateralFormat === FORMAT_V2 ? undefined : collateralFormat || undefined,
    collateral: entries.map((e) => ({ ...e })),
  };
  return { raw, bytes: marshalDocument(raw) };
}

/** Builds a document and returns its bytes. */
export async function build(input: BuildInput, generateQuote: QuoteGenerator | undefined): Promise<Uint8Array> {
  return (await buildDocument(input, generateQuote)).bytes;
}

/** A quote generator returning a fixed format and report, recording what it was asked to sign. */
export function fakeQuote(format: string, report: Uint8Array, signed?: { reportData?: Uint8Array }): QuoteGenerator {
  return (reportData) => {
    if (signed !== undefined) signed.reportData = reportData;
    return { format, report };
  };
}
