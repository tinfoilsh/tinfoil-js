/**
 * Tests for the v3 attestation document: parsing and REPORT_DATA binding,
 * collateral format handling, collateral accessors, config and runtime
 * accessors, and the attested-keys envelope vectors. The builder in
 * helpers/builder.ts only makes fixtures; it is not itself under test.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { dangerousTestOnlyDecode } from "../conformance/testing.js";
import {
  AMD_CRL_V1_FORMAT,
  AMD_VCEK_V1_FORMAT,
  CONFIG_ENDORSEMENT_V1_FORMAT,
  CONFIG_ID,
  decode as decodeCollateralSet,
  decodeEntries,
  FORMAT_V2,
  FORMAT_V3,
  FRESHNESS_ID_CODE,
  FRESHNESS_ID_PLATFORM,
  INTEL_PCS_V1_FORMAT,
  NotFoundError,
  ROLE_ENDORSEMENT,
  ROLE_REFERENCE_VALUES,
  SIGSTORE_CODE_V1_FORMAT,
  SIGSTORE_FRESHNESS_V1_FORMAT,
  SIGSTORE_PLATFORM_V1_FORMAT,
  SUBJECT_CPU,
  type CollateralSet,
} from "../src/document/collateral/collateral.js";
import { CONTAINER_PROVENANCE_V1_FORMAT } from "../src/document/collateral/container.js";
import {
  computeReportData,
  CRYPTO_MATERIAL_ID_HPKE,
  CRYPTO_MATERIAL_ID_TLS,
  Document,
  InvalidInputError,
  KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
  KEY_SPKI_FP_SHA256_V1_FORMAT,
  KEY_SPKI_V1_FORMAT,
  KEY_X25519_HPKE_V1_FORMAT,
  NONCE_SIZE,
  parse,
  parseCryptoMaterial,
  parseTimestamped,
  REPORT_DATA_V1_ALGORITHM,
  REPORT_DATA_V2_ALGORITHM,
  SEV_SNP_REPORT_V1_FORMAT,
  TDX_QUOTE_V1_FORMAT,
  timestampNonce,
  type CryptoMaterialItem,
  type DecodedDocument,
} from "../src/document/document.js";
import type { JsonObject, JsonValue } from "../src/internal/json/index.js";
import { strictParse } from "../src/internal/json/index.js";
import {
  b64,
  build,
  buildDocument,
  fakeQuote,
  marshalDocument,
  marshalEntries,
  type RawDocument,
  type WireEntry,
} from "./helpers/builder.js";

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const repeat = (byte: number, n: number): Uint8Array => new Uint8Array(n).fill(byte);
const sha = (b: Uint8Array | string): Uint8Array => new Uint8Array(createHash("sha256").update(b).digest());

function testNonce(): Uint8Array {
  return Uint8Array.from({ length: NONCE_SIZE }, (_, i) => i);
}

/**
 * A well-formed document around a dummy 1184-byte SEV report, with tls and
 * hpke keys, no devices, and one vcek entry.
 */
async function buildTestDocument(nonce: Uint8Array): Promise<{ raw: RawDocument; bytes: Uint8Array }> {
  return buildDocument(
    {
      nonce,
      cryptoMaterial: [
        { id: CRYPTO_MATERIAL_ID_TLS, format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: hex(repeat(0xaa, 32)) },
        { id: CRYPTO_MATERIAL_ID_HPKE, format: KEY_X25519_HPKE_V1_FORMAT, data: hex(repeat(0xbb, 32)) },
      ],
      deviceEvidence: [],
      collateral: [
        {
          id: "cpu-endorsement",
          role: ROLE_ENDORSEMENT,
          format: AMD_VCEK_V1_FORMAT,
          subjects: [SUBJECT_CPU],
          data: `{"vcek_der_base64":"","cert_chain_pem":""}`,
        },
      ],
    },
    fakeQuote(SEV_SNP_REPORT_V1_FORMAT, repeat(0x01, 1184)),
  );
}

/** Decodes a wire collateral array as parse does (strict JSON, then collateral.Decode). */
function decodeWire(entries: WireEntry[]): CollateralSet {
  return decodeCollateralSet(decodeEntries(strictParse(enc(marshalEntries(entries)))));
}

/** A Document constructed from decoded fields, bypassing parse. Unbound: no REPORT_DATA. */
function docWith(fields: Partial<DecodedDocument>): Document {
  return new Document({
    challenge: { nonce: "", issuedAt: "", reportData: "", reportDataAlgorithm: "" },
    cpuEvidence: { format: "", report: new Uint8Array() },
    endorsedHashes: { cryptoMaterial: "", deviceEvidence: "" },
    cryptoMaterialRaw: new Uint8Array(),
    deviceEvidenceRaw: new Uint8Array(),
    cryptoMaterial: [],
    deviceEvidence: [],
    collateralFormat: "",
    collateral: decodeCollateralSet([]),
    ...fields,
  });
}

/** Decodes entries as parse does, into a Document whose CPU evidence has the given format. */
function documentWithCollateral(evidenceFormat: string, entries: WireEntry[]): Document {
  return docWith({ cpuEvidence: { format: evidenceFormat, report: new Uint8Array() }, collateral: decodeWire(entries) });
}

/**
 * Decodes the endorsed section field, applies mutate to its text, and
 * re-encodes it without updating the endorsed hashes.
 */
function mutateSection(docBytes: Uint8Array, field: string, mutate: (section: string) => string): Uint8Array {
  const loose = JSON.parse(dec(docBytes)) as Record<string, unknown>;
  const section = Buffer.from(loose[field] as string, "base64").toString("utf8");
  loose[field] = Buffer.from(mutate(section), "utf8").toString("base64");
  return enc(JSON.stringify(loose));
}

const mutateCryptoSection = (docBytes: Uint8Array, mutate: (section: string) => string): Uint8Array =>
  mutateSection(docBytes, "crypto_material", mutate);

function setTopLevel(docBytes: Uint8Array, mutate: (loose: Record<string, unknown>) => void): Uint8Array {
  const loose = JSON.parse(dec(docBytes)) as Record<string, unknown>;
  mutate(loose);
  return enc(JSON.stringify(loose));
}

/** Replaces the first occurrence, as bytes.Replace(..., 1). */
function replaceOnce(docBytes: Uint8Array, from: string, to: string): Uint8Array {
  const s = dec(docBytes);
  expect(s.includes(from)).toBe(true);
  return enc(s.replace(from, () => to));
}

function thrown(f: () => unknown): Error {
  try {
    f();
  } catch (err) {
    return err as Error;
  }
  throw new Error("expected an error");
}

const bundleMember = (v: unknown, key: string): unknown => (v as JsonObject).get(key);

// ---------------------------------------------------------------- document parsing

describe("document parsing", () => {
  it("a built document parses, binds REPORT_DATA and returns copies of its items", async () => {
    const nonce = testNonce();
    const { raw: built, bytes } = await buildTestDocument(nonce);

    const doc = await parse(bytes, nonce);
    const reportData = doc.expectedReportData();
    expect(reportData).toBeDefined();
    expect(hex(reportData!)).toBe(built.challenge.report_data);

    const items = doc.cryptoMaterialItems();
    expect(items).toHaveLength(2);
    expect(items[0]!.id).toBe(CRYPTO_MATERIAL_ID_TLS);
    const tls = doc.cryptoMaterialItem(CRYPTO_MATERIAL_ID_TLS);
    expect(tls).toBeDefined();
    expect(tls!.format).toBe(KEY_SPKI_FP_SHA256_V1_FORMAT);
    const original = { ...tls! };
    (items[0] as { data: string }).data = "changed";
    (tls as { data: string }).data = "changed again";
    expect(doc.cryptoMaterialItems()[0]).toEqual(original);
    expect(doc.cryptoMaterialItem(CRYPTO_MATERIAL_ID_TLS)).toEqual(original);

    expect(doc.deviceEvidenceItems()).toEqual([]);
  });

  it("expectedReportData is undefined unless the document was parsed", async () => {
    // Both an unbound decode and a Document built from fields are unbound.
    const { bytes } = await buildTestDocument(testNonce());
    for (const doc of [await dangerousTestOnlyDecode(bytes), docWith({})]) {
      expect(doc.expectedReportData()).toBeUndefined();
    }
  });

  // CpuEvidence is a plain interface in TS with no clone method; copying is
  // covered by the next test.
  it.skip("cpu evidence clone (no clone method in TS)", () => {});

  it("cpuEvidence returns a copy", () => {
    const doc = docWith({ cpuEvidence: { format: SEV_SNP_REPORT_V1_FORMAT, report: enc("report") } });
    const evidence = doc.cpuEvidence();
    evidence.report[0] = "!".charCodeAt(0);
    expect(doc.cpuEvidence().report).toEqual(enc("report"));
  });

  it("deviceEvidenceItems returns copies", () => {
    const evidence = strictParse(enc(`{"nonce":"original"}`));
    const doc = docWith({ deviceEvidence: [{ id: "gpu", kind: "", vendor: "", format: "", evidence }] });
    const items = doc.deviceEvidenceItems();
    (items[0] as { id: string }).id = "changed";
    // The evidence value is typed read-only; the deep-copy test below covers
    // mutation through a cast.
    const again = doc.deviceEvidenceItems();
    expect(again[0]!.id).toBe("gpu");
    expect(bundleMember(again[0]!.evidence, "nonce")).toBe("original");
  });

  it("rejects a nonce that does not match the challenge", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const other = testNonce();
    other[0]! ^= 0xff;
    await expect(parse(bytes, other)).rejects.toThrow("challenge nonce does not match the expected nonce");
  });

  it("a nonce of the wrong length is an InvalidInputError", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const longer = new Uint8Array(NONCE_SIZE + 1);
    longer.set(nonce);
    for (const n of [new Uint8Array(0), nonce.slice(0, NONCE_SIZE - 1), longer]) {
      await expect(parse(bytes, n)).rejects.toBeInstanceOf(InvalidInputError);
    }
  });

  it("rejects tampered device_evidence", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = mutateSection(bytes, "device_evidence", (s) => s.replace(`{"format"`, `{ "format"`));
    expect(tampered).not.toEqual(bytes);
    await expect(parse(tampered, nonce)).rejects.toThrow("device_evidence hash does not match");
  });

  it("rejects a challenge report_data that does not match the recomputed value", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = setTopLevel(bytes, (loose) => {
      (loose.challenge as Record<string, string>).report_data = hex(repeat(0x11, 64));
    });
    await expect(parse(tampered, nonce)).rejects.toThrow("challenge report_data does not match the recomputed value");
  });

  it("rejects crypto_material whose transported bytes changed", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = mutateCryptoSection(bytes, (s) => s.replace(`{"format"`, `{ "format"`));
    expect(tampered).not.toEqual(bytes);
    await expect(parse(tampered, nonce)).rejects.toThrow("crypto_material hash");
  });

  it("rejects a tampered key", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = mutateCryptoSection(bytes, (s) => s.replace(hex(repeat(0xaa, 32)), hex(repeat(0xac, 32))));
    expect(tampered).not.toEqual(bytes);
    await expect(parse(tampered, nonce)).rejects.toThrow("crypto_material hash");
  });

  it("rejects unknown top-level members", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = setTopLevel(bytes, (loose) => {
      loose.generated_at = "2026-01-01T00:00:00Z";
    });
    await expect(parse(tampered, nonce)).rejects.toThrow();
  });

  it("rejects an unknown report_data_algorithm", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = replaceOnce(bytes, REPORT_DATA_V1_ALGORITHM, "https://tinfoil.sh/report-data/v9");
    await expect(parse(tampered, nonce)).rejects.toThrow("report_data_algorithm");
  });

  it("rejects duplicate crypto_material item ids", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const filler = hex(repeat(0xcc, 32));
    const dup = mutateCryptoSection(bytes, (s) =>
      s.replace(
        `"items":[{"id":"tls"`,
        `"items":[{"id":"tls","format":"${KEY_SPKI_FP_SHA256_V1_FORMAT}","data":"${filler}"},{"id":"tls"`,
      ),
    );
    expect(dup).not.toEqual(bytes);
    await expect(parse(dup, nonce)).rejects.toThrow(`duplicate crypto_material item id "tls"`);
  });

  it("rejects key material of the wrong length", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const short = mutateCryptoSection(bytes, (s) => s.replace(hex(repeat(0xaa, 32)), hex(repeat(0xaa, 8))));
    expect(short).not.toEqual(bytes);
    await expect(parse(short, nonce)).rejects.toThrow("must be 32 bytes");
  });

  it("rejects uppercase hex", async () => {
    const nonce = testNonce();
    const { raw: built, bytes } = await buildTestDocument(nonce);
    const upper = replaceOnce(bytes, built.challenge.nonce, built.challenge.nonce.toUpperCase());
    await expect(parse(upper, nonce)).rejects.toThrow("lowercase hex");
  });

  it("rejects non-canonical section base64", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const tampered = setTopLevel(bytes, (loose) => {
      const encoded = loose.crypto_material as string;
      loose.crypto_material = encoded.slice(0, 8) + "\n" + encoded.slice(8);
    });
    await expect(parse(tampered, nonce)).rejects.toThrow("crypto_material is not canonical base64");
  });

  describe("rejects non-canonical report base64", async () => {
    const nonce = testNonce();
    const { raw: built, bytes } = await buildTestDocument(nonce);
    const encoded = built.cpu_evidence.report_base64;
    it("fixture ends in AQE=", () => {
      expect(encoded.endsWith("AQE=")).toBe(true);
    });
    it.each([
      ["embedded newline", encoded.slice(0, 8) + "\n" + encoded.slice(8)],
      ["trailing CRLF", encoded + "\r\n"],
      ["nonzero padding bits", encoded.slice(0, -4) + "AQF="],
    ])("%s", async (_name, variant) => {
      const tampered = replaceOnce(bytes, JSON.stringify(encoded), JSON.stringify(variant));
      expect(tampered).not.toEqual(bytes);
      await expect(parse(tampered, nonce)).rejects.toThrow("cpu_evidence.report_base64");
    });
  });

  it("checks the data of each known HPKE key format for its exact size", () => {
    const section = (items: CryptoMaterialItem[]): string =>
      b64(JSON.stringify({ format: "https://tinfoil.sh/crypto-material/v1", items }));
    const hpke = (format: string, bytes: number): CryptoMaterialItem => ({ id: CRYPTO_MATERIAL_ID_HPKE, format, data: "ab".repeat(bytes) });

    expect(parseCryptoMaterial(section([hpke(KEY_X25519_HPKE_V1_FORMAT, 32)])).items).toHaveLength(1);
    const hybrid = parseCryptoMaterial(section([hpke(KEY_MLKEM768_X25519_HPKE_V1_FORMAT, 1216)])).items;
    expect(hybrid).toEqual([hpke(KEY_MLKEM768_X25519_HPKE_V1_FORMAT, 1216)]);

    for (const bytes of [32, 1184, 1215, 1217]) {
      expect(() => parseCryptoMaterial(section([hpke(KEY_MLKEM768_X25519_HPKE_V1_FORMAT, bytes)]))).toThrow(
        `crypto_material item "hpke" data must be 1216 bytes, got ${bytes}`,
      );
    }
    expect(() => parseCryptoMaterial(section([hpke(KEY_X25519_HPKE_V1_FORMAT, 1216)]))).toThrow(
      `crypto_material item "hpke" data must be 32 bytes, got 1216`,
    );
    expect(() =>
      parseCryptoMaterial(section([{ id: "hpke", format: KEY_MLKEM768_X25519_HPKE_V1_FORMAT, data: "AB".repeat(1216) }])),
    ).toThrow(`crypto_material item "hpke" data is not lowercase hex`);
  });

  it("keeps an item under another id in an unknown format, with the generic data rules only", () => {
    const items: CryptoMaterialItem[] = [
      { id: CRYPTO_MATERIAL_ID_HPKE, format: KEY_MLKEM768_X25519_HPKE_V1_FORMAT, data: "cd".repeat(1216) },
      { id: "extra", format: "https://example.com/key/v9", data: "ef".repeat(7) },
    ];
    const encoded = b64(JSON.stringify({ format: "https://tinfoil.sh/crypto-material/v1", items }));
    expect(parseCryptoMaterial(encoded).items).toEqual(items);
  });

  it("rejects odd-length or empty data of an unknown key format", async () => {
    const nonce = testNonce();
    const { bytes } = await buildTestDocument(nonce);
    const insert = (item: string) => mutateCryptoSection(bytes, (s) => s.replace(`"items":[`, `"items":[${item},`));

    await expect(
      parse(insert(`{"id":"x","format":"https://example.com/key/v9","data":"abc"}`), nonce),
    ).rejects.toThrow(`crypto_material item "x" data is not lowercase hex`);
    await expect(parse(insert(`{"id":"x","format":"https://example.com/key/v9","data":""}`), nonce)).rejects.toThrow(
      `crypto_material item "x" data is empty`,
    );
  });

  it("rejects duplicate collateral entry ids", async () => {
    const nonce = testNonce();
    const { raw } = await buildTestDocument(nonce);
    raw.collateral.push({
      id: raw.collateral[0]!.id,
      role: ROLE_REFERENCE_VALUES,
      format: SIGSTORE_CODE_V1_FORMAT,
      data: `{}`,
    });
    await expect(parse(marshalDocument(raw), nonce)).rejects.toThrow(`duplicate collateral entry id "cpu-endorsement"`);
  });

  it("freshness selects the witness by artifact id", () => {
    const doc = documentWithCollateral("", [
      {
        id: FRESHNESS_ID_CODE,
        role: ROLE_REFERENCE_VALUES,
        format: SIGSTORE_FRESHNESS_V1_FORMAT,
        data: `{"sigstore_bundle":{"mediaType":"code"}}`,
      },
      {
        id: FRESHNESS_ID_PLATFORM,
        role: ROLE_REFERENCE_VALUES,
        format: SIGSTORE_FRESHNESS_V1_FORMAT,
        data: `{"sigstore_bundle":{"mediaType":"platform"}}`,
      },
    ]);

    expect(bundleMember(doc.freshness(FRESHNESS_ID_CODE).bundle, "mediaType")).toBe("code");
    expect(bundleMember(doc.freshness(FRESHNESS_ID_PLATFORM).bundle, "mediaType")).toBe("platform");
    for (const id of ["", "missing-freshness"]) {
      expect(() => doc.freshness(id)).toThrow(NotFoundError);
    }
  });

  it("sigstoreCode and sigstorePlatform return the references or NotFoundError", () => {
    const entry = (format: string, repo: string): WireEntry => ({
      id: format,
      role: ROLE_REFERENCE_VALUES,
      format,
      data: `{"repo":"${repo}","tag":"v1","digest":"${"ab".repeat(32)}","sigstore_bundle":{"mediaType":"${repo}"}}`,
    });
    const doc = documentWithCollateral("", [
      entry(SIGSTORE_CODE_V1_FORMAT, "org/code"),
      entry(SIGSTORE_PLATFORM_V1_FORMAT, "org/platform"),
    ]);

    const code = doc.sigstoreCode();
    expect(code.repo).toBe("org/code");
    expect(code.tag).toBe("v1");
    expect(code.digest).toBe("ab".repeat(32));
    expect(bundleMember(code.bundle, "mediaType")).toBe("org/code");

    expect(doc.sigstorePlatform().repo).toBe("org/platform");

    expect(() => docWith({}).sigstoreCode()).toThrow(NotFoundError);
    expect(() => docWith({}).sigstorePlatform()).toThrow(NotFoundError);

    const malformed = { ...entry(SIGSTORE_CODE_V1_FORMAT, "org/code"), data: `{"repo":"org/code","unknown":1}` };
    const err = thrown(() => decodeWire([malformed]));
    expect(err.message).toContain(`parsing ${SIGSTORE_CODE_V1_FORMAT} collateral entry`);
    expect(err).not.toBeInstanceOf(NotFoundError);
  });

  it("rejects duplicate freshness artifact ids", async () => {
    const nonce = testNonce();
    const { raw } = await buildTestDocument(nonce);
    const entry: WireEntry = {
      id: FRESHNESS_ID_CODE,
      role: ROLE_REFERENCE_VALUES,
      format: SIGSTORE_FRESHNESS_V1_FORMAT,
      data: `{"sigstore_bundle":{}}`,
    };
    raw.collateral.push(entry, entry);
    await expect(parse(marshalDocument(raw), nonce)).rejects.toThrow(
      `duplicate collateral entry id "${FRESHNESS_ID_CODE}"`,
    );
  });

  it("computeReportData hashes the algorithm, nonce and section hashes into 64 zero-padded bytes", async () => {
    const nonce = testNonce();
    const cmHash = sha("crypto");
    const deHash = sha("device");

    const got = await computeReportData(nonce, cmHash, deHash);
    const want = new Uint8Array(64);
    want.set(
      createHash("sha256").update(REPORT_DATA_V1_ALGORITHM).update(nonce).update(cmHash).update(deHash).digest(),
    );
    expect(got).toEqual(want);
    expect(got.slice(32)).toEqual(new Uint8Array(32));

    await expect(computeReportData(nonce.slice(0, 16), cmHash, deHash)).rejects.toThrow();
  });

  it("the endorsed hashes are over the transported section bytes", async () => {
    const nonce = testNonce();
    const { raw: built, bytes } = await buildTestDocument(nonce);
    const loose = JSON.parse(dec(bytes)) as Record<string, string>;
    const section = (field: string) => new Uint8Array(Buffer.from(loose[field]!, "base64"));
    expect(hex(sha(section("crypto_material")))).toBe(built.cpu_evidence.endorsed.crypto_material_hash);
    expect(hex(sha(section("device_evidence")))).toBe(built.cpu_evidence.endorsed.device_evidence_hash);
  });
});

// ---------------------------------------------------------------- timestamped documents

describe("timestamped documents", () => {
  const issuedAt = new Date("2026-12-12T01:02:03.999Z");
  const issuedAtHex = "000000006b1c9d0b";
  const endOfYear9999 = new Date("9999-12-31T23:59:59Z");
  const cryptoMaterial = [{ id: CRYPTO_MATERIAL_ID_TLS, format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: hex(repeat(0xaa, 32)) }];

  /** Builds a document of either kind over the same sections, with the REPORT_DATA its quote signed. */
  async function buildSigned(challenge: { nonce?: Uint8Array; issuedAt?: Date }) {
    const signed: { reportData?: Uint8Array } = {};
    const built = await buildDocument({ ...challenge, cryptoMaterial }, fakeQuote(SEV_SNP_REPORT_V1_FORMAT, repeat(0x01, 1184), signed));
    return { ...built, signed: signed.reportData! };
  }

  function withChallenge(raw: RawDocument, edit: (c: RawDocument["challenge"]) => void): Uint8Array {
    const challenge = { ...raw.challenge };
    edit(challenge);
    return marshalDocument({ ...raw, challenge });
  }

  it("a built document parses, binds REPORT_DATA and returns its time", async () => {
    const { raw: built, bytes, signed } = await buildSigned({ issuedAt });
    expect(dec(bytes)).not.toContain(`"nonce"`);
    expect(built.challenge.issued_at).toBe(issuedAtHex);

    const doc = await parseTimestamped(bytes);
    // The time is bound to the second, and the accessor returns a copy.
    doc.issuedAt()!.setTime(0);
    expect(doc.issuedAt()).toEqual(new Date("2026-12-12T01:02:03Z"));
    const want = new Uint8Array(64);
    want.set(
      createHash("sha256")
        .update("https://tinfoil.sh/report-data/v2")
        .update(Buffer.from("00".repeat(24) + issuedAtHex, "hex"))
        .update(sha(sectionBytes(bytes, "crypto_material")))
        .update(sha(sectionBytes(bytes, "device_evidence")))
        .digest(),
    );
    expect(doc.expectedReportData()).toEqual(want);
    expect(signed).toEqual(want);
    expect((await dangerousTestOnlyDecode(bytes)).issuedAt()).toBeUndefined();
  });

  it("accepts the last second of the year 9999 and no later time", async () => {
    const { raw: built, bytes } = await buildSigned({ issuedAt: endOfYear9999 });
    expect(built.challenge.issued_at).toBe("0000003afff4417f");
    expect((await parseTimestamped(bytes)).issuedAt()).toEqual(endOfYear9999);

    for (const later of ["0000003afff44180", "001fffffffffffff", "0020000000000000", "ffffffffffffffff"]) {
      const changed = withChallenge(built, (c) => (c.issued_at = later));
      await expect(parseTimestamped(changed), later).rejects.toThrow("challenge.issued_at is out of range");
    }
  });

  it("nonce and timestamped documents do not pass for each other", async () => {
    const timestamped = await buildSigned({ issuedAt });
    // A nonce document for the very bytes that stand for the time.
    const nonce = timestampNonce(issuedAt);
    const challenged = await buildSigned({ nonce });
    expect(challenged.signed).not.toEqual(timestamped.signed);
    expect((await parse(challenged.bytes, nonce)).issuedAt()).toBeUndefined();

    await expect(parse(timestamped.bytes, nonce)).rejects.toThrow("a timestamped document answers no nonce");
    await expect(parseTimestamped(challenged.bytes)).rejects.toThrow("document carries no challenge.issued_at");
    const both = withChallenge(challenged.raw, (c) => (c.issued_at = issuedAtHex));
    await expect(parse(both, nonce)).rejects.toThrow("challenge.issued_at needs");

    // Relabeled as the other kind, each still carries its own REPORT_DATA.
    const asTimestamped = withChallenge(challenged.raw, (c) => {
      c.nonce = "";
      c.issued_at = issuedAtHex;
      c.report_data_algorithm = REPORT_DATA_V2_ALGORITHM;
    });
    await expect(parseTimestamped(asTimestamped)).rejects.toThrow("challenge report_data does not match the recomputed value");
    const asChallenged = withChallenge(timestamped.raw, (c) => {
      c.nonce = hex(nonce);
      c.issued_at = "";
      c.report_data_algorithm = REPORT_DATA_V1_ALGORITHM;
    });
    await expect(parse(asChallenged, nonce)).rejects.toThrow("challenge report_data does not match the recomputed value");
  });

  describe("parseTimestamped rejects a changed challenge", () => {
    const later = "000000006b1c9d0c";
    it.each<[string, (c: RawDocument["challenge"]) => void, string]>([
      ["another time", (c) => (c.issued_at = later), "challenge report_data does not match the recomputed value"],
      ["no time", (c) => (c.issued_at = ""), "challenge.issued_at must be 8 bytes, got 0"],
      ["a short time", (c) => (c.issued_at = later.slice(2)), "challenge.issued_at must be 8 bytes, got 7"],
      ["uppercase hex", (c) => (c.issued_at = later.toUpperCase()), "challenge.issued_at is not lowercase hex"],
      ["a nonce as well", (c) => (c.nonce = hex(testNonce())), "takes no challenge.nonce"],
      ["the nonce algorithm", (c) => (c.report_data_algorithm = REPORT_DATA_V1_ALGORITHM), "challenge.issued_at needs"],
    ])("%s", async (_name, edit, want) => {
      const { raw } = await buildSigned({ issuedAt });
      await expect(parseTimestamped(withChallenge(raw, edit))).rejects.toThrow(want);
    });
  });

  describe("the other kind's member counts as present when it is empty or null", () => {
    const withMember = (bytes: Uint8Array, member: string) => replaceOnce(bytes, `"challenge":{`, `"challenge":{${member},`);

    it.each([`"nonce":""`, `"nonce":null`])("a timestamped document with %s", async (member) => {
      const { bytes } = await buildSigned({ issuedAt });
      await expect(parseTimestamped(withMember(bytes, member))).rejects.toThrow("takes no challenge.nonce");
    });

    it.each([`"issued_at":""`, `"issued_at":null`])("a nonce document with %s", async (member) => {
      const nonce = testNonce();
      const { bytes } = await buildSigned({ nonce });
      await expect(parse(withMember(bytes, member), nonce)).rejects.toThrow("challenge.issued_at needs");
    });
  });

  it("build rejects a time with a nonce, before 1970, after 9999 or invalid", async () => {
    const quote = fakeQuote(SEV_SNP_REPORT_V1_FORMAT, enc("report"));
    const afterYear9999 = new Date(endOfYear9999.getTime() + 1000);
    const times = [new Date(-1), afterYear9999, new Date(NaN)];
    for (const input of [{ issuedAt, nonce: testNonce() }, ...times.map((issuedAt) => ({ issuedAt }))]) {
      await expect(build(input, quote)).rejects.toBeInstanceOf(InvalidInputError);
    }
  });
});

// ---------------------------------------------------------------- collateral format

describe("collateral format", () => {
  describe("round-trips through build and parse", () => {
    it.each(["", FORMAT_V2, FORMAT_V3])("%j", async (format) => {
      const nonce = testNonce();
      const data = await build(
        { nonce, collateralFormat: format },
        fakeQuote(SEV_SNP_REPORT_V1_FORMAT, enc("quote")),
      );
      const doc = await parse(data, nonce);
      if (format === FORMAT_V3) {
        expect(doc.collateralFormat()).toBe(format);
      } else {
        expect(doc.collateralFormat()).toBe(FORMAT_V2);
        expect(dec(data)).not.toContain("collateral_format");
      }
    });
  });

  describe("rejects incompatible collateral formats in build and parse", () => {
    const legacy: WireEntry = {
      id: "code",
      role: ROLE_REFERENCE_VALUES,
      format: SIGSTORE_CODE_V1_FORMAT,
      data: `{"digest":"digest","sigstore_bundle":{}}`,
    };
    const config: WireEntry = {
      id: CONFIG_ID,
      role: ROLE_REFERENCE_VALUES,
      format: CONFIG_ENDORSEMENT_V1_FORMAT,
      data: `{"endorsement_ref":"sha256:${"a".repeat(64)}","config_base64":"eA==","sigstore_bundle":{}}`,
    };
    it.each<{ name: string; format: string; entries: WireEntry[]; want: string }>([
      { name: "unknown", format: "unknown", entries: [], want: "unsupported collateral format" },
      { name: "legacy code in v3", format: FORMAT_V3, entries: [legacy], want: "legacy code collateral" },
      { name: "config without version", format: "", entries: [config], want: "config and runtime collateral require" },
      { name: "config in v2", format: FORMAT_V2, entries: [config], want: "config and runtime collateral require" },
    ])("$name", async ({ format, entries, want }) => {
      const nonce = testNonce();
      await expect(
        build({ nonce, collateralFormat: format, collateral: entries }, () => {
          throw new Error("invalid collateral must be rejected before requesting a quote");
        }),
      ).rejects.toThrow(want);

      const { raw } = await buildDocument({ nonce }, fakeQuote(SEV_SNP_REPORT_V1_FORMAT, enc("quote")));
      raw.collateral_format = format;
      raw.collateral = entries;
      await expect(parse(marshalDocument(raw), nonce)).rejects.toThrow(want);
    });
  });
});

// ---------------------------------------------------------------- collateral accessors

const cpuEntry = (id: string, format: string, data: string): WireEntry => ({
  id,
  role: ROLE_ENDORSEMENT,
  format,
  subjects: [SUBJECT_CPU],
  data,
});

/** Both platforms' CPU collateral. */
const allPlatformEntries = (): WireEntry[] => [
  cpuEntry("vcek", AMD_VCEK_V1_FORMAT, `{"vcek_der_base64":"${b64("vcek der")}","cert_chain_pem":"chain"}`),
  cpuEntry("crl", AMD_CRL_V1_FORMAT, `{"crl_der_base64":"${b64("crl der")}"}`),
  cpuEntry(
    "pcs",
    INTEL_PCS_V1_FORMAT,
    `{"responses":[{"url":"https://pcs.example","headers":{},"body_base64":"${b64("body")}"}]}`,
  ),
];

describe("collateral accessors", () => {
  it("cpuEndorsements selects the evidence platform", () => {
    const sev = documentWithCollateral(SEV_SNP_REPORT_V1_FORMAT, allPlatformEntries()).cpuEndorsements();
    expect(sev).toEqual({
      amdVcek: { vcekDer: enc("vcek der"), certChainPem: "chain" },
      amdCrl: { crlDer: enc("crl der") },
    });

    const tdx = documentWithCollateral(TDX_QUOTE_V1_FORMAT, allPlatformEntries()).cpuEndorsements();
    expect(tdx).toEqual({
      intelPcs: { responses: [{ url: "https://pcs.example", headers: new Map(), body: enc("body") }] },
    });

    const unknown = documentWithCollateral("https://example.com/format/unknown", allPlatformEntries()).cpuEndorsements();
    expect(unknown).toEqual({});
  });

  it("cpuEndorsements leaves missing collateral unset", () => {
    for (const format of [SEV_SNP_REPORT_V1_FORMAT, TDX_QUOTE_V1_FORMAT]) {
      const en = documentWithCollateral(format, []).cpuEndorsements();
      expect(en.amdVcek).toBeUndefined();
      expect(en.amdCrl).toBeUndefined();
      expect(en.intelPcs).toBeUndefined();
    }
  });

  it("cpuEndorsements returns copies", () => {
    const doc = documentWithCollateral(SEV_SNP_REPORT_V1_FORMAT, allPlatformEntries());
    const en = doc.cpuEndorsements();
    en.amdVcek!.vcekDer[0] = "!".charCodeAt(0);
    (en as { amdCrl?: unknown }).amdCrl = undefined;
    const again = doc.cpuEndorsements();
    expect(again.amdVcek!.vcekDer).toEqual(enc("vcek der"));
    expect(again.amdCrl).toBeDefined();
  });

  it("reference-value accessors return copies", () => {
    // Bundles are parsed, ReadonlyMap JSON values shared by design, so the
    // test checks the returned struct is a fresh copy and the bundles decode
    // as sent.
    const doc = documentWithCollateral("", [
      {
        id: "code",
        role: ROLE_REFERENCE_VALUES,
        format: SIGSTORE_CODE_V1_FORMAT,
        data: `{"repo":"o/r","tag":"v1","digest":"ab","sigstore_bundle":{"a":1}}`,
      },
      {
        id: FRESHNESS_ID_CODE,
        role: ROLE_REFERENCE_VALUES,
        format: SIGSTORE_FRESHNESS_V1_FORMAT,
        data: `{"sigstore_bundle":{"b":2}}`,
      },
    ]);
    const code = doc.sigstoreCode();
    (code as { repo: string }).repo = "changed";
    const witness = doc.freshness(FRESHNESS_ID_CODE);
    (witness as { format: string }).format = "changed";

    const codeAgain = doc.sigstoreCode();
    expect(codeAgain.repo).toBe("o/r");
    expect((bundleMember(codeAgain.bundle, "a") as { raw: string }).raw).toBe("1");
    const witnessAgain = doc.freshness(FRESHNESS_ID_CODE);
    expect(witnessAgain.format).toBe(SIGSTORE_FRESHNESS_V1_FORMAT);
    expect((bundleMember(witnessAgain.bundle, "b") as { raw: string }).raw).toBe("2");
  });

  it("containerProvenance selects the build attestation by image digest", () => {
    const first = "ab".repeat(32);
    const second = "cd".repeat(32);
    const entry = (id: string, data: string): WireEntry => ({ id, role: ROLE_REFERENCE_VALUES, format: CONTAINER_PROVENANCE_V1_FORMAT, data });
    const doc = documentWithCollateral("", [
      entry("one", `{"digest":"${first}","sigstore_bundle":{"a":[1]}}`),
      entry("two", `{"digest":"${second}","sigstore_bundle":{"b":2}}`),
      entry("again", `{"digest":"${first}","sigstore_bundle":{"c":3}}`),
    ]);
    // The first entry for a digest is the one used, and every call returns a copy.
    (bundleMember(doc.containerProvenance(first), "a") as JsonValue[]).push("changed");
    expect(doc.containerProvenance(first)).toEqual(strictParse(enc(`{"a":[1]}`)));
    expect(doc.containerProvenance(second)).toEqual(strictParse(enc(`{"b":2}`)));
    expect(() => doc.containerProvenance("ef".repeat(32))).toThrow(NotFoundError);

    for (const [data, wantErr] of [
      [`{"digest":"${first.toUpperCase()}","sigstore_bundle":{}}`, "container digest is not lowercase hex"],
      [`{"digest":"sha256:${first}","sigstore_bundle":{}}`, "container digest is not lowercase hex"],
      [`{"digest":"${first}"}`, "is missing sigstore_bundle"],
      [`{"digest":"${first}","sigstore_bundle":{},"repo":"o/r"}`, `unknown object member name "repo"`],
    ] as const) {
      expect(() => decodeWire([entry("one", data)])).toThrow(wantErr);
    }
  });
});

// ---------------------------------------------------------------- config and runtime accessors

describe("config and runtime accessors", () => {
  it("configEndorsement and runtime return copies, or NotFoundError when absent", () => {
    const bundle = strictParse(enc(`{}`));
    const doc = docWith({
      collateral: {
        ...decodeCollateralSet([]),
        config: { reference: "ref", config: enc("config"), bundle: "{}" },
        runtime: { repo: "", tag: "", digest: "", manifest: enc("manifest"), bundle },
      },
    });
    const config = doc.configEndorsement();
    (config as { reference: string }).reference = "changed";
    config.config![0] = "!".charCodeAt(0);
    const againConfig = doc.configEndorsement();
    expect(againConfig.reference).toBe("ref");
    expect(dec(againConfig.config!)).toBe("config");
    expect(againConfig.bundle).toBe("{}");

    const runtime = doc.runtime();
    runtime.manifest[0] = "!".charCodeAt(0);
    const againRuntime = doc.runtime();
    expect(dec(againRuntime.manifest)).toBe("manifest");
    expect(againRuntime.bundle).toEqual(new Map());

    const empty = docWith({});
    expect(() => empty.configEndorsement()).toThrow(NotFoundError);
    expect(() => empty.runtime()).toThrow(NotFoundError);
  });
});

// ---------------------------------------------------------------- attested-keys vectors

interface Vector {
  algorithm: string;
  item: CryptoMaterialItem;
  nonce: string;
  crypto_material: string;
  device_evidence: string;
  crypto_material_hash: string;
  device_evidence_hash: string;
  report_data: string;
}

// Public-only envelope vectors covering the three SPKI algorithms of the v1 SPKI key format.
// Parse must accept and preserve key formats the SDK does not interpret.
describe("attested-key envelope vectors", () => {
  const vectors = JSON.parse(
    readFileSync(new URL("./fixtures/attested-keys-vectors.json", import.meta.url), "utf8"),
  ) as Vector[];
  it("has three vectors", () => {
    expect(vectors).toHaveLength(3);
  });
  it.each(vectors.map((v) => [v.algorithm, v] as const))("%s", async (_name, v) => {
    const nonce = new Uint8Array(Buffer.from(v.nonce, "hex"));
    const { raw } = await buildTestDocument(nonce);
    raw.crypto_material = v.crypto_material;
    raw.device_evidence = v.device_evidence;
    raw.cpu_evidence.endorsed = {
      crypto_material_hash: v.crypto_material_hash,
      device_evidence_hash: v.device_evidence_hash,
    };
    raw.challenge.report_data = v.report_data;
    const parsed = await parse(marshalDocument(raw), nonce);
    expect(v.item.format).toBe(KEY_SPKI_V1_FORMAT);
    expect(parsed.cryptoMaterialItems()).toEqual([v.item]);
  });
});

describe("review regressions", () => {
  it("binds the nonce as it was when parse was called", async () => {
    const nonce = repeat(0x07, 32);
    const { bytes } = await buildTestDocument(nonce);
    const callerBuffer = nonce.slice();
    const pending = parse(bytes, callerBuffer);
    callerBuffer.fill(0); // mutate after the call, while bind is awaiting hashes
    const doc = await pending;
    const want = await computeReportData(
      nonce,
      new Uint8Array(createHash("sha256").update(sectionBytes(bytes, "crypto_material")).digest()),
      new Uint8Array(createHash("sha256").update(sectionBytes(bytes, "device_evidence")).digest()),
    );
    expect(doc.expectedReportData()).toEqual(want);
  });
});

function sectionBytes(docBytes: Uint8Array, member: string): Uint8Array {
  const root = strictParse(docBytes) as JsonObject;
  return new Uint8Array(Buffer.from(root.get(member) as string, "base64"));
}

describe("accessors return deep copies of parsed JSON", () => {
  it("does not expose the document's bundles, evidence or PCS headers to mutation", async () => {
    const nonce = repeat(0x09, 32);
    const { bytes } = await buildDocument(
      {
        nonce,
        cryptoMaterial: [],
        deviceEvidence: [{ id: "gpu0", kind: "gpu", vendor: "nvidia", format: "f", evidence: `{"k":[1]}` }],
        collateral: [
          {
            id: "code",
            role: ROLE_REFERENCE_VALUES,
            format: SIGSTORE_CODE_V1_FORMAT,
            data: `{"repo":"r","tag":"t","digest":"d","sigstore_bundle":{"m":[1]}}`,
          },
          {
            id: "pcs",
            role: ROLE_ENDORSEMENT,
            format: INTEL_PCS_V1_FORMAT,
            subjects: [SUBJECT_CPU],
            data: `{"responses":[{"url":"u","headers":{"h":["v"]},"body_base64":""}]}`,
          },
        ],
      },
      fakeQuote(TDX_QUOTE_V1_FORMAT, repeat(0x01, 8)),
    );
    const doc = await parse(bytes, nonce);
    ((doc.sigstoreCode().bundle as JsonObject).get("m") as JsonValue[]).push("x");
    ((doc.deviceEvidenceItems()[0]!.evidence as JsonObject).get("k") as JsonValue[]).push("x");
    (doc.cpuEndorsements().intelPcs!.responses[0]!.headers as Map<string, string[]>).set("h", []);
    expect(((doc.sigstoreCode().bundle as JsonObject).get("m") as JsonValue[]).length).toBe(1);
    expect(((doc.deviceEvidenceItems()[0]!.evidence as JsonObject).get("k") as JsonValue[]).length).toBe(1);
    expect(doc.cpuEndorsements().intelPcs!.responses[0]!.headers!.get("h")).toEqual(["v"]);
  });
});
