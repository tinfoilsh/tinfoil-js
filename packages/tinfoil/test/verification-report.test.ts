/**
 * The verification reports that the clients expose: `currentVerification()`,
 * `lastVerificationAttempt()`,
 * the `onVerificationAttempt` option, the reports that `ensureVerified` and
 * `reverify` return, and the verifier's report on a rejection, through the
 * conformance cases of the client specification. The gateway's per-replica
 * case is in the gateway transport's tests.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { createEnclaveHTTPClient, type EnclaveClientSeams } from "../src/enclave-client.js";
import * as browser from "../src/index.browser.js";
import * as tinfoil from "../src/index.js";
import { AttestationError, ConfigurationError, findTinfoilError, NetworkError, type TinfoilError } from "../src/errors.js";
import { Enclave } from "../src/internal/enclave.js";
import { KeyedTransport, KeyRejectionError, PeerLacksKeyError, type Mode } from "../src/internal/transport/transport.js";
import type { Fetch, OnVerificationAttempt, VerificationAttempt } from "../src/options.js";
import { createRouterHTTPClient } from "../src/router-client.js";
import type { Trust } from "../src/trust.js";
import { KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, VerificationError, type SevSnpMeasurement, type VerificationReport, type VerifiedFacts, type Verifier } from "../../verifier/src/index.js";
import { ReportBuilder } from "../../verifier/src/report.js";
import { verifiedFactsOf } from "../../verifier/src/verification.js";
import { TEST_CERT, TEST_PIN } from "./helpers/tls-server.js";

const HOST = "enclave.example";
const AUTHORIZED: Trust = { kind: "authorizedBy", authorize: () => undefined };
const METADATA = { verifier: { name: "test", version: "0" }, verifiedAt: new Date("2026-01-01T00:00:00Z") };
const LAYERS = ["envelope", "provenance", "quote", "policy"];

/** A real report of a verification that passed, endorsing `tls` and valid for `validMs`, a minute by default. */
function passed(tls: string = TEST_PIN, validMs: number = 60_000): VerificationReport {
  const b = new ReportBuilder();
  for (const layer of LAYERS) b.passed(layer);
  const facts = verifiedFactsOf({
    codeDigest: "11".repeat(32),
    codeTag: "v1",
    configRepo: "org/repo",
    codeMeasurement: { platform: "sev-snp", launch: new Uint8Array(48).fill(1) },
    enclaveMeasurement: { platform: "sev-snp", launch: new Uint8Array(48).fill(1) },
    cryptoMaterial: [
      { id: "tls", format: KEY_SPKI_FP_SHA256_V1_FORMAT, data: tls },
      { id: "hpke", format: KEY_X25519_HPKE_V1_FORMAT, data: "cd".repeat(32) },
    ],
    freshnessExpiresAt: new Date(Date.now() + validMs),
  });
  return b.passedAll(facts, METADATA);
}

/** The verifier's rejection at the policy step, with its report. */
function rejection(): VerificationError {
  const b = new ReportBuilder();
  b.passed("envelope");
  b.passed("provenance");
  b.passed("quote");
  b.measured = { tlsPublicKeyFP: TEST_PIN, cpu: { measurement: { platform: "sev-snp", launch: new Uint8Array(48).fill(2) } } };
  const report = b.failed("policy", "launch measurement mismatch", METADATA);
  return new VerificationError("launch measurement mismatch", { layer: "policy", report });
}

/** A verifier that answers each verification with the next of `outcomes`, repeating the last; "reject" throws {@link rejection}. */
function scripted(outcomes: ("pass" | "reject" | VerificationReport)[]): Verifier & { calls: number } {
  const v = {
    calls: 0,
    checkPinVerifiability: () => {},
    verifyV3At: async () => {
      const outcome = outcomes[Math.min(v.calls++, outcomes.length - 1)]!;
      if (outcome === "reject") throw rejection();
      return outcome === "pass" ? passed() : outcome;
    },
  };
  return v as unknown as Verifier & { calls: number };
}

/** Records every call of the `onVerificationAttempt` option. */
function recorder(): { calls: { host: string; report?: VerificationReport; error?: TinfoilError }[]; onVerificationAttempt: OnVerificationAttempt } {
  const calls: { host: string; report?: VerificationReport; error?: TinfoilError }[] = [];
  return { calls, onVerificationAttempt: (host, attempt) => void calls.push({ host, ...attempt }) };
}

/** A document fetch that serves a placeholder document, or fails with 503 while `down` is set. */
function documents(): { fetch: Fetch; down: boolean } {
  const state: { fetch: Fetch; down: boolean } = {
    down: false,
    fetch: async () => (state.down ? new Response("", { status: 503, statusText: "Service Unavailable" }) : new Response(new Uint8Array([1]))),
  };
  return state;
}

const lastOf = <T>(items: readonly T[]): T | undefined => items[items.length - 1];

function seams(verifier: Verifier, fetch: Fetch): EnclaveClientSeams {
  return { verifier, documentFetch: fetch, sleep: async () => {}, tls: { ca: TEST_CERT } };
}

/** The verifier's VerificationError in `err`'s cause chain, if any. */
function verificationErrorIn(err: unknown): VerificationError | undefined {
  for (let e = err; e instanceof Error; e = (e as { cause?: unknown }).cause) {
    if (e instanceof VerificationError) return e;
  }
  return undefined;
}

/**
 * A router endpoint that proposes the first of `routers` that the request
 * doesn't exclude, with its document, recording each host that it proposes
 * in `seen`, as a document fetch records its host.
 */
function routerEndpoint(routers: string[], seen: string[]): Fetch {
  return async (input) => {
    const excluded = new URL(String(input)).searchParams.get("exclude")?.split(",") ?? [];
    const host = routers.find((h) => !excluded.includes(h));
    if (host === undefined) return new Response("no router left", { status: 503 });
    seen.push(host);
    return new Response(new Uint8Array([1]), { headers: { "Tinfoil-Router-Host": host } });
  };
}

describe("verification reports from the clients", () => {
  it("reports an initial verification that succeeds, once, with the enclave's host and the same report", async () => {
    const r = recorder();
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass"]), documents().fetch));
    const last = client.lastVerificationAttempt();
    expect(last?.error).toBeUndefined();
    expect(last?.report?.verifiedFacts?.tlsPublicKeyFP).toBe(TEST_PIN);
    expect(last?.report?.steps.map((s) => s.status)).toEqual(["passed", "passed", "passed", "passed"]);
    expect(r.calls).toHaveLength(1);
    expect(r.calls[0]!.host).toBe(HOST);
    expect(r.calls[0]!.error).toBeUndefined();
    expect(r.calls[0]!.report!.toJSON()).toEqual(last!.report!.toJSON());
    expect((await client.ensureVerified()).toJSON()).toEqual(last!.report!.toJSON());
    await client.close();
  });

  it("reports a rejected document as an attestation error from which the verifier's error and its report are reachable", async () => {
    const r = recorder();
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass", "reject"]), documents().fetch));
    const err = await client.reverify().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AttestationError);
    expect(findTinfoilError(err)).toBe(err);
    const rejected = verificationErrorIn(err);
    expect(rejected?.layer).toBe("policy");
    expect(rejected?.report.failedStep()?.layer).toBe("policy");
    expect(rejected?.report.verifiedFacts).toBeUndefined();
    expect(rejected?.report.partialFacts?.measured?.cpu).toBeDefined();
    // The same error, and no report, from both.
    expect(client.lastVerificationAttempt()?.error).toBe(err);
    expect(client.lastVerificationAttempt()?.report).toBeUndefined();
    expect(lastOf(r.calls)).toEqual({ host: HOST, error: err });
    await client.close();
  });

  it("throws a VerificationError and returns reports of the classes that tinfoil exports", async () => {
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, seams(scripted(["pass", "reject"]), documents().fetch));
    // The report's type is the one that tinfoil exports: checked by the test typecheck.
    const report: tinfoil.VerificationReport = await client.ensureVerified();
    expect(report.toJSON().schema_version).toBe(tinfoil.REPORT_SCHEMA_VERSION);
    const err = await client.reverify().catch((e: unknown) => e);
    const cause = (err as Error).cause;
    expect(cause).toBeInstanceOf(tinfoil.VerificationError);
    expect(cause).toBeInstanceOf(browser.VerificationError);
    if (!(cause instanceof tinfoil.VerificationError)) throw new Error("expected a VerificationError");
    const failed: tinfoil.Step | undefined = cause.report.failedStep();
    expect(failed?.layer).toBe("policy");
    await client.close();
  });

  it("reports a failed attestation fetch as a network error with no report", async () => {
    const r = recorder();
    const docs = documents();
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass"]), docs.fetch));
    docs.down = true;
    const err = await client.reverify().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect(verificationErrorIn(err)).toBeUndefined();
    expect(client.lastVerificationAttempt()?.error).toBe(err);
    expect(lastOf(r.calls)).toEqual({ host: HOST, error: err });
    await client.close();
  });

  it("returns the failure of a re-verification, not the earlier success", async () => {
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, seams(scripted(["pass", "reject"]), documents().fetch));
    expect(client.lastVerificationAttempt()?.report).toBeDefined();
    await expect(client.reverify()).rejects.toBeInstanceOf(AttestationError);
    expect(client.lastVerificationAttempt()?.report).toBeUndefined();
    expect(client.lastVerificationAttempt()?.error).toBeInstanceOf(AttestationError);
    await client.close();
  });

  it("reports both attempts when a verification fails and its retry succeeds, and returns the second", async () => {
    const r = recorder();
    const verifier = scripted(["reject", "pass"]);
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(verifier, documents().fetch));
    expect(verifier.calls).toBe(2);
    expect(r.calls.map((c) => [c.host, c.report !== undefined, c.error !== undefined])).toEqual([
      [HOST, false, true],
      [HOST, true, false],
    ]);
    expect(verificationErrorIn(r.calls[0]!.error)?.report.failedStep()?.layer).toBe("policy");
    expect(client.lastVerificationAttempt()?.report?.verifiedFacts?.tlsPublicKeyFP).toBe(TEST_PIN);
    await client.close();
  });

  it("reports the re-verification that a key rotation triggers, with the same host", async () => {
    const r = recorder();
    let key = "k1";
    const verifier = scripted([passed("k1"), passed("k2")]);
    const enclave = await Enclave.create({ host: HOST, pin: {}, verifier, fetch: documents().fetch, sleep: async () => {}, onVerificationAttempt: r.onVerificationAttempt });
    const mode: Mode = {
      name: "tls",
      validateRequest: () => {},
      bind: (v: VerifiedFacts) => ({
        fetch: async () => {
          if (v.tlsPublicKeyFP !== key) throw new PeerLacksKeyError("peer changed key");
          return new Response(key);
        },
      }),
    };
    const t = new KeyedTransport(enclave, mode);
    expect(await (await t.fetch(`https://${HOST}/`)).text()).toBe("k1");
    key = "k2";
    await expect(t.fetch(`https://${HOST}/`)).rejects.toBeInstanceOf(KeyRejectionError);
    // The rejection binds no channel, so it is no attempt; the re-verification that it triggers is.
    expect(r.calls).toHaveLength(1);
    expect(await (await t.fetch(`https://${HOST}/`)).text()).toBe("k2");
    expect(r.calls.map((c) => [c.host, c.report?.verifiedFacts?.tlsPublicKeyFP])).toEqual([
      [HOST, "k1"],
      [HOST, "k2"],
    ]);
    t.close();
  });

  it("reports a verification that concurrent requests share once", async () => {
    const r = recorder();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const fetch: Fetch = async () => {
      await gate;
      return new Response(new Uint8Array([1]));
    };
    const enclave = await Enclave.create({ host: HOST, pin: {}, verifier: scripted(["pass"]), fetch, onVerificationAttempt: r.onVerificationAttempt });
    const t = new KeyedTransport(enclave, { name: "tls", validateRequest: () => {}, bind: () => ({ fetch: async () => new Response("ok") }) });
    const waiters = [t.ensureVerified(), t.ensureVerified(), t.reverify(), t.fetch(`https://${HOST}/`)];
    release();
    await Promise.all(waiters);
    expect(r.calls).toHaveLength(1);
    t.close();
  });

  it("reports each router that discovery tries with its own host, and describes the chosen one", async () => {
    const r = recorder();
    const verifier = {
      checkPinVerifiability: () => {},
      verifyV3At: async () => (lastOf(seen) === "bad.example" ? Promise.reject(rejection()) : passed()),
    } as unknown as Verifier;
    const seen: string[] = [];
    const documentFetch: Fetch = async (input) => {
      seen.push(new URL(String(input)).host);
      return new Response(new Uint8Array([1]));
    };
    const client = await createRouterHTTPClient(
      { transport: { kind: "tls" }, onVerificationAttempt: r.onVerificationAttempt },
      { verifier, documentFetch, routerFetch: routerEndpoint(["bad.example", "good.example"], seen), sleep: async () => {}, tls: { ca: TEST_CERT }, resolveSecret: () => "secret" },
    );
    expect(client.enclave).toBe("good.example");
    expect(r.calls.map((c) => [c.host, c.report !== undefined])).toEqual([
      ["bad.example", false],
      ["good.example", true],
    ]);
    expect(verificationErrorIn(r.calls[0]!.error)?.layer).toBe("policy");
    expect(client.lastVerificationAttempt()?.report?.toJSON()).toEqual(r.calls[1]!.report!.toJSON());
    await client.close();
  });

  it("gives the verification check verified facts, and never a failed verification", async () => {
    const checked: VerifiedFacts[] = [];
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { verificationCheck: (facts) => void checked.push(facts) }, seams(scripted(["reject", "pass"]), documents().fetch));
    expect(checked).toHaveLength(1);
    expect(checked[0]!.tlsPublicKeyFP).toBe(TEST_PIN);
    expect(checked[0]).not.toHaveProperty("steps");
    await client.close();
  });

  it("lets the callback call the client, and returns it the attempt that it was called for or a later one", async () => {
    let client: Awaited<ReturnType<typeof createEnclaveHTTPClient>> | undefined;
    const calls: { given: VerificationAttempt; seen: VerificationAttempt | undefined }[] = [];
    const ensured: Promise<VerificationReport>[] = [];
    const onVerificationAttempt: OnVerificationAttempt = (_host, attempt) => {
      if (client === undefined) return;
      calls.push({ given: attempt, seen: client.lastVerificationAttempt() });
      // A call that would wait for a refresh in flight doesn't wait for the one that is reporting.
      if (attempt.report !== undefined) ensured.push(client.ensureVerified());
    };
    // The re-verification fails, and so does its retry; the next one passes.
    client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt }, seams(scripted(["pass", "reject", "reject", "pass"]), documents().fetch));
    const failure = await client.reverify().catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(AttestationError);
    expect(calls).toHaveLength(2);
    // The retried attempt is reported once the retry decided the refresh, so the client already returns the later attempt.
    expect(calls[0]!.given.error).toBeInstanceOf(AttestationError);
    expect(calls[0]!.given.error).not.toBe(failure);
    expect(calls[0]!.seen).toEqual({ error: failure });
    expect(calls[1]!.given).toEqual({ error: failure });
    expect(calls[1]!.seen).toEqual({ error: failure });
    const report = await client.reverify();
    expect(calls).toHaveLength(3);
    expect(calls[2]!.given.report?.toJSON()).toEqual(report.toJSON());
    expect(calls[2]!.seen?.report?.toJSON()).toEqual(report.toJSON());
    expect(ensured).toHaveLength(1);
    expect((await ensured[0]!)?.toJSON()).toEqual(report.toJSON());
    await client.close();
  });

  it("keeps its state and later reports when a caller mutates a report it was given", async () => {
    let givenAttempt: VerificationAttempt | undefined;
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: (_h, attempt) => void (givenAttempt = attempt) }, seams(scripted(["pass"]), documents().fetch));
    // The attempt itself is frozen too, so that a callback can store it as it is.
    expect(Object.isFrozen(givenAttempt)).toBe(true);
    const given = givenAttempt?.report;
    const original = client.lastVerificationAttempt()!.report!.toJSON();
    for (const report of [client.lastVerificationAttempt()!.report!, await client.ensureVerified(), given!]) {
      expect(Object.isFrozen(report)).toBe(true);
      expect(() => {
        (report.steps[0] as { status: string }).status = "failed";
      }).toThrow(TypeError);
      expect(() => {
        (report as { verifiedFacts?: unknown }).verifiedFacts = undefined;
      }).toThrow(TypeError);
      // The bytes and dates that can't be frozen are the caller's own copies.
      (report.verifiedFacts!.enclaveMeasurement as SevSnpMeasurement).launch.fill(0xff);
      report.metadata.verifiedAt.setFullYear(1999);
      report.verifiedFacts!.freshnessExpiresAt!.setFullYear(1999);
    }
    expect(client.lastVerificationAttempt()!.report!.toJSON()).toEqual(original);
    expect((await client.ensureVerified()).toJSON()).toEqual(original);
    // The attempt itself is a new frozen object on each call.
    expect(client.lastVerificationAttempt()).not.toBe(client.lastVerificationAttempt());
    expect(Object.isFrozen(client.lastVerificationAttempt())).toBe(true);
    await client.close();
  });

  it("neither records nor reports an attempt that a close cuts short", async () => {
    const r = recorder();
    let gate: Promise<void> | undefined;
    let release!: () => void;
    let fetched!: () => void;
    const started = new Promise<void>((resolve) => (fetched = resolve));
    const fetch: Fetch = async () => {
      if (gate !== undefined) {
        fetched();
        await gate;
      }
      return new Response(new Uint8Array([1]));
    };
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass"]), fetch));
    const before = client.lastVerificationAttempt()!.report!.toJSON();
    gate = new Promise<void>((resolve) => (release = resolve));
    const reverified = client.reverify();
    await started;
    await client.close();
    release();
    await expect(reverified).rejects.toBeInstanceOf(ConfigurationError);
    expect(r.calls).toHaveLength(1);
    expect(client.lastVerificationAttempt()?.report?.toJSON()).toEqual(before);
  });

  it("records and reports a failure that a verification reaches on its own after a close", async () => {
    const r = recorder();
    let gate: Promise<void> | undefined;
    let release!: () => void;
    let fetched!: () => void;
    const started = new Promise<void>((resolve) => (fetched = resolve));
    const fetch: Fetch = async () => {
      if (gate !== undefined) {
        fetched();
        await gate;
      }
      return new Response(new Uint8Array([1]));
    };
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass", "reject"]), fetch));
    gate = new Promise<void>((resolve) => (release = resolve));
    const reverified = client.reverify().catch((e: unknown) => e);
    await started;
    await client.close();
    release();
    const err = await reverified;
    expect(err).toBeInstanceOf(AttestationError);
    expect(client.lastVerificationAttempt()?.error).toBe(err);
    expect(r.calls[r.calls.length - 1]).toEqual({ host: HOST, error: err });
  });

  describe("a callback that throws", () => {
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it("leaves the outcome unchanged for every waiting caller, and later attempts are still reported", async () => {
      // The client rethrows the callback's error asynchronously, as an uncaught error; the test catches it there.
      const rethrown: unknown[] = [];
      const queue = globalThis.queueMicrotask.bind(globalThis);
      vi.stubGlobal("queueMicrotask", (task: () => void) =>
        queue(() => {
          try {
            task();
          } catch (err) {
            rethrown.push(err);
          }
        }),
      );
      const thrown: Error[] = [];
      const hosts: string[] = [];
      const onVerificationAttempt: OnVerificationAttempt = (host) => {
        hosts.push(host);
        const err = new Error(`callback bug ${hosts.length}`);
        thrown.push(err);
        throw err;
      };
      let gate: Promise<void> | undefined;
      let release!: () => void;
      const fetch: Fetch = async () => {
        if (gate !== undefined) await gate;
        return new Response(new Uint8Array([1]));
      };
      // The factory's own verification passes although the callback throws.
      const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt }, seams(scripted(["pass", "pass", "reject"]), fetch));
      expect(client.lastVerificationAttempt()?.report).toBeDefined();

      // Two callers waiting on the same verification both get its report.
      gate = new Promise<void>((resolve) => (release = resolve));
      const first = client.reverify();
      const second = client.reverify();
      release();
      const reports = await Promise.all([first, second]);
      for (const report of reports) expect(report.toJSON()).toEqual(client.lastVerificationAttempt()!.report!.toJSON());
      expect(hosts).toHaveLength(2);

      // A later attempt is still reported, and its failure reaches its callers unchanged.
      const failures = await Promise.all([client.reverify().catch((e: unknown) => e), client.reverify().catch((e: unknown) => e)]);
      expect(failures[0]).toBeInstanceOf(AttestationError);
      expect(failures[1]).toBe(failures[0]);
      expect(client.lastVerificationAttempt()?.error).toBe(failures[0]);
      // The rejection is retried once, so two more attempts are reported.
      expect(hosts).toEqual([HOST, HOST, HOST, HOST]);
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(rethrown).toEqual(thrown);
      await client.close();
    });
  });

  it("records no attempt for a request that fails before verifying, and keeps reporting after a close", async () => {
    const r = recorder();
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass"]), documents().fetch));
    await expect(client.fetch("https://other.example/")).rejects.toBeInstanceOf(ConfigurationError);
    expect(r.calls).toHaveLength(1);
    await client.close();
    expect(client.lastVerificationAttempt()?.report).toBeDefined();
  });
});

/** A mode whose requests answer "ok" under any verified key, and count them. */
function okMode(): Mode & { sent: number } {
  const mode = {
    sent: 0,
    name: "tls",
    validateRequest: () => {},
    bind: () => ({
      fetch: async () => {
        mode.sent++;
        return new Response("ok");
      },
    }),
  };
  return mode as unknown as Mode & { sent: number };
}

describe("the current verification", () => {
  it("is the fresh verification's report, equal to the one that ensureVerified returned, without I/O", async () => {
    const verifier = scripted(["pass"]);
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, seams(verifier, documents().fetch));
    const ensured = await client.ensureVerified();
    const current = client.currentVerification();
    expect(current?.toJSON()).toEqual(ensured.toJSON());
    expect(current?.toJSON()).toEqual(client.lastVerificationAttempt()?.report?.toJSON());
    expect(verifier.calls).toBe(1);
    // Each call returns a new frozen copy.
    expect(client.currentVerification()).not.toBe(current);
    expect(Object.isFrozen(current)).toBe(true);
    (current!.verifiedFacts!.enclaveMeasurement as SevSnpMeasurement).launch.fill(0xff);
    expect(client.currentVerification()?.toJSON()).toEqual(ensured.toJSON());
    await client.close();
    expect(client.currentVerification()).toBeUndefined();
    expect(client.lastVerificationAttempt()?.report).toBeDefined();
  });

  it("is undefined before the first success and after a rejected first verification", async () => {
    const enclave = await Enclave.create({ host: HOST, pin: {}, verifier: scripted(["reject"]), fetch: documents().fetch, sleep: async () => {} });
    const t = new KeyedTransport(enclave, okMode());
    expect(t.currentVerification()).toBeUndefined();
    await expect(t.ensureVerified()).rejects.toBeInstanceOf(AttestationError);
    expect(t.currentVerification()).toBeUndefined();
    t.close();
  });

  it("is the retry's report when a verification fails and its retry succeeds", async () => {
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, seams(scripted(["reject", "pass"]), documents().fetch));
    expect(client.currentVerification()?.toJSON()).toEqual(client.lastVerificationAttempt()?.report?.toJSON());
    expect(client.currentVerification()?.verifiedFacts?.tlsPublicKeyFP).toBe(TEST_PIN);
    await client.close();
  });

  it("keeps the report while it is fresh after a re-verification that fails with a network error, and requests go through under it", async () => {
    const docs = documents();
    const mode = okMode();
    const enclave = await Enclave.create({ host: HOST, pin: {}, verifier: scripted(["pass"]), fetch: docs.fetch, sleep: async () => {} });
    const t = new KeyedTransport(enclave, mode);
    const ensured = await t.ensureVerified();
    docs.down = true;
    const err = await t.reverify().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NetworkError);
    expect(t.currentVerification()?.toJSON()).toEqual(ensured.toJSON());
    expect(t.lastVerificationAttempt()).toEqual({ error: err });
    expect(await (await t.fetch(`https://${HOST}/`)).text()).toBe("ok");
    expect(mode.sent).toBe(1);
    t.close();
  });

  it("is undefined after a re-verification that fails with an attestation error, until the next verification succeeds", async () => {
    // The re-verification fails, and so does its retry; the next one passes.
    const verifier = scripted([passed("k1"), "reject", "reject", passed("k2")]);
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, seams(verifier, documents().fetch));
    expect(client.currentVerification()).toBeDefined();
    await expect(client.reverify()).rejects.toBeInstanceOf(AttestationError);
    expect(client.currentVerification()).toBeUndefined();
    const next = await client.ensureVerified();
    expect(next.verifiedFacts?.tlsPublicKeyFP).toBe("k2");
    expect(client.currentVerification()?.toJSON()).toEqual(next.toJSON());
    await client.close();
  });

  it("is undefined after a key rejection marks the verification stale", async () => {
    let key = "k1";
    const enclave = await Enclave.create({ host: HOST, pin: {}, verifier: scripted([passed("k1"), passed("k2")]), fetch: documents().fetch, sleep: async () => {} });
    const t = new KeyedTransport(enclave, {
      name: "tls",
      validateRequest: () => {},
      bind: (v: VerifiedFacts) => ({
        fetch: async () => {
          if (v.tlsPublicKeyFP !== key) throw new PeerLacksKeyError("peer changed key");
          return new Response(key);
        },
      }),
    });
    await t.fetch(`https://${HOST}/`);
    key = "k2";
    await expect(t.fetch(`https://${HOST}/`)).rejects.toBeInstanceOf(KeyRejectionError);
    expect(t.currentVerification()).toBeUndefined();
    await t.fetch(`https://${HOST}/`);
    expect(t.currentVerification()?.verifiedFacts?.tlsPublicKeyFP).toBe("k2");
    t.close();
  });

  it("is undefined from the freshness deadline, without starting a verification, until the next request or ensureVerified", async () => {
    let now = Date.now();
    const verifier = scripted([passed(TEST_PIN, 60_000), passed(TEST_PIN, 3_600_000)]);
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, {}, { ...seams(verifier, documents().fetch), clock: () => new Date(now) });
    const first = client.currentVerification()!;
    now = first.verifiedFacts!.freshnessExpiresAt!.getTime();
    expect(client.currentVerification()).toBeUndefined();
    expect(verifier.calls).toBe(1);
    expect(client.lastVerificationAttempt()?.report?.toJSON()).toEqual(first.toJSON());
    const next = await client.ensureVerified();
    expect(verifier.calls).toBe(2);
    expect(client.currentVerification()?.toJSON()).toEqual(next.toJSON());
    await client.close();
  });

  it("describes the router that discovery chose", async () => {
    const seen: string[] = [];
    const verifier = {
      checkPinVerifiability: () => {},
      verifyV3At: async () => (lastOf(seen) === "bad.example" ? Promise.reject(rejection()) : passed()),
    } as unknown as Verifier;
    const documentFetch: Fetch = async (input) => {
      seen.push(new URL(String(input)).host);
      return new Response(new Uint8Array([1]));
    };
    const client = await createRouterHTTPClient(
      { transport: { kind: "tls" } },
      { verifier, documentFetch, routerFetch: routerEndpoint(["bad.example", "good.example"], seen), sleep: async () => {}, tls: { ca: TEST_CERT }, resolveSecret: () => "secret" },
    );
    expect(client.currentVerification()?.toJSON()).toEqual(client.lastVerificationAttempt()?.report?.toJSON());
    await client.close();
  });
});

describe("the report's host", () => {
  const hostIn = (report: VerificationReport | undefined): unknown => (report === undefined ? undefined : (JSON.parse(JSON.stringify(report)) as { metadata: { host?: string } }).metadata.host);

  it("names the enclave on every report that an enclave client hands out, a rejection's included", async () => {
    const r = recorder();
    const client = await createEnclaveHTTPClient(HOST, AUTHORIZED, { onVerificationAttempt: r.onVerificationAttempt }, seams(scripted(["pass", "pass", "reject"]), documents().fetch));
    expect(hostIn(await client.ensureVerified())).toBe(HOST);
    expect(hostIn(await client.reverify())).toBe(HOST);
    expect(hostIn(client.currentVerification())).toBe(HOST);
    expect(hostIn(client.lastVerificationAttempt()?.report)).toBe(HOST);
    expect(r.calls.map((c) => hostIn(c.report))).toEqual([HOST, HOST]);
    const err = await client.reverify().catch((e: unknown) => e);
    const rejected = verificationErrorIn(err);
    expect(rejected?.layer).toBe("policy");
    expect(rejected?.message).toBe("verification error: policy: launch measurement mismatch");
    expect(hostIn(rejected?.report)).toBe(HOST);
    expect(rejected?.report.failedStep()?.layer).toBe("policy");
    expect(hostIn(verificationErrorIn(client.lastVerificationAttempt()?.error)?.report)).toBe(HOST);
    expect(hostIn(verificationErrorIn(lastOf(r.calls)?.error)?.report)).toBe(HOST);
    await client.close();
  });

  it("names each router that discovery tries, and the chosen one", async () => {
    const r = recorder();
    const seen: string[] = [];
    const verifier = {
      checkPinVerifiability: () => {},
      verifyV3At: async () => (lastOf(seen) === "bad.example" ? Promise.reject(rejection()) : passed()),
    } as unknown as Verifier;
    const documentFetch: Fetch = async (input) => {
      seen.push(new URL(String(input)).host);
      return new Response(new Uint8Array([1]));
    };
    const client = await createRouterHTTPClient(
      { transport: { kind: "tls" }, onVerificationAttempt: r.onVerificationAttempt },
      { verifier, documentFetch, routerFetch: routerEndpoint(["bad.example", "good.example"], seen), sleep: async () => {}, tls: { ca: TEST_CERT }, resolveSecret: () => "secret" },
    );
    expect(hostIn(verificationErrorIn(r.calls[0]!.error)?.report)).toBe("bad.example");
    expect(hostIn(r.calls[1]!.report)).toBe("good.example");
    expect(hostIn(client.currentVerification())).toBe("good.example");
    expect(hostIn(client.lastVerificationAttempt()?.report)).toBe("good.example");
    expect(hostIn(await client.ensureVerified())).toBe("good.example");
    await client.close();
  });

  it("is not set by the verifier itself", async () => {
    expect(hostIn(passed())).toBeUndefined();
    expect(hostIn(rejection().report)).toBeUndefined();
  });
});

describe("the onVerificationAttempt type", () => {
  it("passes one attempt, which narrows on its report or its error, and accepts the usual callback forms", () => {
    // Checked by the test typecheck: each declaration below must compile, except where a directive pins the error.
    const narrowsOnReport: OnVerificationAttempt = (host, attempt) => {
      if (attempt.report) void [host, attempt.report.steps];
      else void attempt.error.category;
    };
    const narrowsOnError: OnVerificationAttempt = (_host, attempt) => {
      if (attempt.error !== undefined) void attempt.error.category;
      else void attempt.report.verifiedFacts;
    };
    const stored: VerificationAttempt[] = [];
    const stores: OnVerificationAttempt = (_host, attempt) => void stored.push(attempt);
    const hostOnly: OnVerificationAttempt = (host) => void host;
    const ignores: OnVerificationAttempt = () => {};
    // @ts-expect-error The callback takes the host and one attempt, not a report and an error.
    const separate: OnVerificationAttempt = (host, report, error) => void [host, report, error];

    const passedAttempt: VerificationAttempt = { report: passed() };
    const failedAttempt: VerificationAttempt = { error: new AttestationError("rejected") };
    for (const onVerificationAttempt of [narrowsOnReport, narrowsOnError, stores, hostOnly, ignores]) {
      onVerificationAttempt(HOST, passedAttempt);
      onVerificationAttempt(HOST, failedAttempt);
    }
    expect(stored).toEqual([passedAttempt, failedAttempt]);
    void separate;
  });
});
