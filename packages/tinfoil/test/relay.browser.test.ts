/**
 * The relay helpers in a browser: a relay on the page's own origin, served
 * by the test server, receives none of the page's cookies, as the requests
 * carry nothing that identifies the caller.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { attestationRelay, routerAttestationRelay } from "../src/index.browser.js";

const COOKIE = "tinfoil-test-session=secret";
const relayURL = `${location.origin}/__test-relay/`;
const nonce = new Uint8Array(32).fill(0xab);
const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

beforeAll(() => {
  document.cookie = `${COOKIE}; path=/`;
});

afterAll(() => {
  document.cookie = "tinfoil-test-session=; path=/; max-age=0";
});

describe("a relay on the page's own origin", () => {
  it("receives the page's cookie from a plain same-origin fetch, so the cookie is set", async () => {
    const response = await fetch(`${relayURL}.well-known/tinfoil-attestation`);
    expect(await response.text()).toContain(COOKIE);
  });

  it("receives no cookie from attestationRelay", async () => {
    const doc = await attestationRelay(relayURL)("enclave.example", nonce, { signal: new AbortController().signal });
    expect(text(doc)).toBe("");
  });

  it("receives no cookie from routerAttestationRelay", async () => {
    const fetched = await routerAttestationRelay(relayURL)(nonce, [], { signal: new AbortController().signal });
    expect(fetched.host).toBe("router.example");
    expect(text(fetched.document)).toBe("");
  });
});
