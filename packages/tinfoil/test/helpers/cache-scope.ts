/**
 * The cache scope that a client sends for a root secret: the specification's
 * values for two secrets, and the derivation of any other, made here with
 * WebCrypto so that the browser tests can use it too.
 */

/** What a client sends for the root secret `test-secret`. */
export const SENT_FOR_TEST_SECRET = { user_cache_secret: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4", cache_salt: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes" } as const;
/** What a client sends for the root secret `caller-secret`. */
export const SENT_FOR_CALLER_SECRET = { user_cache_secret: "Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io", cache_salt: "_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA" } as const;

/** The two body members that a client sends for the root secret `root`. */
export async function sentFor(root: string): Promise<{ user_cache_secret: string; cache_salt: string }> {
  return { user_cache_secret: await derived(root, "tinfoil/client-cache-secret/v1"), cache_salt: await derived(root, "tinfoil/client-cache-salt/v2") };
}

async function derived(root: string, info: string): Promise<string> {
  const utf8 = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", utf8.encode(root), "HKDF", false, ["deriveBits"]);
  const bytes = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode(info) }, key, 256));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
