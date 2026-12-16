/**
 * The cache hints of a request: what tells a gateway which requests share a
 * prompt prefix without telling it what they say. A hint is a keyed hash,
 * under a key that is derived from the request's root secret, of one thing
 * that the model router keys a request on: the cache partition, the
 * `prompt_cache_key`, the tools, the system message, and the first user
 * message, within a budget and whole. Each field has a budget of its own.
 * The size of the body comes with them.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { toHex } from "@tinfoilsh/verifier";
import { derive, stringEnd, type Member } from "../cachesecret.js";

export const CACHE_HINTS_HEADER = "X-Tinfoil-Cache-Hints";
/** What leads the size of the body, the header's last member. */
export const SIZE_MEMBER = "; n=";
/** How much of the tools, of the system message and of the first user message a hint covers, each for itself. */
export const FIELD_BUDGET_BYTES = 1024;
const HINTS_VERSION = "v=1";
const HINTS_INFO = "tinfoil/client-cache-hints/v1";
const TOKEN_BYTES = 16;
const PROMPT_CACHE_KEY_FIELD = "prompt_cache_key";
const CHAT_COMPLETIONS_PATH = "/chat/completions";
const COMPLETIONS_PATH = "/completions";
const RESPONSES_PATH = "/responses";
/** Clients use either role for the system prompt. */
const SYSTEM_ROLES = ["system", "developer"];
const USER_ROLES = ["user"];
/** The size of the big-endian length that precedes each frame's content. */
const LENGTH_BYTES = 4;
const NUMBER_CHARS = "0123456789+-.eE";

const utf8 = new TextEncoder();

/** A number as the body writes it, so that a hint doesn't depend on how a runtime prints one. */
class NumberToken {
  constructor(readonly text: string) {}
}

/** A decoded JSON value; `null` also stands for a value that is missing. */
type Value = string | boolean | null | NumberToken | Value[] | Map<string, Value>;

/**
 * The value of the cache hints header of a request to `path` under the root
 * secret `root`. `text` is the body, one JSON object, with `members`, and
 * `size` the number of bytes of the body as the caller gave it. A hint is
 * left out when the body has nothing for it.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export async function cacheHints(root: string, path: string, text: string, members: readonly Member[], size: number): Promise<string> {
  const value = (name: string): Value => {
    // The last of a repeated member counts, as a decoder that fills a map has it.
    for (let index = members.length - 1; index >= 0; index--) {
      const member = members[index]!;
      if (member.key === name) return decode(text.slice(member.valueStart, member.valueEnd));
    }
    return null;
  };
  const key = value(PROMPT_CACHE_KEY_FIELD);
  let system: Value = null;
  let user: Value = null;
  if (path.endsWith(CHAT_COMPLETIONS_PATH)) {
    const messages = value("messages");
    if (Array.isArray(messages)) {
      system = firstMessageContent(messages, SYSTEM_ROLES);
      user = firstMessageContent(messages, USER_ROLES);
    }
  } else if (path.endsWith(COMPLETIONS_PATH)) {
    user = value("prompt");
  } else if (path.endsWith(RESPONSES_PATH)) {
    system = value("instructions");
    const input = value("input");
    if (typeof input === "string") user = input;
    else if (Array.isArray(input)) {
      user = firstMessageContent(input, USER_ROLES);
      system ??= firstMessageContent(input, SYSTEM_ROLES);
    }
  }
  const hmacKey = await crypto.subtle.importKey("raw", await derive(root, HINTS_INFO), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const token = async (name: string, input: Uint8Array): Promise<string> => {
    // The member's letter, a zero byte, and the input.
    const data = new Uint8Array(new ArrayBuffer(name.length + 1 + input.length));
    data.set(utf8.encode(name));
    data.set(input, name.length + 1);
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, data));
    return `; ${name}=${toHex(mac.subarray(0, TOKEN_BYTES))}`;
  };
  let hints = HINTS_VERSION + (await token("p", new Uint8Array()));
  const fields: [string, Uint8Array][] = [
    ["k", utf8.encode(typeof key === "string" ? key : "")],
    ["t", flatten(value("tools"), FIELD_BUDGET_BYTES)],
    ["s", flatten(system, FIELD_BUDGET_BYTES)],
    ["u", flatten(user, FIELD_BUDGET_BYTES)],
    ["c", flatten(user, Infinity)],
  ];
  for (const [name, input] of fields) {
    if (input.length > 0) hints += await token(name, input);
  }
  return `${hints}${SIZE_MEMBER}${size}`;
}

/**
 * The value that `raw`, the text of one well-formed JSON value, holds: an
 * object as a map, which keeps the last of a repeated member, and a number
 * as its token. Nothing recurses, so a value nested to any depth decodes.
 */
function decode(raw: string): Value {
  const open: (Value[] | Map<string, Value>)[] = [];
  let root: Value = null;
  let name: string | undefined;
  const place = (value: Value): void => {
    const parent = open[open.length - 1];
    if (parent === undefined) root = value;
    else if (Array.isArray(parent)) parent.push(value);
    else {
      parent.set(name!, value);
      name = undefined;
    }
  };
  let index = 0;
  while (index < raw.length) {
    const c = raw[index]!;
    if (c === "{" || c === "[") {
      const container: Value[] | Map<string, Value> = c === "{" ? new Map<string, Value>() : [];
      place(container);
      open.push(container);
      index++;
    } else if (c === "}" || c === "]") {
      open.pop();
      index++;
    } else if (c === '"') {
      const end = stringEnd(raw, index)!;
      const text = JSON.parse(raw.slice(index, end)) as string;
      index = end;
      // An object's string is a member's name unless a name is waiting for its value.
      if (open[open.length - 1] instanceof Map && name === undefined) name = text;
      else place(text);
    } else if (c === "t" || c === "f" || c === "n") {
      const literal = c === "t" ? "true" : c === "f" ? "false" : "null";
      place(c === "n" ? null : c === "t");
      index += literal.length;
    } else if (NUMBER_CHARS.includes(c)) {
      let end = index + 1;
      while (end < raw.length && NUMBER_CHARS.includes(raw[end]!)) end++;
      place(new NumberToken(raw.slice(index, end)));
      index = end;
    } else {
      // Whitespace, or the punctuation between names, values and elements.
      index++;
    }
  }
  return root;
}

/** The content of the first message whose role is one of `roles`, or null. */
function firstMessageContent(messages: readonly Value[], roles: readonly string[]): Value {
  for (const message of messages) {
    if (!(message instanceof Map)) continue;
    const role = message.get("role");
    if (typeof role === "string" && roles.includes(role)) return message.get("content") ?? null;
  }
  return null;
}

/**
 * Renders a decoded JSON value into at most `budget` bytes that depend on
 * nothing but the value: object members in the byte order of their names,
 * and every name and scalar behind its length, as a big-endian 32-bit
 * integer, so that no boundary can shift. A number is its token in the
 * body. A missing value renders as nothing. A frame is cut so that it ends
 * within the budget, and its length is that of the bytes kept: what lies
 * past the budget changes nothing, so a prompt that grows keeps its hint.
 */
function flatten(value: Value, budget: number): Uint8Array {
  const frames: Uint8Array[] = [];
  let length = 0;
  const frame = (content: Uint8Array): void => {
    const kept = content.subarray(0, budget - length - LENGTH_BYTES);
    const size = new Uint8Array(LENGTH_BYTES);
    new DataView(size.buffer).setUint32(0, kept.length, false);
    frames.push(size, kept);
    length += LENGTH_BYTES + kept.length;
  };
  // Each level lists what is left to render: an array's elements, or an object's names and values in turn.
  const levels: { readonly items: readonly Value[]; next: number }[] = [{ items: [value], next: 0 }];
  // A frame is written only while there is room for more than its length.
  while (levels.length > 0 && budget - length > LENGTH_BYTES) {
    const level = levels[levels.length - 1]!;
    if (level.next === level.items.length) {
      levels.pop();
      continue;
    }
    const item = level.items[level.next++]!;
    if (typeof item === "string") {
      // The units that can reach the end of the room, and one more, so that a character cut there keeps its first bytes.
      frame(utf8.encode(item.slice(0, budget - length - LENGTH_BYTES + 1)));
    } else if (typeof item === "boolean") frame(utf8.encode(String(item)));
    else if (item instanceof NumberToken) frame(utf8.encode(item.text));
    else if (Array.isArray(item)) levels.push({ items: item, next: 0 });
    else if (item instanceof Map) levels.push({ items: namesAndValues(item), next: 0 });
  }
  const out = new Uint8Array(length);
  let at = 0;
  for (const part of frames) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** An object's members in the ascending byte order of their names, as each name followed by its value. */
function namesAndValues(object: ReadonlyMap<string, Value>): Value[] {
  const members = [...object].map(([name, value]) => ({ name, bytes: utf8.encode(name), value }));
  members.sort((a, b) => compareBytes(a.bytes, b.bytes));
  return members.flatMap(({ name, value }) => [name, value]);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const shared = Math.min(a.length, b.length);
  for (let index = 0; index < shared; index++) {
    if (a[index] !== b[index]) return a[index]! - b[index]!;
  }
  return a.length - b.length;
}
