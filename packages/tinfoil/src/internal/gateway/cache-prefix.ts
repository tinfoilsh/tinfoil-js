/**
 * What a request's cache prefix is the HMAC of. A prefix covers what the
 * model router keys a request on, under the router's bounds, so that a
 * gateway keeps together the requests that a router keeps together: the
 * `prompt_cache_key`, and the tools, the system message and the first user
 * message within one window between the three. As with the router, only a
 * prompt of at least {@link MIN_PREFIX_PROMPT_BYTES}, or a request with a
 * `prompt_cache_key`, has one.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
import { stringEnd, type Member } from "../cachesecret.js";

export const PREFIX_WINDOW_BYTES = 1024;
export const MIN_PREFIX_PROMPT_BYTES = 4096;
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

/** A number as the body writes it, so that a prefix doesn't depend on how a runtime prints one. */
class NumberToken {
  constructor(readonly text: string) {}
}

/** A decoded JSON value; `null` also stands for a value that is missing. */
type Value = string | boolean | null | NumberToken | Value[] | Map<string, Value>;

/**
 * The bytes that the cache prefix of a request to `path` is the HMAC of, and
 * undefined for a request that carries no prefix. `text` is the body, one
 * JSON object, and `members` its members.
 *
 * @experimental The gateway route is new; this API may change without a major version.
 */
export function prefixInput(path: string, text: string, members: readonly Member[]): Uint8Array<ArrayBuffer> | undefined {
  const value = (name: string): Value => {
    // The last of a repeated member counts, as a decoder that fills a map has it.
    for (let index = members.length - 1; index >= 0; index--) {
      const member = members[index]!;
      if (member.key === name) return decode(text.slice(member.valueStart, member.valueEnd));
    }
    return null;
  };
  const key = value(PROMPT_CACHE_KEY_FIELD);
  const promptCacheKey = typeof key === "string" ? key : "";
  const tools = value("tools");
  let system: Value = null;
  let user: Value = null;
  const prompt: Value[] = [tools];
  if (path.endsWith(CHAT_COMPLETIONS_PATH)) {
    const messages = value("messages");
    if (Array.isArray(messages)) {
      system = firstMessageContent(messages, SYSTEM_ROLES);
      user = firstMessageContent(messages, USER_ROLES);
    }
    prompt.push(messageContents(messages));
  } else if (path.endsWith(COMPLETIONS_PATH)) {
    user = value("prompt");
    prompt.push(user);
  } else if (path.endsWith(RESPONSES_PATH)) {
    system = value("instructions");
    const input = value("input");
    if (typeof input === "string") user = input;
    else if (Array.isArray(input)) user = firstMessageContent(input, USER_ROLES);
    prompt.push(system, messageContents(input));
  }
  const covered = tools !== null || system !== null || user !== null;
  if (promptCacheKey === "" && !(covered && stringBytes(prompt, MIN_PREFIX_PROMPT_BYTES) >= MIN_PREFIX_PROMPT_BYTES)) return undefined;
  const parts = [lengthPrefixed(utf8.encode(promptCacheKey))];
  let budget = PREFIX_WINDOW_BYTES;
  for (const field of [tools, system, user]) {
    const flat = flatten(field, budget);
    budget -= flat.length;
    parts.push(lengthPrefixed(flat));
  }
  const input = new Uint8Array(new ArrayBuffer(parts.reduce((total, part) => total + part.length, 0)));
  let at = 0;
  for (const part of parts) {
    input.set(part, at);
    at += part.length;
  }
  return input;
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

/** What a prompt's size measures of `messages`: the content of each message of a list, and any other value as it is. */
function messageContents(messages: Value): Value {
  if (!Array.isArray(messages)) return messages;
  return messages.map((message) => (message instanceof Map ? (message.get("content") ?? null) : null));
}

/**
 * The bytes of the strings reachable from `value`, counted up to `limit`:
 * the count stops there, since only whether a prompt reaches the floor
 * matters. Member names, numbers, booleans and nulls count nothing.
 */
function stringBytes(value: Value, limit: number): number {
  let total = 0;
  const pending: Value[] = [value];
  while (pending.length > 0 && total < limit) {
    const next = pending.pop()!;
    if (typeof next === "string") {
      // A string of that many UTF-16 units encodes to at least as many bytes.
      total += next.length >= limit - total ? limit - total : utf8.encode(next).length;
    } else if (Array.isArray(next)) {
      for (const element of next) pending.push(element);
    } else if (next instanceof Map) {
      for (const member of next.values()) pending.push(member);
    }
  }
  return total;
}

/**
 * Renders a decoded JSON value into at most `budget` bytes that depend on
 * nothing but the value: object members in the byte order of their names,
 * and every name and scalar behind its length, so that no boundary can
 * shift. A number is its token in the body. A missing value renders as
 * nothing. A frame is cut so that it ends within the budget, and its length
 * is that of the bytes kept: what lies past the budget changes nothing, so
 * a prompt that grows keeps its prefix.
 */
function flatten(value: Value, budget: number): Uint8Array {
  const out = new Uint8Array(Math.max(budget, 0));
  const view = new DataView(out.buffer);
  let length = 0;
  const frame = (content: Uint8Array): void => {
    const kept = content.subarray(0, budget - length - LENGTH_BYTES);
    view.setUint32(length, kept.length, false);
    out.set(kept, length + LENGTH_BYTES);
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
  return out.subarray(0, length);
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

/** `content` behind its length as a big-endian 32-bit integer. */
function lengthPrefixed(content: Uint8Array): Uint8Array {
  const out = new Uint8Array(LENGTH_BYTES + content.length);
  new DataView(out.buffer).setUint32(0, content.length, false);
  out.set(content, LENGTH_BYTES);
  return out;
}
