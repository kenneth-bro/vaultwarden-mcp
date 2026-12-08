import crypto from "node:crypto";
import { readFile } from "node:fs/promises";
import { VaultError } from "../vault.js";
import { createDirectClient } from "./client.js";
import {
  decryptBuffer, decryptString, deriveSendKey, encryptBuffer, encryptString, hashSendPassword, urlSafeBase64,
} from "./crypto.js";
import { decryptCipher, encryptCipher, withPasswordHistory } from "./items.js";

const SPECIAL = "!@#$%^&*";
const SETS = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digit: "0123456789", special: SPECIAL };

/** Same switches as `bw generate`: the result always contains each requested class. */
export function generatePassword({ length = 14, upper = true, lower = true, digit = true, special = false } = {}) {
  const wanted = Object.entries({ lower, upper, digit, special }).filter(([, on]) => on).map(([name]) => SETS[name]);
  if (wanted.length === 0) wanted.push(SETS.lower);
  const size = Math.min(Math.max(length, wanted.length), 128);
  const pool = wanted.join("");
  const chars = wanted.map((set) => set[crypto.randomInt(set.length)]);
  while (chars.length < size) chars.push(pool[crypto.randomInt(pool.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function parsePayload(input) {
  if (typeof input !== "string" || input === "") throw new VaultError("invalid_request", "A JSON payload is required.");
  for (const candidate of [() => Buffer.from(input, "base64").toString("utf8"), () => input]) {
    try {
      return JSON.parse(candidate());
    } catch {
      // try the next form
    }
  }
  throw new VaultError("invalid_request", "The payload is not valid JSON.");
}

function readState(raw) {
  const state = JSON.parse(raw);
  if (!state.server || !state.clientId || !state.clientSecret || !state.userKey) throw new Error("incomplete");
  return { ...state, userKey: Buffer.from(state.userKey, "base64") };
}

/**
 * A drop-in replacement for the bw CLI runner: same arguments, same JSON on stdout,
 * but it talks to the server itself and decrypts locally.
 */
export function createDirectRunner({ stateFile, fetchImpl, now = () => new Date() } = {}) {
  let context;
  let cache;
  const memo = new Map();

  async function load() {
    if (context) return context;
    let state;
    try {
      state = readState(await readFile(stateFile, "utf8"));
    } catch (error) {
      if (error?.code === "ENOENT") throw new VaultError("unauthenticated", "No direct-mode state file. Run: vaultwarden-mcp direct-init");
      throw new VaultError("session_file_error", "The direct-mode state file could not be read.");
    }
    const client = createDirectClient({ ...state, tokenFile: `${stateFile}.token`, fetchImpl });
    context = { state, client, userKey: state.userKey };
    return context;
  }

  async function accountId() {
    const ctx = await load();
    if (!ctx.userId) ctx.userId = ctx.state.userId ?? (await ctx.client.get("/accounts/profile")).id;
    return ctx.userId;
  }

  async function sync() {
    const { client } = await load();
    const data = await client.get("/sync?excludeDomains=true");
    cache = {
      ciphers: new Map((data.ciphers ?? []).map((cipher) => [cipher.id, cipher])),
      at: now().toISOString(),
    };
    return cache;
  }

  async function view(cipher) {
    const { userKey } = await load();
    const tag = `${cipher.id}:${cipher.revisionDate}`;
    if (!memo.has(tag)) memo.set(tag, decryptCipher(cipher, userKey));
    return memo.get(tag);
  }

  async function listItems(args) {
    const search = args[args.indexOf("--search") + 1];
    const wantsSearch = args.includes("--search") && typeof search === "string";
    const folderId = args.includes("--folderid") ? args[args.indexOf("--folderid") + 1] : undefined;
    const trash = args.includes("--trash");
    const current = cache ?? await sync();
    const needle = wantsSearch ? search.toLowerCase() : undefined;
    const out = [];
    for (const cipher of current.ciphers.values()) {
      if (Boolean(cipher.deletedDate) !== trash) continue;
      if (folderId && cipher.folderId !== folderId) continue;
      let item;
      try {
        item = await view(cipher);
      } catch {
        continue;
      }
      if (needle) {
        const haystack = [item.id, item.name, item.login?.username, ...(item.login?.uris ?? []).map((entry) => entry.uri)]
          .filter(Boolean).join("\n").toLowerCase();
        if (!haystack.includes(needle)) continue;
      }
      out.push(item);
    }
    return JSON.stringify(out);
  }

  async function fetchCipher(id) {
    const { client } = await load();
    const cipher = await client.get(`/ciphers/${id}`);
    cache?.ciphers.set(cipher.id, cipher);
    return cipher;
  }

  async function putCipher(id, next) {
    const { client, userKey } = await load();
    const orig = await client.get(`/ciphers/${id}`);
    const origView = decryptCipher(orig, userKey);
    const merged = withPasswordHistory({ ...next, id }, origView, now().toISOString());
    const saved = await client.put(`/ciphers/${id}`, encryptCipher(merged, userKey, orig, await accountId()));
    cache?.ciphers.set(saved.id, saved);
    return JSON.stringify(decryptCipher(saved, userKey));
  }

  async function sendOf(raw, userKey) {
    const material = decryptBuffer(raw.key, userKey);
    const key = deriveSendKey(material);
    return {
      object: "send",
      id: raw.id,
      accessId: raw.accessId,
      type: raw.type,
      name: decryptString(raw.name, key),
      notes: raw.notes ? decryptString(raw.notes, key) : null,
      text: raw.text ? { text: raw.text.text ? decryptString(raw.text.text, key) : null, hidden: Boolean(raw.text.hidden) } : null,
      accessCount: raw.accessCount ?? 0,
      maxAccessCount: raw.maxAccessCount ?? null,
      deletionDate: raw.deletionDate,
      expirationDate: raw.expirationDate ?? null,
      disabled: Boolean(raw.disabled),
      accessUrl: `${(await load()).client.base}/#/send/${raw.accessId}/${urlSafeBase64(material)}`,
    };
  }

  async function sendCreate(input) {
    const { client, userKey } = await load();
    const body = parsePayload(input);
    const material = crypto.randomBytes(16);
    const key = deriveSendKey(material);
    const payload = {
      type: 0,
      key: encryptBuffer(material, userKey),
      name: encryptString(body.name, key),
      notes: body.notes ? encryptString(body.notes, key) : null,
      text: { text: encryptString(body.text?.text ?? "", key), hidden: Boolean(body.text?.hidden) },
      file: null,
      maxAccessCount: body.maxAccessCount ?? null,
      deletionDate: body.deletionDate,
      expirationDate: body.expirationDate ?? null,
      disabled: Boolean(body.disabled),
      hideEmail: Boolean(body.hideEmail),
      password: body.password ? hashSendPassword(body.password, material) : null,
    };
    const saved = await client.post("/sends", payload);
    return JSON.stringify(await sendOf(saved, userKey));
  }

  return async (args, { input } = {}) => {
    const [a, b, c] = args;
    if (a === "status") {
      let status = "unlocked";
      let state;
      try {
        state = (await load()).state;
      } catch (error) {
        if (error.code !== "unauthenticated") throw error;
        status = "unauthenticated";
      }
      return JSON.stringify({ serverUrl: state?.server ?? null, lastSync: cache?.at ?? null, userEmail: state?.email ?? null, status });
    }
    if (a === "generate") {
      const flag = (name) => args.includes(name);
      const length = Number(args[args.indexOf("--length") + 1]) || 14;
      return generatePassword({ length, upper: flag("--uppercase"), lower: flag("--lowercase"), digit: flag("--number"), special: flag("--special") });
    }
    const { client, userKey } = await load();
    if (a === "sync") {
      await sync();
      return "Syncing complete.";
    }
    if (a === "list" && b === "items") return listItems(args);
    if (a === "list" && b === "folders") {
      const data = await client.get("/folders");
      return JSON.stringify((data.data ?? []).map((folder) => ({ object: "folder", id: folder.id, name: decryptString(folder.name, userKey) })));
    }
    if (a === "get" && b === "item") return JSON.stringify(await view(await fetchCipher(c)));
    if (a === "create" && b === "item") {
      const created = await client.post("/ciphers", encryptCipher(parsePayload(input), userKey, undefined, await accountId()));
      cache?.ciphers.set(created.id, created);
      return JSON.stringify(decryptCipher(created, userKey));
    }
    if (a === "edit" && b === "item") return putCipher(c, parsePayload(input));
    if (a === "delete" && b === "item") {
      if (args.includes("--permanent")) await client.delete(`/ciphers/${c}`);
      else await client.put(`/ciphers/${c}/delete`);
      cache?.ciphers.delete(c);
      return "";
    }
    if (a === "restore" && b === "item") {
      await client.put(`/ciphers/${c}/restore`);
      return JSON.stringify(await view(await fetchCipher(c)));
    }
    if (a === "create" && b === "folder") {
      const folder = await client.post("/folders", { name: encryptString(parsePayload(input).name, userKey) });
      return JSON.stringify({ object: "folder", id: folder.id, name: decryptString(folder.name, userKey) });
    }
    if (a === "edit" && b === "folder") {
      const folder = await client.put(`/folders/${c}`, { name: encryptString(parsePayload(input).name, userKey) });
      return JSON.stringify({ object: "folder", id: folder.id, name: decryptString(folder.name, userKey) });
    }
    if (a === "delete" && b === "folder") {
      await client.delete(`/folders/${c}`);
      return "";
    }
    if (a === "send" && b === "create") return sendCreate(input);
    if (a === "send" && b === "list") {
      const data = await client.get("/sends");
      return JSON.stringify(await Promise.all((data.data ?? []).map((raw) => sendOf(raw, userKey))));
    }
    if (a === "send" && b === "delete") {
      await client.delete(`/sends/${c}`);
      return "";
    }
    throw new VaultError("cli_failed", "This command is not supported in direct mode.");
  };
}
