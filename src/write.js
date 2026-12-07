import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { approvalMode } from "./policy.js";

const execFileP = promisify(execFile);

/** Run ssh-add with optional stdin; output is returned, the key never touches disk or argv. */
export function runSshAdd(args, input) {
  return new Promise((resolve, reject) => {
    const child = execFile("ssh-add", args, { timeout: 15000 }, (error, stdout, stderr) => {
      if (error) reject(new VaultError("ssh_agent_error", `ssh-add failed: ${String(stderr || error.message).trim().slice(0, 200)}`));
      else resolve(`${stdout}${stderr}`.trim());
    });
    if (input !== undefined) child.stdin.end(input);
  });
}

/** Generate an SSH key pair with ssh-keygen in a private temp dir; returns the pieces, never writes elsewhere. */
export async function generateSshKey({ type = "ed25519", comment = "", bits = 4096 } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "vw-ssh-"));
  try {
    const file = join(dir, "key");
    const args = ["-q", "-t", type, "-N", "", "-C", comment, "-f", file];
    if (type === "rsa") args.push("-b", String(bits));
    await execFileP("ssh-keygen", args);
    const privateKey = await readFile(file, "utf8");
    const publicKey = (await readFile(`${file}.pub`, "utf8")).trim();
    const { stdout } = await execFileP("ssh-keygen", ["-lf", `${file}.pub`, "-E", "sha256"]);
    return { privateKey, publicKey, keyFingerprint: stdout.trim().split(/\s+/)[1] };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
import { ITEM_ID_PATTERN, requireApproval, VaultError } from "./vault.js";

const OPS = new Set(["create", "edit", "delete", "restore", "folder", "send", "ssh"]);
const LOGIN_FIELDS = ["username", "password", "totp", "uris"];

function parseJson(output, message) {
  try {
    return JSON.parse(output);
  } catch {
    throw new VaultError("invalid_cli_response", message);
  }
}

/**
 * Policy shape: { write: { create: {approval?}, edit: {items: ["<id>"|"*"]}, delete: {...}, restore: {...} } }.
 * A missing rule means deny.
 */
export function getWriteRule(policy, op, id) {
  const rule = policy?.write?.[op];
  if (!OPS.has(op) || !rule || typeof rule !== "object" || Array.isArray(rule)) return undefined;
  if (op === "create" || op === "folder" || op === "send" || op === "ssh") return rule;
  const items = rule.items;
  if (items === "*" || (Array.isArray(items) && items.includes("*"))) return rule;
  return Array.isArray(items) && items.includes(id) ? rule : undefined;
}


const CARD_KEYS = ["cardholderName", "brand", "number", "expMonth", "expYear", "code"];
const IDENTITY_KEYS = ["title", "firstName", "middleName", "lastName", "email", "phone", "company", "address1", "city", "state", "postalCode", "country"];
const FIELD_TYPES = { text: 0, hidden: 1, boolean: 2 };
const SECRET_KEYS = new Set(["password", "totp", "number", "code", "ssn", "passportNumber", "licenseNumber", "privateKey"]);

function mergeFields(item, fields, changes) {
  item.fields = item.fields ?? [];
  for (const f of fields) {
    const entry = { name: f.name, value: f.value, type: FIELD_TYPES[f.type ?? "text"] ?? 0, linkedId: null };
    const i = item.fields.findIndex((x) => x.name === f.name);
    if (i >= 0) item.fields[i] = entry; else item.fields.push(entry);
    changes.push(`field:${f.name}`);
  }
}

function applySection(item, patch, changes) {
  if (patch.card) {
    if (item.type !== 3) throw new VaultError("invalid_request", "Card fields apply only to card items.");
    item.card = { ...(item.card ?? {}), ...patch.card };
    changes.push(...Object.keys(patch.card).map((k) => `card.${k}`));
  }
  if (patch.identity) {
    if (item.type !== 4) throw new VaultError("invalid_request", "Identity fields apply only to identity items.");
    item.identity = { ...(item.identity ?? {}), ...patch.identity };
    changes.push(...Object.keys(patch.identity).map((k) => `identity.${k}`));
  }
  if (patch.fields) mergeFields(item, patch.fields, changes);
  for (const name of patch.removeFields ?? []) {
    const before = (item.fields ?? []).length;
    item.fields = (item.fields ?? []).filter((x) => x.name !== name);
    if (item.fields.length === before) throw new VaultError("invalid_request", `Custom field "${name}" not found.`);
    changes.push(`-field:${name}`);
  }
  for (const { from, to } of patch.renameFields ?? []) {
    const f = (item.fields ?? []).find((x) => x.name === from);
    if (!f) throw new VaultError("invalid_request", `Custom field "${from}" not found.`);
    if ((item.fields ?? []).some((x) => x.name === to)) throw new VaultError("invalid_request", `Custom field "${to}" already exists.`);
    f.name = to;
    changes.push(`field:${from}->${to}`);
  }
  if (patch.favorite !== undefined) { item.favorite = patch.favorite; changes.push("favorite"); }
}

/** Redacted view: values of secret-like fields become booleans, everything else is shown. */
export function redactItem(item) {
  const mask = (obj) => Object.fromEntries(Object.entries(obj ?? {}).map(([k, v]) => [k, SECRET_KEYS.has(k) ? { set: Boolean(v) } : v]));
  return {
    id: item.id, name: item.name, type: item.type, folderId: item.folderId ?? null, favorite: Boolean(item.favorite),
    deleted: Boolean(item.deletedDate), revisionDate: item.revisionDate,
    login: item.login ? { ...mask({ username: item.login.username, password: item.login.password, totp: item.login.totp }), uris: (item.login.uris ?? []).map((u) => u.uri) } : undefined,
    card: item.card ? mask(item.card) : undefined,
    identity: item.identity ? mask(item.identity) : undefined,
    sshKey: item.sshKey ? { publicKey: item.sshKey.publicKey, privateKey: { set: Boolean(item.sshKey.privateKey) } } : undefined,
    notesSet: Boolean(item.notes),
    fields: (item.fields ?? []).map((f) => ({ name: f.name, type: f.type, value: f.type === 0 ? f.value : { set: Boolean(f.value) } })),
  };
}

const encode = (value) => Buffer.from(JSON.stringify(value), "utf8").toString("base64");

function applyPatch(item, patch) {
  const changes = [];
  const set = (key, value) => { item[key] = value; changes.push(key); };
  if (patch.name !== undefined) set("name", patch.name);
  if (patch.notes !== undefined) set("notes", patch.notes);
  if (patch.folderId !== undefined) set("folderId", patch.folderId);
  if (LOGIN_FIELDS.some((key) => patch[key] !== undefined)) {
    if (item.type !== 1) throw new VaultError("invalid_request", "Login fields apply only to login items.");
    item.login = item.login ?? {};
    for (const key of ["username", "password", "totp"]) {
      if (patch[key] !== undefined) { item.login[key] = patch[key]; changes.push(key); }
    }
    if (patch.uris !== undefined) {
      item.login.uris = patch.uris.map((uri) => ({ match: null, uri }));
      changes.push("uris");
    }
  }
  applySection(item, patch, changes);
  return changes;
}

/**
 * Write service on top of the Bitwarden CLI. Payloads go through stdin (base64 JSON), never argv.
 * Audit entries carry ids and field names only, never values.
 */
export function createWriteService(runCommand, { loadPolicy = async () => ({}), audit = () => {}, defaultApproval = "always" } = {}) {
  async function authorize(op, id, tool) {
    if (id !== undefined && !ITEM_ID_PATTERN.test(id)) {
      audit({ tool, id, result: "invalid_request" });
      throw new VaultError("invalid_request", "Invalid item id.");
    }
    let policy;
    try {
      policy = await loadPolicy();
    } catch {
      audit({ tool, id, result: "policy_error" });
      throw new VaultError("allowlist_error", "The policy could not be read.");
    }
    const rule = getWriteRule(policy, op, id);
    if (!rule) {
      audit({ tool, id, result: "denied" });
      throw new VaultError("not_allowed", `The policy does not allow ${op} for this item.`);
    }
    // Deleting always needs a human; other writes default to approval too (fail closed).
    return approvalMode(policy, `write_${op}`, rule, defaultApproval);
  }

  async function requireUnlockedAndSync() {
    const status = parseJson(await runCommand(["status"]), "Bitwarden CLI returned an invalid status response.");
    if (status?.status !== "unlocked") throw new VaultError(status?.status ?? "unknown", "Vault is not unlocked.");
    await runCommand(["sync"]).catch(() => {});
  }

  async function generate(opts = {}) {
    const len = Math.min(Math.max(opts.length ?? 20, 8), 128);
    const args = ["generate", "--length", String(len)];
    if (opts.special === false) args.push("--noSpecial"); else args.push("--special");
    args.push("--uppercase", "--lowercase", "--number");
    return (await runCommand(args)).trim();
  }

  async function fetchItem(id) {
    const item = parseJson(await runCommand(["get", "item", id, "--raw"]), "Bitwarden CLI returned an invalid item.");
    if (item?.id !== id) throw new VaultError("invalid_cli_response", "Bitwarden CLI returned an unexpected item.");
    return item;
  }

  async function guarded(tool, id, mode, approve, details, action) {
    try {
      if (mode === "always") await requireApproval(approve, { kind: "write", tool, id, ...details });
      const result = await action();
      await runCommand(["sync"]).catch(() => {});
      audit({ tool, id: result.id ?? id, changes: details.changes, result: "done" });
      return result;
    } catch (error) {
      audit({ tool, id, result: error instanceof VaultError ? error.code : "error" });
      throw error;
    }
  }

  return {
    async sshAdd(id, { lifetimeSeconds = 3600, approve } = {}) {
      const mode = await authorize("ssh", undefined, "ssh_add_key");
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid item id.");
      await requireUnlockedAndSync();
      const item = await fetchItem(id);
      if (item.type !== 5 || !item.sshKey?.privateKey) throw new VaultError("invalid_request", "This item is not an SSH key.");
      const life = Math.min(Math.max(Math.floor(lifetimeSeconds), 60), 86400);
      return guarded("ssh_add_key", id, mode === "never" ? "never" : "always", approve, { itemName: item.name, changes: [`load into ssh-agent for ${life}s`] }, async () => {
        const key = item.sshKey.privateKey.endsWith("\n") ? item.sshKey.privateKey : `${item.sshKey.privateKey}\n`;
        await runSshAdd(["-t", String(life), "-"], key);
        return { id, name: item.name, fingerprint: item.sshKey.keyFingerprint, loadedForSeconds: life };
      });
    },

    async sshList() {
      try {
        return { keys: (await runSshAdd(["-l"])).split("\n").filter(Boolean) };
      } catch (error) {
        return { keys: [], note: error.message };
      }
    },

    async passwordHistory(id, { reveal = false, approve } = {}) {
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid item id.");
      await requireUnlockedAndSync();
      const item = await fetchItem(id);
      const history = item.passwordHistory ?? [];
      if (reveal && history.length) {
        if (approvalMode(await loadPolicy(), "reveal_password_history", undefined, "always") === "always") {
          await requireApproval(approve, { kind: "write", tool: "reveal_password_history", id, itemName: item.name, changes: ["old passwords"] });
        }
        audit({ tool: "password_history", id, result: "revealed" });
        return { id, name: item.name, history };
      }
      audit({ tool: "password_history", id, result: "dates_only" });
      return { id, name: item.name, history: history.map((h) => ({ lastUsedDate: h.lastUsedDate, set: Boolean(h.password) })) };
    },

    async sendCreate(args, { approve } = {}) {
      const mode = await authorize("send", undefined, "send_create");
      await requireUnlockedAndSync();
      const days = args.deletionDays ?? 7;
      const send = {
        type: 0, name: args.name, notes: null, text: { text: args.text, hidden: args.hidden ?? false },
        file: null, key: null, maxAccessCount: args.maxAccessCount ?? null, deletionDate: new Date(Date.now() + days * 86400000).toISOString(),
        expirationDate: null, disabled: false, hideEmail: false, ...(args.password ? { password: args.password } : {}),
      };
      const changes = ["name", "text", `deletionDays=${days}`];
      return guarded("send_create", undefined, mode, approve, { itemName: args.name, changes }, async () => {
        const r = parseJson(await runCommand(["send", "create"], { input: encode(send) }), "Invalid send response.");
        return { id: r.id, name: r.name, accessUrl: r.accessUrl, deletionDate: r.deletionDate };
      });
    },

    async sendList() {
      await requireUnlockedAndSync();
      return parseJson(await runCommand(["send", "list"]), "Invalid send list.").map((x) => ({ id: x.id, name: x.name, accessUrl: x.accessUrl, accessCount: x.accessCount, maxAccessCount: x.maxAccessCount, deletionDate: x.deletionDate }));
    },

    async sendDelete(id, { approve } = {}) {
      const mode = await authorize("send", undefined, "send_delete");
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid send id.");
      await requireUnlockedAndSync();
      return guarded("send_delete", id, mode, approve, { itemName: "(send)" }, async () => {
        await runCommand(["send", "delete", id]);
        return { id, deleted: true };
      });
    },

    async searchItems({ query, folderId, type, trash } = {}) {
      await requireUnlockedAndSync();
      const args = ["list", "items", "--raw"];
      if (query) args.push("--search", query);
      if (folderId) args.push("--folderid", folderId);
      if (trash) args.push("--trash");
      const items = parseJson(await runCommand(args), "Bitwarden CLI returned an invalid item list.");
      const names = { 1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey" };
      return items.filter((i) => !type || names[i.type] === type).slice(0, 200).map((i) => ({
        id: i.id, name: i.name, type: names[i.type] ?? "unknown", folderId: i.folderId ?? null,
        username: i.login?.username ?? undefined, uris: i.login?.uris?.map((u) => u.uri), favorite: Boolean(i.favorite),
      }));
    },

    async getItem(id) {
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid item id.");
      await requireUnlockedAndSync();
      audit({ tool: "get_item", id, result: "redacted_view" });
      return redactItem(await fetchItem(id));
    },

    async listFolders() {
      await requireUnlockedAndSync();
      return parseJson(await runCommand(["list", "folders", "--raw"]), "Invalid folder list.").map((f) => ({ id: f.id, name: f.name }));
    },

    async createFolder(name, { approve } = {}) {
      const mode = await authorize("folder", undefined, "create_folder");
      await requireUnlockedAndSync();
      return guarded("create_folder", undefined, mode, approve, { itemName: name }, async () => {
        const f = parseJson(await runCommand(["create", "folder"], { input: encode({ name }) }), "Invalid folder response.");
        return { id: f.id, name: f.name };
      });
    },

    async renameFolder(id, name, { approve } = {}) {
      const mode = await authorize("folder", undefined, "rename_folder");
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid folder id.");
      await requireUnlockedAndSync();
      return guarded("rename_folder", id, mode, approve, { itemName: name }, async () => {
        await runCommand(["edit", "folder", id], { input: encode({ name }) });
        return { id, name };
      });
    },

    async deleteFolder(id, { approve } = {}) {
      const mode = await authorize("folder", undefined, "delete_folder");
      if (!ITEM_ID_PATTERN.test(id)) throw new VaultError("invalid_request", "Invalid folder id.");
      await requireUnlockedAndSync();
      return guarded("delete_folder", id, mode, approve, { itemName: "(folder)" }, async () => {
        await runCommand(["delete", "folder", id]);
        return { id, deleted: true };
      });
    },

    async sync() {
      await requireUnlockedAndSync();
      return { synced: true };
    },

    async createItem(args, { approve } = {}) {
      const mode = await authorize("create", undefined, "create_item");
      await requireUnlockedAndSync();
      const kind = args.type ?? "login";
      const isLogin = kind === "login";
      const item = {
        type: { login: 1, secureNote: 2, card: 3, identity: 4, sshKey: 5 }[kind],
        name: args.name,
        notes: args.notes ?? null,
        favorite: false,
        folderId: args.folderId ?? null,
        organizationId: null,
        collectionIds: null,
        fields: [],
      };
      const changes = ["name"];
      if (isLogin) {
        item.login = {
          username: args.username ?? null,
          password: args.password ?? null,
          totp: args.totp ?? null,
          uris: (args.uris ?? []).map((uri) => ({ match: null, uri })),
        };
        for (const key of LOGIN_FIELDS) if (args[key] !== undefined) changes.push(key);
      } else {
        if (kind === "secureNote") item.secureNote = { type: 0 };
        if (kind === "card") item.card = Object.fromEntries(CARD_KEYS.map((k) => [k, args.card?.[k] ?? null]));
        if (kind === "identity") item.identity = Object.fromEntries(IDENTITY_KEYS.map((k) => [k, args.identity?.[k] ?? null]));
      }
      if (kind === "sshKey") {
        const generated = args.generateSshKey ? await generateSshKey(args.generateSshKey) : undefined;
        const k = generated ?? args.sshKey;
        if (!k?.privateKey || !k?.publicKey) throw new VaultError("invalid_request", "sshKey needs privateKey and publicKey, or generateSshKey.");
        item.sshKey = { privateKey: k.privateKey, publicKey: k.publicKey, keyFingerprint: k.keyFingerprint ?? "" };
        changes.push(generated ? "sshKey(generated)" : "sshKey");
      }
      if (kind === "card" && args.card) changes.push(...Object.keys(args.card).map((k) => `card.${k}`));
      if (kind === "identity" && args.identity) changes.push(...Object.keys(args.identity).map((k) => `identity.${k}`));
      if (args.fields) mergeFields(item, args.fields, changes);
      if (args.favorite !== undefined) item.favorite = args.favorite;
      if (isLogin && args.generatePassword && args.password === undefined) {
        item.login.password = await generate(args.generatePassword);
        changes.push("password(generated)");
      }
      if (args.notes !== undefined) changes.push("notes");
      return guarded("create_item", undefined, mode, approve, { itemName: args.name, changes }, async () => {
        const created = parseJson(
          await runCommand(["create", "item"], { input: encode(item) }),
          "Bitwarden CLI returned an invalid create response.",
        );
        return { id: created?.id, name: created?.name, ...(kind === "sshKey" ? { publicKey: item.sshKey.publicKey, keyFingerprint: item.sshKey.keyFingerprint } : {}) };
      });
    },

    async editItem(id, patch, { approve } = {}) {
      const mode = await authorize("edit", id, "edit_item");
      await requireUnlockedAndSync();
      const item = await fetchItem(id);
      if (patch.generatePassword && patch.password === undefined) patch = { ...patch, password: await generate(patch.generatePassword) };
      const changes = applyPatch(item, patch);
      if (changes.length === 0) throw new VaultError("invalid_request", "No fields to change.");
      return guarded("edit_item", id, mode, approve, { itemName: item.name, changes }, async () => {
        await runCommand(["edit", "item", id], { input: encode(item) });
        return { id, name: item.name, changed: changes };
      });
    },

    async deleteItem(id, { approve } = {}) {
      const mode = await authorize("delete", id, "delete_item");
      await requireUnlockedAndSync();
      const item = await fetchItem(id);
      return guarded("delete_item", id, mode, approve, { itemName: item.name }, async () => {
        await runCommand(["delete", "item", id]);
        return { id, name: item.name, trashed: true };
      });
    },

    async restoreItem(id, { approve } = {}) {
      const mode = await authorize("restore", id, "restore_item");
      await requireUnlockedAndSync();
      return guarded("restore_item", id, mode, approve, {}, async () => {
        await runCommand(["restore", "item", id]);
        return { id, restored: true };
      });
    },
  };
}
