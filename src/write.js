import { approvalMode } from "./policy.js";
import { ITEM_ID_PATTERN, requireApproval, VaultError } from "./vault.js";

const OPS = new Set(["create", "edit", "delete", "restore"]);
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
  if (op === "create") return rule;
  const items = rule.items;
  if (items === "*" || (Array.isArray(items) && items.includes("*"))) return rule;
  return Array.isArray(items) && items.includes(id) ? rule : undefined;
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
    return op === "delete" ? "always" : approvalMode(policy, `write_${op}`, rule, defaultApproval);
  }

  async function requireUnlockedAndSync() {
    const status = parseJson(await runCommand(["status"]), "Bitwarden CLI returned an invalid status response.");
    if (status?.status !== "unlocked") throw new VaultError(status?.status ?? "unknown", "Vault is not unlocked.");
    await runCommand(["sync"]).catch(() => {});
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
    async createItem(args, { approve } = {}) {
      const mode = await authorize("create", undefined, "create_item");
      await requireUnlockedAndSync();
      const isLogin = (args.type ?? "login") === "login";
      const item = {
        type: isLogin ? 1 : 2,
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
        item.secureNote = { type: 0 };
      }
      if (args.notes !== undefined) changes.push("notes");
      return guarded("create_item", undefined, mode, approve, { itemName: args.name, changes }, async () => {
        const created = parseJson(
          await runCommand(["create", "item"], { input: encode(item) }),
          "Bitwarden CLI returned an invalid create response.",
        );
        return { id: created?.id, name: created?.name };
      });
    },

    async editItem(id, patch, { approve } = {}) {
      const mode = await authorize("edit", id, "edit_item");
      await requireUnlockedAndSync();
      const item = await fetchItem(id);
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
