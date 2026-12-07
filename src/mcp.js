import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { VERSION } from "./config.js";
import { HTTP_METHODS, PLACEHOLDER } from "./use-secret.js";
import { SECRET_FIELD_PATTERN, VaultError } from "./vault.js";

export const SERVER_NAME = "vaultwarden-mcp";
const APPROVAL_TIMEOUT_MS = 120_000;

function toolError(error) {
  const message = error instanceof VaultError ? error.message : "The vault request failed.";
  return { isError: true, content: [{ type: "text", text: message }] };
}

function json(value) {
  return { content: [{ type: "text", text: JSON.stringify(value) }] };
}

function describeRequest(request) {
  if (request.kind === "write") {
    const wl = [`Action: ${request.tool}`, `Item: ${request.itemName || "(new item)"}${request.id ? ` (${request.id})` : ""}`];
    if (request.changes?.length) wl.push(`Fields: ${request.changes.join(", ")}`);
    return wl.join("\n");
  }
  const lines = [`Tool: ${request.tool}`, `Item: ${request.itemName || "(unnamed)"} (${request.id})`, `Field: ${request.field}`];
  if (request.url) lines.push(`Request: ${request.method} ${request.url}`);
  return lines.join("\n");
}

/**
 * Human-in-the-loop approval through MCP elicitation. Fails closed: only an accepted
 * form with decision "approve" counts as approval. Returns { approved, reason } where
 * reason is "declined" (decline/cancel/deny) or "unavailable" (no elicitation, timeout, error).
 */
export function createElicitationApprover(server, extra) {
  return async (request) => {
    if (!server.server.getClientCapabilities()?.elicitation) return { approved: false, reason: "unavailable" };
    let result;
    try {
      result = await server.server.elicitInput({
        message: (request.kind === "write"
          ? [
            "An AI agent wants to CHANGE your vault.",
            "",
            describeRequest(request),
            "",
            "Values are not shown here. To allow it, choose \"Approve once\" and press Accept.",
          ]
          : [
            "An AI agent wants to use a vault secret.",
            "",
            describeRequest(request),
            "",
            "The secret value is never shown to the agent.",
            "To allow it, choose \"Approve once\" and press Accept.",
          ]).join("\n"),
        requestedSchema: {
          type: "object",
          properties: {
            decision: {
              type: "string",
              title: "Decision",
              description: "Approve once allows this single use of the secret.",
              enum: ["approve", "deny"],
              enumNames: ["Approve once", "Deny"],
            },
          },
          required: ["decision"],
        },
      }, { relatedRequestId: extra?.requestId, timeout: APPROVAL_TIMEOUT_MS });
    } catch (error) {
      // An answer that does not match the schema is still an answer from the user, not a transport failure.
      if (error?.code === ErrorCode.InvalidParams) return { approved: false, reason: "declined" };
      return { approved: false, reason: "unavailable" };
    }
    const approved = result?.action === "accept" && result.content?.decision === "approve";
    return approved ? { approved: true } : { approved: false, reason: "declined" };
  };
}

/**
 * Build an MCP server exposing the vault tools.
 * runtime: { vault, secretUser } — already bound to one user's policy, session and audit sink.
 */
export function createMcpServer({ vault, secretUser, writer }, { approverFactory = createElicitationApprover } = {}) {
  const server = new McpServer({ name: SERVER_NAME, version: VERSION });

  server.registerTool(
    "get_secret",
    {
      title: "Get allowlisted secret",
      description: "Return one secret field of a vault item, only if that item id and field are listed in the server-side allowlist. Every call is audited. Prefer use_secret when the value only needs to be sent to an API.",
      inputSchema: {
        id: z.string().describe("Vault item id (UUID) from list_item_metadata."),
        field: z.string().regex(SECRET_FIELD_PATTERN).describe(
          "password | username | totp | notes | sshPrivateKey | sshPublicKey | field:<custom field name>",
        ),
      },
    },
    async ({ id, field }, extra) => {
      try {
        return json(await vault.getSecret(id, field, { approve: approverFactory(server, extra) }));
      } catch (error) {
        return toolError(error);
      }
    },
  );

  server.registerTool(
    "vault_status",
    {
      title: "Vault status",
      description: "Return only whether the Bitwarden CLI vault is unlocked, locked, unauthenticated, or in an unknown state.",
      inputSchema: {},
    },
    async () => {
      try {
        return json(await vault.getStatus());
      } catch (error) {
        return toolError(error);
      }
    },
  );

  server.registerTool(
    "list_item_metadata",
    {
      title: "List vault item metadata",
      description: "List item IDs, names, and types only. Passwords, notes, fields, attachments, and secret values are never returned.",
      inputSchema: {},
    },
    async () => {
      try {
        return json(await vault.listItemMetadata());
      } catch (error) {
        return toolError(error);
      }
    },
  );

  server.registerTool(
    "use_secret",
    {
      title: "Use a secret without revealing it",
      description: `Send an HTTPS request with a vault secret injected server-side. Write ${PLACEHOLDER} where the secret goes (URL, header value, or body); the value is substituted by the server and is never returned to you. Responses are masked. Only URLs allowlisted for that item/field in the server policy are permitted; the policy may also require human approval and limit uses or lifetime.`,
      inputSchema: {
        id: z.string().describe("Vault item id (UUID) from list_item_metadata."),
        field: z.string().regex(SECRET_FIELD_PATTERN).describe(
          "password | username | totp | notes | sshPrivateKey | sshPublicKey | field:<custom field name>",
        ),
        request: z.object({
          method: z.enum(HTTP_METHODS).default("GET"),
          url: z.string().describe(`Absolute https:// URL. May contain ${PLACEHOLDER} in the path or query.`),
          headers: z.record(z.string(), z.string()).optional().describe(`Request headers, e.g. {"Authorization": "Bearer ${PLACEHOLDER}"}.`),
          body: z.string().optional().describe("Request body as a string (JSON must be pre-serialized)."),
        }),
      },
    },
    async ({ id, field, request }, extra) => {
      try {
        return json(await secretUser.useSecret({ id, field, request }, { approve: approverFactory(server, extra) }));
      } catch (error) {
        return toolError(error);
      }
    },
  );

  if (writer) registerWriteTools(server, writer, approverFactory);

  return server;
}

const ID = z.string().describe("Vault item id (UUID) from list_item_metadata.");
const URIS = z.array(z.string().max(2000)).max(20).optional();
const FIELDS = z.array(z.object({ name: z.string().min(1).max(200), value: z.string().max(5000), type: z.enum(["text", "hidden", "boolean"]).default("text") })).max(30).optional()
  .describe("Custom fields; a field with an existing name is replaced.");
const CARD = z.object({ cardholderName: z.string().optional(), brand: z.string().optional(), number: z.string().optional(), expMonth: z.string().optional(), expYear: z.string().optional(), code: z.string().optional() }).optional();
const IDENTITY = z.object(Object.fromEntries(["title", "firstName", "middleName", "lastName", "email", "phone", "company", "address1", "city", "state", "postalCode", "country"].map((k) => [k, z.string().optional()]))).optional();
const GEN = z.object({ length: z.number().int().min(8).max(128).default(20), special: z.boolean().default(true) }).optional()
  .describe("Generate a random password server-side; its value is never returned to you.");

function registerWriteTools(server, writer, approverFactory) {
  const run = (fn) => async (args, extra) => {
    try {
      return json(await fn(args, { approve: approverFactory(server, extra) }));
    } catch (error) {
      return toolError(error);
    }
  };


  const plain = (fn) => async (args) => {
    try {
      return json(await fn(args ?? {}));
    } catch (error) {
      return toolError(error);
    }
  };
  server.registerTool("search_items", {
    title: "Search vault items",
    description: "Search items by text; returns id, name, type, folder, username and URLs. No passwords or other secrets.",
    inputSchema: { query: z.string().max(200).optional(), folderId: z.string().optional(), type: z.enum(["login", "secureNote", "card", "identity", "sshKey"]).optional(), trash: z.boolean().optional() },
  }, plain((a) => writer.searchItems(a)));
  server.registerTool("get_item", {
    title: "Show a vault item (secrets hidden)",
    description: "Return one item with all non-secret data. Secret fields (password, TOTP, card number, CVV, private key, hidden custom fields) appear only as {set: true/false}. Use get_secret or use_secret for values.",
    inputSchema: { id: ID },
  }, plain(({ id }) => writer.getItem(id)));
  server.registerTool("list_folders", { title: "List folders", description: "List folder ids and names.", inputSchema: {} }, plain(() => writer.listFolders()));
  server.registerTool("sync_vault", { title: "Sync vault", description: "Pull the latest changes from the server.", inputSchema: {} }, plain(() => writer.sync()));
  server.registerTool("create_folder", { title: "Create folder", description: "Create a folder. Needs policy write.folder.", inputSchema: { name: z.string().min(1).max(200) } }, run(({ name }, ctx) => writer.createFolder(name, ctx)));
  server.registerTool("rename_folder", { title: "Rename folder", description: "Rename a folder. Needs policy write.folder.", inputSchema: { id: ID, name: z.string().min(1).max(200) } }, run(({ id, name }, ctx) => writer.renameFolder(id, name, ctx)));
  server.registerTool("delete_folder", { title: "Delete folder", description: "Delete a folder (items stay, unfiled). Always needs approval; needs policy write.folder.", inputSchema: { id: ID } }, run(({ id }, ctx) => writer.deleteFolder(id, ctx)));

  server.registerTool("get_password_history", {
    title: "Password history of an item",
    description: "Dates of earlier passwords. reveal=true returns the old passwords and always needs human approval.",
    inputSchema: { id: ID, reveal: z.boolean().default(false) },
  }, run(({ id, reveal }, ctx) => writer.passwordHistory(id, { reveal, ...ctx })));
  server.registerTool("send_create", {
    title: "Create a text Send",
    description: "Create an expiring share link for a text. Needs policy write.send. Returns the access URL.",
    inputSchema: { name: z.string().min(1).max(200), text: z.string().min(1).max(10000), deletionDays: z.number().int().min(1).max(31).default(7), maxAccessCount: z.number().int().min(1).max(1000).optional(), password: z.string().max(200).optional(), hidden: z.boolean().optional() },
  }, run((a, ctx) => writer.sendCreate(a, ctx)));
  server.registerTool("send_list", { title: "List Sends", description: "List Sends with their links and access counts.", inputSchema: {} }, plain(() => writer.sendList()));
  server.registerTool("send_delete", { title: "Delete a Send", description: "Delete a Send. Always needs approval; needs policy write.send.", inputSchema: { id: ID } }, run(({ id }, ctx) => writer.sendDelete(id, ctx)));
  server.registerTool("ssh_add_key", {
    title: "Load an SSH key into ssh-agent",
    description: "Load the private key of a vault SSH-key item into the local ssh-agent for a limited time (60s-24h). The key goes straight from the vault to the agent and is never returned to you or written to disk. Always needs human approval; needs policy write.ssh.",
    inputSchema: { id: ID, lifetimeSeconds: z.number().int().min(60).max(86400).default(3600) },
  }, run(({ id, lifetimeSeconds }, ctx) => writer.sshAdd(id, { lifetimeSeconds, ...ctx })));
  server.registerTool("ssh_list_loaded", { title: "List keys in ssh-agent", description: "Fingerprints of keys currently loaded in the local ssh-agent.", inputSchema: {} }, plain(() => writer.sshList()));
  server.registerTool("create_item", {
    title: "Create a vault item",
    description: "Create a login, secure note, card, identity or SSH key. Allowed only if the server policy has write.create. Returns id and name, never the values.",
    inputSchema: {
      type: z.enum(["login", "secureNote", "card", "identity", "sshKey"]).default("login"),
      sshKey: z.object({ privateKey: z.string(), publicKey: z.string(), keyFingerprint: z.string().optional() }).optional(),
      generateSshKey: z.object({ type: z.enum(["ed25519", "rsa"]).default("ed25519"), comment: z.string().max(200).optional(), bits: z.number().int().min(2048).max(8192).optional() }).optional().describe("Generate a key pair locally; only the public key and fingerprint are returned."),
      card: CARD, identity: IDENTITY, fields: FIELDS, favorite: z.boolean().optional(), generatePassword: GEN,
      name: z.string().min(1).max(1000),
      username: z.string().max(1000).optional(),
      password: z.string().max(10000).optional(),
      totp: z.string().max(1000).optional(),
      uris: URIS,
      notes: z.string().max(10000).optional(),
      folderId: z.string().nullable().optional(),
    },
  }, run((args, ctx) => writer.createItem(args, ctx)));

  server.registerTool("edit_item", {
    title: "Edit a vault item",
    description: "Change fields of an existing item; omitted fields stay as they are. Allowed only for items listed in policy write.edit. Returns the names of changed fields, never values.",
    inputSchema: {
      id: ID,
      removeFields: z.array(z.string().min(1).max(200)).max(30).optional().describe("Names of custom fields to delete."),
      renameFields: z.array(z.object({ from: z.string().min(1).max(200), to: z.string().min(1).max(200) })).max(30).optional(),
      card: CARD, identity: IDENTITY, fields: FIELDS, favorite: z.boolean().optional(), generatePassword: GEN,
      name: z.string().min(1).max(1000).optional(),
      username: z.string().max(1000).optional(),
      password: z.string().max(10000).optional(),
      totp: z.string().max(1000).optional(),
      uris: URIS,
      notes: z.string().max(10000).optional(),
      folderId: z.string().nullable().optional(),
    },
  }, run(({ id, ...patch }, ctx) => writer.editItem(id, patch, ctx)));

  server.registerTool("delete_item", {
    title: "Move a vault item to trash",
    description: "Soft-delete (trash) an item. Always requires human approval. Allowed only for items listed in policy write.delete.",
    inputSchema: { id: ID },
  }, run(({ id }, ctx) => writer.deleteItem(id, ctx)));

  server.registerTool("restore_item", {
    title: "Restore a trashed vault item",
    description: "Restore an item from trash. Allowed only for items listed in policy write.restore.",
    inputSchema: { id: ID },
  }, run(({ id }, ctx) => writer.restoreItem(id, ctx)));
}
