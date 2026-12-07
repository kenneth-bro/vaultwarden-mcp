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

function registerWriteTools(server, writer, approverFactory) {
  const run = (fn) => async (args, extra) => {
    try {
      return json(await fn(args, { approve: approverFactory(server, extra) }));
    } catch (error) {
      return toolError(error);
    }
  };

  server.registerTool("create_item", {
    title: "Create a vault item",
    description: "Create a login or secure note. Allowed only if the server policy has write.create. Returns id and name, never the values.",
    inputSchema: {
      type: z.enum(["login", "secureNote"]).default("login"),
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
