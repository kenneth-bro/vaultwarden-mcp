import test from "node:test";
import assert from "node:assert/strict";
import { createWriteService, getWriteRule } from "../src/write.js";
import { VaultError } from "../src/vault.js";

const ID = "11111111-2222-3333-4444-555555555555";
const yes = async () => ({ approved: true });

function harness(policy, { item } = {}) {
  const calls = [];
  const audits = [];
  const stored = item ?? { id: ID, type: 1, name: "Site", notes: null, login: { username: "u", password: "old", uris: [] } };
  const run = async (args, opts = {}) => {
    calls.push({ args, input: opts.input });
    if (args[0] === "status") return '{"status":"unlocked"}';
    if (args[0] === "get") return JSON.stringify(stored);
    if (args[0] === "create") return JSON.stringify({ id: ID, name: "New" });
    return "";
  };
  const svc = createWriteService(run, { loadPolicy: async () => policy, audit: (e) => audits.push(e) });
  return { svc, calls, audits };
}
const decode = (b64) => JSON.parse(Buffer.from(b64, "base64").toString("utf8"));

test("writes are denied without a policy rule", async () => {
  const { svc, calls } = harness({});
  await assert.rejects(svc.createItem({ name: "x" }, { approve: yes }), (e) => e.code === "not_allowed");
  await assert.rejects(svc.deleteItem(ID, { approve: yes }), (e) => e.code === "not_allowed");
  assert.equal(calls.length, 0);
});

test("edit is limited to listed items", () => {
  const policy = { write: { edit: { items: [ID] } } };
  assert.ok(getWriteRule(policy, "edit", ID));
  assert.equal(getWriteRule(policy, "edit", "other"), undefined);
  assert.ok(getWriteRule({ write: { edit: { items: "*" } } }, "edit", "other"));
});

test("create sends the payload through stdin and returns no values", async () => {
  const { svc, calls, audits } = harness({ write: { create: {} } });
  const result = await svc.createItem({ name: "New", username: "bob", password: "s3cret", uris: ["https://a.test"] }, { approve: yes });
  assert.deepEqual(result, { id: ID, name: "New" });
  const create = calls.find((c) => c.args[0] === "create");
  assert.deepEqual(create.args, ["create", "item"]);
  const sent = decode(create.input);
  assert.equal(sent.login.password, "s3cret");
  assert.equal(sent.login.uris[0].uri, "https://a.test");
  assert.ok(!JSON.stringify(calls.map((c) => c.args)).includes("s3cret"));
  assert.ok(!JSON.stringify(audits).includes("s3cret"));
});

test("create asks for approval by default and fails closed", async () => {
  const { svc, calls } = harness({ write: { create: {} } });
  await assert.rejects(svc.createItem({ name: "x" }, {}), (e) => e.code === "approval_unavailable");
  assert.equal(calls.some((c) => c.args[0] === "create"), false);
  await assert.rejects(svc.createItem({ name: "x" }, { approve: async () => false }), (e) => e.code === "approval_declined");
});

test("edit merges the patch and reports field names only", async () => {
  const { svc, calls, audits } = harness({ write: { edit: { items: [ID], approval: "never" } } });
  const result = await svc.editItem(ID, { password: "newpass" }, {});
  assert.deepEqual(result, { id: ID, name: "Site", changed: ["password"] });
  const edit = calls.find((c) => c.args[0] === "edit");
  assert.deepEqual(edit.args, ["edit", "item", ID]);
  const sent = decode(edit.input);
  assert.equal(sent.login.password, "newpass");
  assert.equal(sent.login.username, "u");
  assert.ok(!JSON.stringify(audits).includes("newpass"));
});

test("delete follows the policy approval setting", async () => {
  const { svc, calls } = harness({ write: { delete: { items: [ID], approval: "never" } } });
  assert.deepEqual(await svc.deleteItem(ID, {}), { id: ID, name: "Site", trashed: true });
  assert.equal(calls.some((c) => c.args[0] === "delete"), true);
  const strict = harness({ write: { delete: { items: [ID], approval: "always" } } });
  await assert.rejects(strict.svc.deleteItem(ID, {}), (e) => e instanceof VaultError && e.code === "approval_unavailable");
  assert.equal(strict.calls.some((c) => c.args[0] === "delete"), false);
});

test("login fields are rejected on a secure note", async () => {
  const note = { id: ID, type: 2, name: "N", notes: "x", secureNote: { type: 0 } };
  const { svc } = harness({ write: { edit: { items: "*", approval: "never" } } }, { item: note });
  await assert.rejects(svc.editItem(ID, { password: "p" }, {}), (e) => e.code === "invalid_request");
});

test("invalid item ids never reach the CLI", async () => {
  const { svc, calls } = harness({ write: { delete: { items: "*" } } });
  await assert.rejects(svc.deleteItem("--evil", { approve: yes }), (e) => e.code === "invalid_request");
  assert.equal(calls.length, 0);
});
