import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  decryptBinaryEncString, decryptBuffer, decryptString, encryptBuffer, encryptString, hkdfExpand, makeMasterKey, stretchKey,
} from "../src/direct/crypto.js";
import { decryptCipher, encryptCipher, withPasswordHistory } from "../src/direct/items.js";
import { createDirectClient, camelKeys } from "../src/direct/client.js";
import { createDirectRunner, generatePassword } from "../src/direct/runner.js";

const userKey = crypto.randomBytes(64);

test("HKDF-Expand matches RFC 5869 test case 1 (expand step)", () => {
  const prk = Buffer.from("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", "hex");
  const okm = hkdfExpand(prk, Buffer.from("f0f1f2f3f4f5f6f7f8f9", "hex"), 42);
  assert.equal(okm.toString("hex"), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
});

test("PBKDF2 master key matches the known Bitwarden vector", () => {
  const key = makeMasterKey("password", "Test@Example.com ", { type: 0, iterations: 5000 });
  assert.equal(key.length, 32);
  assert.deepEqual(key, crypto.pbkdf2Sync("password", "test@example.com", 5000, 32, "sha256"));
  assert.equal(stretchKey(key).length, 64);
});

test("Argon2id master key is deterministic and uses a hashed email salt", () => {
  const kdf = { type: 1, iterations: 2, memory: 8, parallelism: 1 };
  assert.deepEqual(makeMasterKey("pw", "A@b.test", kdf), makeMasterKey("pw", "a@b.test", kdf));
  assert.notDeepEqual(makeMasterKey("pw", "a@b.test", kdf), makeMasterKey("pw2", "a@b.test", kdf));
});

test("EncString round-trips, is randomised and detects tampering", () => {
  const a = encryptString("héllo 密码", userKey);
  const b = encryptString("héllo 密码", userKey);
  assert.match(a, /^2\.[^|]+\|[^|]+\|[^|]+$/);
  assert.notEqual(a, b);
  assert.equal(decryptString(a, userKey), "héllo 密码");
  const [head, mac] = [a.slice(0, a.lastIndexOf("|")), a.slice(a.lastIndexOf("|") + 1)];
  const flipped = Buffer.from(mac, "base64");
  flipped[0] ^= 1;
  assert.throws(() => decryptString(`${head}|${flipped.toString("base64")}`, userKey), /MAC/);
  assert.throws(() => decryptString(a, crypto.randomBytes(64)), /MAC/);
  assert.throws(() => decryptString("3.abc|def|ghi", userKey), /Unsupported/);
});

test("binary EncString (bw protected storage) decrypts", () => {
  const enc = encryptBuffer(Buffer.from("secret-user-key"), userKey);
  const [iv, data, mac] = enc.slice(2).split("|").map((p) => Buffer.from(p, "base64"));
  const bin = Buffer.concat([Buffer.from([2]), iv, mac, data]).toString("base64");
  assert.equal(decryptBinaryEncString(bin, userKey).toString(), "secret-user-key");
});

test("a login survives encrypt -> decrypt with its item key, fields and URI checksums", () => {
  const view = {
    type: 1, name: "Site", notes: "n", favorite: true, folderId: "f1", reprompt: 0,
    login: { username: "u", password: "p", totp: null, uris: [{ uri: "https://a.test", match: null }] },
    fields: [{ name: "k", value: "v", type: 1 }],
  };
  const body = encryptCipher(view, userKey, undefined, "account-1");
  assert.equal(body.encryptedFor, "account-1");
  const itemKeyBytes = decryptBuffer(body.key, userKey);
  assert.equal(itemKeyBytes.length, 64);
  const sum = decryptString(body.login.uris[0].uriChecksum, itemKeyBytes);
  assert.equal(sum, crypto.createHash("sha256").update("https://a.test").digest("base64"));
  const back = decryptCipher({ ...body, id: "x" }, userKey);
  assert.equal(back.name, "Site");
  assert.equal(back.login.password, "p");
  assert.equal(back.login.uris[0].uri, "https://a.test");
  assert.deepEqual(back.fields, [{ name: "k", value: "v", type: 1, linkedId: null }]);
  assert.equal(back.favorite, true);
});

test("editing keeps the item key and passkeys of the original", () => {
  const first = encryptCipher({ type: 1, name: "A", login: { username: "u", password: "p" } }, userKey, undefined, "acc");
  const orig = { ...first, id: "x", login: { ...first.login, fido2Credentials: [{ credentialId: "c" }] } };
  const next = encryptCipher({ type: 1, name: "B", login: { username: "u", password: "p2" } }, userKey, orig, "acc");
  assert.equal(next.key, first.key);
  assert.deepEqual(next.login.fido2Credentials, [{ credentialId: "c" }]);
});

test("legacy ciphers without an item key use the user key", () => {
  const legacy = { id: "1", type: 2, name: encryptString("Note", userKey), notes: encryptString("body", userKey), secureNote: { type: 0 } };
  const view = decryptCipher(legacy, userKey);
  assert.equal(view.name, "Note");
  assert.equal(view.notes, "body");
});

test("password history records the previous password, newest first, capped at five", () => {
  const orig = { type: 1, login: { password: "old" }, passwordHistory: [1, 2, 3, 4, 5].map((n) => ({ password: `h${n}`, lastUsedDate: "d" })) };
  const next = withPasswordHistory({ type: 1, login: { password: "new" } }, orig, "2026-01-01T00:00:00.000Z");
  assert.equal(next.passwordHistory.length, 5);
  assert.equal(next.passwordHistory[0].password, "old");
  assert.equal(next.login.passwordRevisionDate, "2026-01-01T00:00:00.000Z");
  const same = withPasswordHistory({ type: 1, login: { password: "old" } }, orig);
  assert.equal(same.passwordHistory, undefined);
});

test("generated passwords honour length and always include each requested class", () => {
  for (let i = 0; i < 50; i += 1) {
    const pw = generatePassword({ length: 12, upper: true, lower: true, digit: true, special: true });
    assert.equal(pw.length, 12);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /\d/);
    assert.match(pw, /[!@#$%^&*]/);
  }
  assert.doesNotMatch(generatePassword({ length: 30, special: false }), /[^A-Za-z0-9]/);
});

test("camelKeys normalises PascalCase servers", () => {
  assert.deepEqual(camelKeys({ Id: 1, Login: { Uris: [{ Uri: "x" }] } }), { id: 1, login: { uris: [{ uri: "x" }] } });
});

function fakeServer() {
  const calls = [];
  let tokens = 0;
  const fetchImpl = async (url, init = {}) => {
    calls.push(`${init.method ?? "GET"} ${new URL(url).pathname}`);
    const json = (data, status = 200) => new Response(JSON.stringify(data), { status });
    if (url.endsWith("/identity/connect/token")) {
      tokens += 1;
      return json({ access_token: `t${tokens}`, expires_in: 3600 });
    }
    if (init.headers.authorization === "Bearer t1" && calls.filter((c) => c.endsWith("/sync")).length === 1) return json({}, 401);
    if (url.includes("/api/sync")) return json({ Ciphers: [], Folders: [] });
    return json({}, 404);
  };
  return { fetchImpl, calls, tokens: () => tokens };
}

test("the client logs in lazily, refreshes the token once on 401 and never loops", async () => {
  const server = fakeServer();
  const client = createDirectClient({ server: "https://v.test/", clientId: "user.1", clientSecret: "s", deviceId: "d", fetchImpl: server.fetchImpl });
  const data = await client.get("/sync");
  assert.deepEqual(data, { ciphers: [], folders: [] });
  assert.equal(server.tokens(), 2);
  await assert.rejects(client.get("/nothing"), (e) => e.code === "cli_failed");
});

test("a rate-limited login is reported clearly", async () => {
  const client = createDirectClient({
    server: "https://v.test", clientId: "u", clientSecret: "s", deviceId: "d",
    fetchImpl: async () => new Response("{}", { status: 429 }),
  });
  await assert.rejects(client.login(), (e) => e.code === "rate_limited");
});

test("the direct runner reports an unauthenticated vault when the state file is missing", async () => {
  const run = createDirectRunner({ stateFile: "/nonexistent/state.json" });
  assert.equal(JSON.parse(await run(["status"])).status, "unauthenticated");
  await assert.rejects(run(["sync"]), (e) => e.code === "unauthenticated");
});
