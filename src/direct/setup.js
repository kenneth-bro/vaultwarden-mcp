import crypto from "node:crypto";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { createDirectClient, camelKeys } from "./client.js";
import { decryptBinaryEncString, decryptBuffer, makeMasterKey, stretchKey } from "./crypto.js";

/** Write the state file atomically with owner-only permissions. */
export async function saveState(file, state) {
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.tmp`;
  await writeFile(temp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  await chmod(temp, 0o600);
  await rename(temp, file);
}

/**
 * One-time bootstrap from an existing, unlocked bw CLI data dir: reuses its API key and unwraps the user key
 * with the bw session key. Nothing is sent anywhere; the result is a self-contained state file.
 */
export async function bootstrapFromBw({ appDataDir, sessionFile, server }) {
  const data = JSON.parse(await readFile(`${appDataDir}/data.json`, "utf8"));
  const userId = data.global_account_activeAccountId;
  if (!userId) throw new Error("The bw data dir has no logged-in account.");
  const session = Buffer.from((await readFile(sessionFile, "utf8")).trim(), "base64");
  const protectedKey = data[`__PROTECTED__${userId}_user_auto`];
  if (!protectedKey) throw new Error("The bw vault is not unlocked (no protected user key). Run bw unlock first.");
  const userKey = decryptBinaryEncString(protectedKey, session);
  const env = data[`user_${userId}_environment_environment`]?.urls?.base ?? data.global_environment_environment?.urls?.base;
  const email = data.global_account_accounts?.[userId]?.email ?? null;
  return {
    version: 1,
    server: server ?? env,
    email,
    userId,
    clientId: data[`user_${userId}_token_apiKeyClientId`],
    clientSecret: data[`user_${userId}_token_apiKeyClientSecret`],
    userKey: userKey.toString("base64"),
    deviceId: crypto.randomUUID(),
  };
}

/** Log in with master password + API key (no bw needed) and return a state file body. */
export async function loginWithPassword({ server, email, password, clientId, clientSecret, fetchImpl = fetch }) {
  const base = server.replace(/\/+$/, "");
  const pre = await fetchImpl(`${base}/identity/accounts/prelogin`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email }),
  });
  if (!pre.ok) throw new Error(`prelogin failed (${pre.status})`);
  const settings = camelKeys(await pre.json());
  const kdf = {
    type: settings.kdf ?? 0,
    iterations: settings.kdfIterations ?? 600000,
    memory: settings.kdfMemory,
    parallelism: settings.kdfParallelism,
  };
  const masterKey = makeMasterKey(password, email, kdf);
  const deviceId = crypto.randomUUID();
  const client = createDirectClient({ server: base, clientId, clientSecret, deviceId, fetchImpl });
  const info = await client.login();
  if (!info.key) throw new Error("The server did not return the encrypted user key.");
  let userKey = decryptBuffer(info.key, stretchKey(masterKey));
  if (userKey.length === 32) userKey = stretchKey(userKey);
  return {
    version: 1, server: base, email, userId: null, clientId, clientSecret, userKey: userKey.toString("base64"), deviceId, kdf,
  };
}
