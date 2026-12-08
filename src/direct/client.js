import { chmod, readFile, rename, writeFile } from "node:fs/promises";
import { VaultError } from "../vault.js";

const CLIENT_HEADERS = {
  "Bitwarden-Client-Name": "cli",
  "Bitwarden-Client-Version": "2026.11.1",
  "Device-Type": "23",
};

/** The server mixes PascalCase and camelCase across versions; normalise every key to camelCase. */
export function camelKeys(value) {
  if (Array.isArray(value)) return value.map(camelKeys);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key.charAt(0).toLowerCase() + key.slice(1), camelKeys(inner)]));
  }
  return value;
}

/**
 * Talks to a Bitwarden-compatible server directly. Logs in with the account's API key
 * (client_credentials), so the master password is never needed at run time.
 */
export function createDirectClient({ server, clientId, clientSecret, deviceId, tokenFile, fetchImpl = fetch, now = Date.now }) {
  const base = server.replace(/\/+$/, "");
  let token;
  let expiresAt = 0;

  /** Reuse a still-valid token from disk so short-lived processes do not trip the server's login rate limit. */
  async function loadCachedToken() {
    if (!tokenFile) return false;
    try {
      const saved = JSON.parse(await readFile(tokenFile, "utf8"));
      if (saved.clientId === clientId && saved.expiresAt > now() + 30_000) {
        token = saved.token;
        expiresAt = saved.expiresAt;
        return true;
      }
    } catch {
      // no usable cache
    }
    return false;
  }

  async function saveCachedToken() {
    if (!tokenFile) return;
    try {
      const temp = `${tokenFile}.${process.pid}.tmp`;
      await writeFile(temp, JSON.stringify({ clientId, token, expiresAt }), { mode: 0o600 });
      await chmod(temp, 0o600);
      await rename(temp, tokenFile);
    } catch {
      // caching is best effort
    }
  }

  async function login() {
    const body = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: clientId,
      client_secret: clientSecret,
      scope: "api",
      deviceType: "23",
      deviceIdentifier: deviceId,
      deviceName: "vaultwarden-mcp",
    });
    let response;
    try {
      response = await fetchImpl(`${base}/identity/connect/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", ...CLIENT_HEADERS },
        body,
      });
    } catch {
      throw new VaultError("server_unreachable", "The vault server could not be reached.");
    }
    if (response.status === 429) throw new VaultError("rate_limited", "The vault server is rate limiting logins; try again in a few minutes.");
    if (!response.ok) throw new VaultError("login_failed", `Logging in to the vault server failed (${response.status}).`);
    const raw = await response.json();
    const data = camelKeys(raw);
    token = raw.access_token ?? data.accessToken;
    expiresAt = now() + Math.max(60, (raw.expires_in ?? data.expiresIn ?? 3600) - 60) * 1000;
    await saveCachedToken();
    return data;
  }

  async function ensureToken() {
    if (!token) await loadCachedToken();
    if (!token || now() >= expiresAt) await login();
    return token;
  }

  async function request(method, path, body, { retry = true } = {}) {
    const bearer = await ensureToken();
    let response;
    try {
      response = await fetchImpl(`${base}/api${path}`, {
        method,
        headers: {
          authorization: `Bearer ${bearer}`,
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          ...CLIENT_HEADERS,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      throw new VaultError("server_unreachable", "The vault server could not be reached.");
    }
    if (response.status === 401 && retry) {
      token = undefined;
      expiresAt = 0;
      return request(method, path, body, { retry: false });
    }
    if (!response.ok) throw new VaultError("cli_failed", `The vault server rejected the request (${response.status} ${method}).`);
    const text = await response.text();
    return text ? camelKeys(JSON.parse(text)) : null;
  }

  return {
    login,
    token: ensureToken,
    get: (path) => request("GET", path),
    post: (path, body) => request("POST", path, body),
    put: (path, body) => request("PUT", path, body),
    delete: (path) => request("DELETE", path),
    base,
  };
}
