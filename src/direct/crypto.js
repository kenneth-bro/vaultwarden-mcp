import crypto from "node:crypto";

const b64 = (buffer) => Buffer.from(buffer).toString("base64");

/** HKDF-Expand (RFC 5869) with SHA-256. Bitwarden stretches the master key with expand only (no extract). */
export function hkdfExpand(prk, info, length = 32) {
  const blocks = [];
  let previous = Buffer.alloc(0);
  for (let counter = 1; Buffer.concat(blocks).length < length; counter += 1) {
    previous = crypto.createHmac("sha256", prk)
      .update(Buffer.concat([previous, Buffer.from(info), Buffer.from([counter])]))
      .digest();
    blocks.push(previous);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

/** 32-byte key -> 64-byte (enc || mac) key. */
export function stretchKey(key32) {
  return Buffer.concat([hkdfExpand(key32, "enc"), hkdfExpand(key32, "mac")]);
}

/** kdf: { type: 0 (PBKDF2-SHA256) | 1 (Argon2id), iterations, memory (MiB), parallelism } */
export function makeMasterKey(password, email, kdf) {
  const message = Buffer.from(password, "utf8");
  const salt = Buffer.from(email.trim().toLowerCase(), "utf8");
  if (kdf.type === 0) return crypto.pbkdf2Sync(message, salt, kdf.iterations, 32, "sha256");
  if (kdf.type === 1) {
    return crypto.argon2Sync("argon2id", {
      message,
      nonce: crypto.createHash("sha256").update(salt).digest(),
      parallelism: kdf.parallelism,
      tagLength: 32,
      memory: kdf.memory * 1024,
      passes: kdf.iterations,
    });
  }
  throw new Error("Unsupported KDF type.");
}

export function hashMasterPassword(masterKey, password) {
  return crypto.pbkdf2Sync(masterKey, Buffer.from(password, "utf8"), 1, 32, "sha256").toString("base64");
}

function splitKey(key) {
  if (key.length !== 64) throw new Error("Encryption key must be 64 bytes.");
  return { enc: key.subarray(0, 32), mac: key.subarray(32) };
}

/** EncString type 2 (AES-256-CBC + HMAC-SHA256): "2.iv|ciphertext|mac" in base64. */
export function encryptBuffer(plain, key) {
  const { enc, mac } = splitKey(key);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", enc, iv);
  const data = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = crypto.createHmac("sha256", mac).update(Buffer.concat([iv, data])).digest();
  return `2.${b64(iv)}|${b64(data)}|${b64(tag)}`;
}

export function encryptString(text, key) {
  return encryptBuffer(Buffer.from(text, "utf8"), key);
}

function openParts(iv, data, tag, key) {
  const { enc, mac } = splitKey(key);
  const expected = crypto.createHmac("sha256", mac).update(Buffer.concat([iv, data])).digest();
  if (expected.length !== tag.length || !crypto.timingSafeEqual(expected, tag)) throw new Error("EncString MAC check failed.");
  const decipher = crypto.createDecipheriv("aes-256-cbc", enc, iv);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function decryptBuffer(encString, key) {
  if (typeof encString !== "string") throw new Error("EncString expected.");
  const dot = encString.indexOf(".");
  if (dot < 0 || encString.slice(0, dot) !== "2") throw new Error("Unsupported EncString type.");
  const [iv, data, tag] = encString.slice(dot + 1).split("|").map((part) => Buffer.from(part, "base64"));
  if (!iv || !data || !tag) throw new Error("Malformed EncString.");
  return openParts(iv, data, tag, key);
}

export function decryptString(encString, key) {
  return decryptBuffer(encString, key).toString("utf8");
}

/** Binary EncString (type byte 2, iv16, mac32, data), as used by the bw CLI local protected storage. */
export function decryptBinaryEncString(base64, key) {
  const bytes = Buffer.from(base64, "base64");
  if (bytes[0] !== 2) throw new Error("Unsupported binary EncString type.");
  return openParts(bytes.subarray(1, 17), bytes.subarray(49), bytes.subarray(17, 49), key);
}

export const urlSafeBase64 = (buffer) => Buffer.from(buffer).toString("base64url");

/** Send key material (16 random bytes) -> 64-byte key used for the Send's own fields. */
export function deriveSendKey(material) {
  return Buffer.from(crypto.hkdfSync("sha256", material, "bitwarden-send", "send", 64));
}

export function hashSendPassword(password, material) {
  return crypto.pbkdf2Sync(Buffer.from(password, "utf8"), material, 100000, 32, "sha256").toString("base64");
}
