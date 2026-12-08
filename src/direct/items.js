import crypto from "node:crypto";
import { decryptBuffer, decryptString, encryptBuffer, encryptString } from "./crypto.js";

const CARD_KEYS = ["brand", "cardholderName", "code", "expMonth", "expYear", "number"];
const IDENTITY_KEYS = [
  "title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state",
  "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber",
];
const SSH_KEYS = ["privateKey", "publicKey", "keyFingerprint"];
const HISTORY_LIMIT = 5;

/** Per-item key when the cipher carries one (all modern clients), else the user key. */
export function itemKey(cipher, userKey) {
  return cipher.key ? decryptBuffer(cipher.key, userKey) : userKey;
}

/** The server returns microseconds; official clients normalise to milliseconds (ISO 8601). */
const isoDate = (value) => {
  if (!value) return value ?? null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString();
};

const text = (value, key) => (value === null || value === undefined ? null : decryptString(value, key));

function decryptSection(section, keys, key) {
  if (!section) return undefined;
  return Object.fromEntries(keys.map((name) => [name, text(section[name], key)]));
}

/** Server cipher -> the same decrypted JSON shape `bw get item --raw` prints. */
export function decryptCipher(cipher, userKey) {
  const key = itemKey(cipher, userKey);
  const view = {
    object: "item",
    id: cipher.id,
    organizationId: cipher.organizationId ?? null,
    folderId: cipher.folderId ?? null,
    type: cipher.type,
    reprompt: cipher.reprompt ?? 0,
    name: text(cipher.name, key),
    notes: text(cipher.notes, key),
    favorite: Boolean(cipher.favorite),
    collectionIds: cipher.collectionIds ?? [],
    revisionDate: isoDate(cipher.revisionDate),
    creationDate: isoDate(cipher.creationDate),
    deletedDate: isoDate(cipher.deletedDate),
  };
  if (cipher.login) {
    view.login = {
      uris: (cipher.login.uris ?? []).map((entry) => ({ match: entry.match ?? null, uri: text(entry.uri, key) })),
      username: text(cipher.login.username, key),
      password: text(cipher.login.password, key),
      passwordRevisionDate: isoDate(cipher.login.passwordRevisionDate),
      totp: text(cipher.login.totp, key),
    };
  }
  if (cipher.secureNote) view.secureNote = { type: cipher.secureNote.type ?? 0 };
  if (cipher.card) view.card = decryptSection(cipher.card, CARD_KEYS, key);
  if (cipher.identity) view.identity = decryptSection(cipher.identity, IDENTITY_KEYS, key);
  if (cipher.sshKey) view.sshKey = decryptSection(cipher.sshKey, SSH_KEYS, key);
  view.fields = (cipher.fields ?? []).map((field) => ({
    name: text(field.name, key),
    value: text(field.value, key),
    type: field.type ?? 0,
    linkedId: field.linkedId ?? null,
  }));
  view.passwordHistory = cipher.passwordHistory?.length
    ? cipher.passwordHistory.map((entry) => ({ lastUsedDate: isoDate(entry.lastUsedDate), password: text(entry.password, key) }))
    : null;
  return view;
}

function encryptSection(section, keys, key) {
  const source = section ?? {};
  return Object.fromEntries(keys.map((name) => [name, (source[name] === null || source[name] === undefined) ? null : encryptString(String(source[name]), key)]));
}

/**
 * Decrypted view -> request body for POST/PUT /api/ciphers.
 * orig (the server's current cipher) keeps its item key and its passkeys, which the view does not carry.
 * encryptedFor: id of the account the data is encrypted for (required by current servers).
 */
export function encryptCipher(view, userKey, orig, encryptedFor = null) {
  let key;
  let keyField = null;
  if (orig?.key) {
    key = decryptBuffer(orig.key, userKey);
    keyField = orig.key;
  } else if (!orig) {
    key = crypto.randomBytes(64);
    keyField = encryptBuffer(key, userKey);
  } else {
    key = userKey;
  }
  const enc = (value) => (value === null || value === undefined ? null : encryptString(String(value), key));
  const body = {
    type: view.type,
    encryptedFor,
    folderId: view.folderId ?? null,
    organizationId: view.organizationId ?? null,
    name: enc(view.name),
    notes: enc(view.notes),
    favorite: Boolean(view.favorite),
    reprompt: view.reprompt ?? 0,
    key: keyField,
    fields: (view.fields ?? []).map((field) => ({
      type: field.type ?? 0,
      name: enc(field.name),
      value: enc(field.value),
      linkedId: field.linkedId ?? null,
    })),
    passwordHistory: (view.passwordHistory ?? []).map((entry) => ({ password: enc(entry.password), lastUsedDate: entry.lastUsedDate })),
  };
  if (view.type === 1) {
    const login = view.login ?? {};
    body.login = {
      username: enc(login.username),
      password: enc(login.password),
      totp: enc(login.totp),
      passwordRevisionDate: login.passwordRevisionDate ?? null,
      uris: (login.uris ?? []).map((entry) => ({
        uri: enc(entry.uri),
        match: entry.match ?? null,
        // Clients ignore URLs without a valid checksum: base64(sha256(uri)), encrypted with the item key.
        uriChecksum: entry.uri ? enc(crypto.createHash("sha256").update(entry.uri, "utf8").digest("base64")) : null,
      })),
      fido2Credentials: orig?.login?.fido2Credentials ?? null,
      autofillOnPageLoad: orig?.login?.autofillOnPageLoad ?? null,
    };
  } else if (view.type === 2) {
    body.secureNote = { type: 0 };
  } else if (view.type === 3) {
    body.card = encryptSection(view.card, CARD_KEYS, key);
  } else if (view.type === 4) {
    body.identity = encryptSection(view.identity, IDENTITY_KEYS, key);
  } else if (view.type === 5) {
    body.sshKey = encryptSection(view.sshKey, SSH_KEYS, key);
  }
  return body;
}

/** When the password changes, push the old one to the history (newest first, capped), like official clients. */
export function withPasswordHistory(next, origView, now = new Date().toISOString()) {
  const previous = origView.login?.password;
  if (origView.type !== 1 || !previous || previous === next.login?.password) return next;
  const base = next.passwordHistory ?? origView.passwordHistory ?? [];
  return {
    ...next,
    passwordHistory: [{ password: previous, lastUsedDate: now }, ...base].slice(0, HISTORY_LIMIT),
    login: { ...next.login, passwordRevisionDate: now },
  };
}
