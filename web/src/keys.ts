// The account key, entirely in the browser. It's an age hybrid (ML-KEM-768 + X25519) identity; the
// relay keeps its public half, which alias addresses and history are sealed to, and two wrappings
// of the private half that it can't open:
//
//   passphrase  XChaCha20-Poly1305 under Argon2id(passphrase), parameters stored alongside
//   recovery    XChaCha20-Poly1305 under HKDF-SHA256(recovery key), a 256-bit random key shown once
//
// Both bind the public key as associated data, so a wrapping can't be moved to another key. The
// unwrapped identity lives only in this module's memory: a reload asks for the passphrase again.
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import * as age from "age-encryption";
import { createSignal } from "solid-js";

/** As the relay stores it (`/api/ui/account-key`). */
export interface AccountKeyBody {
  public: string;
  passphrase: string;
  recovery: string;
}

interface PassphraseWrap {
  v: 1;
  kdf: "argon2id";
  m: number;
  t: number;
  p: number;
  salt: string;
  nonce: string;
  ct: string;
}

interface RecoveryWrap {
  v: 1;
  kdf: "hkdf-sha256";
  nonce: string;
  ct: string;
}

/** Argon2id cost: 64 MiB, 3 passes. About a second on a laptop; stored, so it can be raised. */
const ARGON = { m: 65536, t: 3, p: 1 } as const;
const RECOVERY_INFO = new TextEncoder().encode("hopmail account recovery v1");
/** Crockford base32, for a recovery key that survives being read aloud or written down. */
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const [identity, setIdentity] = createSignal<string | null>(null);

/** The unlocked identity, or null while locked. */
export { identity };

/** Forgets the unlocked identity. */
export function lock() {
  setIdentity(null);
  opened.clear();
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function random(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

function seal(key: Uint8Array, aad: string, plaintext: string) {
  const nonce = random(24);
  const ct = xchacha20poly1305(key, nonce, enc.encode(aad)).encrypt(enc.encode(plaintext));
  return { nonce: b64(nonce), ct: b64(ct) };
}

function open(key: Uint8Array, aad: string, w: { nonce: string; ct: string }): string {
  const pt = xchacha20poly1305(key, unb64(w.nonce), enc.encode(aad)).decrypt(unb64(w.ct));
  return dec.decode(pt);
}

async function passphraseKey(
  passphrase: string,
  salt: Uint8Array,
  p: { m: number; t: number; p: number },
) {
  return argon2idAsync(enc.encode(passphrase.normalize("NFC")), salt, { ...p, dkLen: 32 });
}

function recoveryKey(bytes: Uint8Array) {
  return hkdf(sha256, bytes, undefined, RECOVERY_INFO, 32);
}

/** A recovery key as `XXXX-XXXX-…` (52 characters of base32 in groups of four). */
function formatRecovery(bytes: Uint8Array): string {
  let bits = 0;
  let acc = 0;
  let out = "";
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(acc >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out.match(/.{1,4}/g)?.join("-") ?? out;
}

function parseRecovery(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  const out: number[] = [];
  let bits = 0;
  let acc = 0;
  for (const c of clean) {
    const v = B32.indexOf(c);
    if (v < 0) throw new Error("That isn't a recovery key");
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((acc >> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  if (out.length !== 32) throw new Error("That isn't a recovery key");
  return Uint8Array.from(out);
}

async function wrapPassphrase(id: string, pub: string, passphrase: string): Promise<string> {
  const salt = random(16);
  const key = await passphraseKey(passphrase, salt, ARGON);
  const w: PassphraseWrap = {
    v: 1,
    kdf: "argon2id",
    ...ARGON,
    salt: b64(salt),
    ...seal(key, pub, id),
  };
  return JSON.stringify(w);
}

function wrapRecovery(id: string, pub: string): { wrapped: string; display: string } {
  const bytes = random(32);
  const w: RecoveryWrap = { v: 1, kdf: "hkdf-sha256", ...seal(recoveryKey(bytes), pub, id) };
  return { wrapped: JSON.stringify(w), display: formatRecovery(bytes) };
}

/** Makes a new account key. Returns what to store and the recovery key to show once. */
export async function createAccountKey(
  passphrase: string,
): Promise<{ body: AccountKeyBody; recovery: string; identity: string }> {
  const id = await age.generateHybridIdentity();
  const pub = await age.identityToRecipient(id);
  const r = wrapRecovery(id, pub);
  return {
    body: {
      public: pub,
      passphrase: await wrapPassphrase(id, pub, passphrase),
      recovery: r.wrapped,
    },
    recovery: r.display,
    identity: id,
  };
}

/** Unwraps with the passphrase; throws on a wrong one. */
export async function unlockWithPassphrase(body: AccountKeyBody, passphrase: string) {
  const w = JSON.parse(body.passphrase) as PassphraseWrap;
  if (w.v !== 1 || w.kdf !== "argon2id") throw new Error("Unknown key format; reload the page");
  const key = await passphraseKey(passphrase, unb64(w.salt), w);
  let id: string;
  try {
    id = open(key, body.public, w);
  } catch {
    throw new Error("Wrong passphrase");
  }
  await check(id, body.public);
  setIdentity(id);
}

/** Unwraps with the recovery key; throws on a wrong one. */
export async function unlockWithRecovery(body: AccountKeyBody, recovery: string) {
  const w = JSON.parse(body.recovery) as RecoveryWrap;
  if (w.v !== 1 || w.kdf !== "hkdf-sha256") throw new Error("Unknown key format; reload the page");
  let id: string;
  try {
    id = open(recoveryKey(parseRecovery(recovery)), body.public, w);
  } catch (e) {
    throw e instanceof Error && e.message.includes("recovery")
      ? e
      : new Error("Wrong recovery key");
  }
  await check(id, body.public);
  setIdentity(id);
}

/** Rewraps the unlocked key under a new passphrase, and optionally a new recovery key. */
export async function rewrap(
  body: AccountKeyBody,
  passphrase: string,
  newRecovery: boolean,
): Promise<{ body: AccountKeyBody; recovery: string | null }> {
  const id = identity();
  if (!id) throw new Error("Unlock first");
  const r = newRecovery ? wrapRecovery(id, body.public) : null;
  return {
    body: {
      public: body.public,
      passphrase: await wrapPassphrase(id, body.public, passphrase),
      recovery: r?.wrapped ?? body.recovery,
    },
    recovery: r?.display ?? null,
  };
}

/** Uses a freshly made identity without unwrapping it again. */
export function adopt(id: string) {
  setIdentity(id);
}

async function check(id: string, pub: string) {
  if ((await age.identityToRecipient(id)) !== pub) {
    throw new Error("The stored key doesn't match its public half");
  }
}

const opened = new Map<string, Promise<string | null>>();

/** Opens something the relay sealed to the account key (base64 of an age file), or null. */
export function openSealed(sealed: string): Promise<string | null> {
  const id = identity();
  if (!id) return Promise.resolve(null);
  let p = opened.get(sealed);
  if (!p) {
    const d = new age.Decrypter();
    d.addIdentity(id);
    p = d.decrypt(unb64(sealed), "text").catch(() => null);
    opened.set(sealed, p);
  }
  return p;
}

/** A history page as the relay serves it (`/api/ui/history`). */
export interface SealedHistory {
  keys: Record<string, string>;
  entries: { seq: number; key: string; data: string }[];
}

/** One opened history record; `type` says which fields are set. */
export interface HistoryRecord {
  seq: number;
  at: string;
  type: "created" | "changed" | "arrivals" | "delegateAdded" | "delegateRemoved";
  delegate?: string;
  alias?: string;
  email?: string;
  via?: string;
  by?: string;
  class?: string;
  forDomain?: string;
  url?: string;
  description?: string;
  tag?: string;
  changes?: string[];
  from?: string;
  aliases?: { alias: string; messages: number; bytes: number; dmarc: Record<string, number> }[];
}

/**
 * Opens a page of history: each day's key with the account key, then each record with its key
 * (XChaCha20-Poly1305, bound to the user and key id). Records that don't open are skipped.
 */
export async function openHistory(user: string, page: SealedHistory): Promise<HistoryRecord[]> {
  const id = identity();
  if (!id) return [];
  const d = new age.Decrypter();
  d.addIdentity(id);
  const keys = new Map<string, Uint8Array>();
  for (const [k, sealed] of Object.entries(page.keys)) {
    try {
      keys.set(k, await d.decrypt(unb64(sealed)));
    } catch {
      // Sealed to another key: skip its records.
    }
  }
  const out: HistoryRecord[] = [];
  for (const e of page.entries) {
    const key = keys.get(e.key);
    if (!key) continue;
    const raw = unb64(e.data);
    try {
      const aad = enc.encode(`hopmail history v1\0${user}\0${e.key}`);
      const pt = xchacha20poly1305(key, raw.subarray(0, 24), aad).decrypt(raw.subarray(24));
      out.push({ seq: e.seq, ...(JSON.parse(dec.decode(pt)) as Omit<HistoryRecord, "seq">) });
    } catch {
      // Tampered or truncated: skip.
    }
  }
  return out;
}
