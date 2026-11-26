/**
 * Tamper check of the Snap. Pure (no Snap APIs): unit-tested with bun.
 *
 * The server signs keccak256(abi.encode(chainId, to, value, data)) plus an expiry for every transfer it approved. The web app gives
 * that signature to the Snap before asking MetaMask to sign. When MetaMask then shows the confirmation, it gives the Snap the
 * transaction it really received: if the Snap holds an unexpired approval for this site and the hash is not among them, the
 * transaction was changed in the browser. The signature is what stops a hijacked page from "approving" its own transaction.
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

export const DOMAIN = utf8ToBytes("ESG-COMMIT-v1");
export const MAX_PENDING = 20;

export type Tx = { chainId: bigint; to: string; value: bigint; data: string };
export type Commitment = Tx & { expiresAt: number; sig: string };
export type Pending = { txHash: string; to: string; value: string; origin: string; expiresAt: number };

const word = (n: bigint) => hexToBytes(n.toString(16).padStart(64, "0"));
const clean = (h: string) => (h.startsWith("0x") ? h.slice(2) : h);

/** abi.encode(uint256 chainId, address to, uint256 value, bytes data), hashed. Must match backend/agent/safety/commitment.py. */
export function txHash(tx: Tx): string {
  const to = clean(tx.to);
  if (!/^[0-9a-fA-F]{40}$/u.test(to)) throw new Error("Invalid recipient.");
  const dataHex = clean(tx.data || "");
  if (dataHex.length % 2 || !/^[0-9a-fA-F]*$/u.test(dataHex)) throw new Error("Invalid data.");
  const data = hexToBytes(dataHex);
  const pad = new Uint8Array((32 - (data.length % 32)) % 32);
  const enc = concatBytes(word(tx.chainId), word(BigInt("0x" + to)), word(tx.value), word(128n), word(BigInt(data.length)), data, pad);
  return bytesToHex(keccak_256(enc));
}

const expiryBytes = (expiresAt: number) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(expiresAt));
  return b;
};

export const signingDigest = (hash: string, expiresAt: number) => keccak_256(concatBytes(DOMAIN, hexToBytes(hash), expiryBytes(expiresAt)));

const isDec = (v: unknown): v is string => typeof v === "string" && /^\d{1,40}$/u.test(v);

/** Validates what the dapp sent; nothing is guessed. */
export function parseCommitment(params: unknown): Commitment {
  const p = params as Record<string, unknown> | null;
  const chain = p?.chainId, value = p?.value, exp = p?.expiresAt, sig = p?.sig;
  if (!(typeof chain === "number" && Number.isSafeInteger(chain) && chain > 0)) throw new Error("chainId is required.");
  if (!isDec(value)) throw new Error("value must be a decimal string.");
  if (!(typeof exp === "number" && Number.isSafeInteger(exp) && exp > 0)) throw new Error("expiresAt is required.");
  if (typeof sig !== "string" || !/^[0-9a-fA-F]{128}$/u.test(sig)) throw new Error("sig must be 64 bytes of hex.");
  if (typeof p?.to !== "string") throw new Error("to is required.");
  return { chainId: BigInt(chain), to: p.to, value: BigInt(value), data: typeof p?.data === "string" ? p.data : "0x", expiresAt: exp, sig };
}

/** The transaction hash when the trusted server key signed it and it has not expired; throws otherwise. */
export function verifyCommitment(c: Commitment, signerPubkeyHex: string, nowSec: number): string {
  if (c.expiresAt <= nowSec) throw new Error("This approval has expired.");
  const hash = txHash(c);
  let ok = false;
  try {
    ok = secp256k1.verify(hexToBytes(c.sig), signingDigest(hash, c.expiresAt), hexToBytes(signerPubkeyHex));
  } catch {
    ok = false;
  }
  if (!ok) throw new Error("The approval is not signed by the trusted server.");
  return hash;
}

/** Adds an approval, dropping expired ones and keeping the newest MAX_PENDING. */
export function addPending(list: Pending[] | undefined, entry: Pending, nowSec: number): Pending[] {
  const live = (list ?? []).filter((p) => p.expiresAt > nowSec && !(p.txHash === entry.txHash && p.origin === entry.origin));
  return [...live, entry].slice(-MAX_PENDING);
}

export type Verdict = { status: "unchecked" } | { status: "verified" } | { status: "tampered"; expected: Pending[] };

/** `unchecked`: this site has no live approval, so there is nothing to compare with (other sites, or flows the server cannot sign). */
export function checkTransaction(list: Pending[] | undefined, origin: string, tx: Tx, nowSec: number): Verdict {
  const mine = (list ?? []).filter((p) => p.origin === origin && p.expiresAt > nowSec);
  if (mine.length === 0) return { status: "unchecked" };
  let hash: string;
  try {
    hash = txHash(tx);
  } catch {
    return { status: "tampered", expected: mine };
  }
  return mine.some((p) => p.txHash === hash) ? { status: "verified" } : { status: "tampered", expected: mine };
}

/** First 16 hex chars of keccak(pubkey), shown to the user when they trust a signer. */
export const fingerprint = (pubkeyHex: string) => bytesToHex(keccak_256(hexToBytes(pubkeyHex))).slice(0, 16);
