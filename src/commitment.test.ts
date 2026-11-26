import { describe, expect, test } from "bun:test";

import { addPending, checkTransaction, parseCommitment, txHash, verifyCommitment, type Pending } from "./commitment";

// Vectors produced by backend/agent/safety/commitment.py: the Python signer and this verifier must agree byte for byte.
const PUB = "04a17e76940fd1b15afd320b6ace8c894a091527c9862f03916feff7a6312837030af64460e154fd78c176980cbd6d533fc5f8082a9f7317af499783128596158f";
const A = {"chain_id": 11155111, "to": "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB", "value": "10000000000000000", "data": "0x", "expires_at": 1300, "sig": "abc0e4615356ee98945dbf0c20f2ab4403805c168eb6495aa87a618c3fdb129946c24736775daab1a2989cc51da32a4184b435215654a303d6ab4d37989f4664"};
const B = {"chain_id": 1, "to": "0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD", "value": "5", "data": "0xa9059cbb00000000000000000000000000000000000000000000000000000000000000000000000000000000", "expires_at": 1300, "sig": "a089b0adb105cd0656e7f42c0dec680b9021523566270f22cf1b4175a7de4ec853e3e80ff9e07036f5a1b55ac8d45e3193eb36664de8365c8ba6aa6bfb76d174"};
const aWire = { chainId: A.chain_id, to: A.to, value: A.value, data: A.data, expiresAt: A.expires_at, sig: A.sig };
const bWire = { chainId: B.chain_id, to: B.to, value: B.value, data: B.data, expiresAt: B.expires_at, sig: B.sig };
const ORIGIN = "http://localhost:3000";
const entry = (hash: string, c: { to: string; value: string; expires_at: number }): Pending => ({ txHash: hash, to: c.to.toLowerCase(), value: c.value, origin: ORIGIN, expiresAt: c.expires_at });

describe("commitment", () => {
  test("hash matches the backend (empty data and calldata)", () => {
    expect(txHash(parseCommitment(aWire))).toBe("81882525e5327d2be5f85d410019d59d3f8145c1f5520b7b557804bd6bd74922");
    expect(txHash(parseCommitment(bWire))).toBe("9eedf2954bd247474da32791eb1b78cbcb38573961e0d3ff6caf320b37ed1c2d");
  });
  test("a signature from the trusted key verifies", () => {
    expect(verifyCommitment(parseCommitment(aWire), PUB, 1000)).toBe("81882525e5327d2be5f85d410019d59d3f8145c1f5520b7b557804bd6bd74922");
    expect(verifyCommitment(parseCommitment(bWire), PUB, 1000)).toBe("9eedf2954bd247474da32791eb1b78cbcb38573961e0d3ff6caf320b37ed1c2d");
  });
  test("a changed recipient, value or data fails the signature", () => {
    expect(() => verifyCommitment(parseCommitment({ ...aWire, to: "0x" + "11".repeat(20) }), PUB, 1000)).toThrow();
    expect(() => verifyCommitment(parseCommitment({ ...aWire, value: "10000000000000001" }), PUB, 1000)).toThrow();
    expect(() => verifyCommitment(parseCommitment({ ...bWire, data: B.data + "00" }), PUB, 1000)).toThrow();
  });
  test("an expired approval, another key or a malformed signature is refused", () => {
    expect(() => verifyCommitment(parseCommitment(aWire), PUB, 1301)).toThrow(/expired/);
    const other = "04" + "11".repeat(64);
    expect(() => verifyCommitment(parseCommitment(aWire), other, 1000)).toThrow();
    expect(() => parseCommitment({ ...aWire, sig: "00" })).toThrow();
  });
});

describe("checkTransaction", () => {
  const tx = parseCommitment(aWire);
  const pending = [entry("81882525e5327d2be5f85d410019d59d3f8145c1f5520b7b557804bd6bd74922", A)];
  test("the exact transaction is verified", () => {
    expect(checkTransaction(pending, ORIGIN, tx, 1000).status).toBe("verified");
  });
  test("a swapped recipient, amount or data is reported as tampered", () => {
    expect(checkTransaction(pending, ORIGIN, { ...tx, to: "0x" + "11".repeat(20) }, 1000).status).toBe("tampered");
    expect(checkTransaction(pending, ORIGIN, { ...tx, value: tx.value + 1n }, 1000).status).toBe("tampered");
    expect(checkTransaction(pending, ORIGIN, { ...tx, data: "0xdeadbeef" }, 1000).status).toBe("tampered");
    expect(checkTransaction(pending, ORIGIN, { ...tx, chainId: 1n }, 1000).status).toBe("tampered");
  });
  test("nothing is flagged without a live approval for this site", () => {
    expect(checkTransaction(undefined, ORIGIN, tx, 1000).status).toBe("unchecked");
    expect(checkTransaction(pending, "https://other.example", tx, 1000).status).toBe("unchecked");
    expect(checkTransaction(pending, ORIGIN, tx, 1301).status).toBe("unchecked");
  });
  test("addPending drops expired and duplicate entries and caps the list", () => {
    const list = addPending([entry("aa", { ...A, expires_at: 10 }), entry("81882525e5327d2be5f85d410019d59d3f8145c1f5520b7b557804bd6bd74922", A)], entry("81882525e5327d2be5f85d410019d59d3f8145c1f5520b7b557804bd6bd74922", A), 1000);
    expect(list.length).toBe(1);
    let many: Pending[] = [];
    for (let i = 0; i < 30; i++) many = addPending(many, entry(String(i), A), 1000);
    expect(many.length).toBe(20);
  });
});
