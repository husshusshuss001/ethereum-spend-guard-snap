import { SeverityLevel, type OnRpcRequestHandler, type OnTransactionHandler } from "@metamask/snaps-sdk";
import { Box, Heading, Row, Text, Value } from "@metamask/snaps-sdk/jsx";

import { addPending, checkTransaction, fingerprint, parseCommitment, verifyCommitment, type Pending } from "./commitment";
import { evaluate, formatEth, parseSync, type SnapState } from "./limits";

type Stored = SnapState & { origins?: string[]; signer?: string; pending?: Pending[] };

const load = async (): Promise<Stored | null> =>
  (await snap.request({ method: "snap_manageState", params: { operation: "get" } })) as Stored | null;
const save = (state: Stored) => snap.request({ method: "snap_manageState", params: { operation: "update", newState: state as never } });

/**
 * Only a site the user has allowed may set limits. `origin` is supplied by MetaMask, so a page cannot fake it. The first time a
 * site asks, MetaMask shows a confirmation; the answer is remembered for that origin.
 */
async function isAllowed(origin: string): Promise<boolean> {
  const state = await load();
  if (state?.origins?.includes(origin)) return true;
  const ok = await snap.request({
    method: "snap_dialog",
    params: {
      type: "confirmation",
      content: (
        <Box>
          <Heading>Allow this site?</Heading>
          <Text>{`${origin} wants to set the spend limits that this Snap shows in your transaction confirmations.`}</Text>
          <Text>It cannot move funds or sign anything.</Text>
        </Box>
      ),
    },
  });
  if (ok !== true) return false;
  await save({ ...state, limits: state?.limits ?? {}, syncedAt: state?.syncedAt ?? 0, origins: [...(state?.origins ?? []), origin] });
  return true;
}

export const onRpcRequest: OnRpcRequestHandler = async ({ origin, request }) => {
  if (!(await isAllowed(origin))) throw new Error("You didn't allow this site.");
  switch (request.method) {
    case "esg_syncLimits": {
      const state = await load();
      await save({ ...state, ...parseSync(request.params, Date.now()) });
      return { ok: true };
    }
    case "esg_clear": {
      const state = await load();
      await save({ ...state, limits: {}, syncedAt: 0 });
      return { ok: true };
    }
    case "esg_setSigner": {
      // The server key that vouches for transactions. Trusted only after the user confirms its fingerprint in MetaMask.
      const pub = (request.params as { pubkey?: unknown } | null)?.pubkey;
      if (typeof pub !== "string" || !/^04[0-9a-fA-F]{128}$/u.test(pub)) throw new Error("pubkey must be an uncompressed secp256k1 key.");
      const state = await load();
      if (state?.signer?.toLowerCase() === pub.toLowerCase()) return { ok: true, changed: false };
      const ok = await snap.request({
        method: "snap_dialog",
        params: {
          type: "confirmation",
          content: (
            <Box>
              <Heading>{state?.signer ? "Replace the trusted server key?" : "Trust this server key?"}</Heading>
              <Text>Transactions are checked against approvals signed by this key. If a page or extension changes a transaction after the server approved it, MetaMask will warn you.</Text>
              <Row label="Key fingerprint"><Text>{fingerprint(pub)}</Text></Row>
              {state?.signer ? <Text>Only accept if you expected this change.</Text> : <Text>Only accept if you set this wallet app up yourself.</Text>}
            </Box>
          ),
        },
      });
      if (ok !== true) throw new Error("You didn't trust the server key.");
      await save({ limits: {}, syncedAt: 0, ...state, signer: pub.toLowerCase(), pending: [] });
      return { ok: true, changed: true };
    }
    case "esg_approveTx": {
      const state = await load();
      if (!state?.signer) throw new Error("No trusted server key yet.");
      const c = parseCommitment(request.params);
      const now = Math.floor(Date.now() / 1000);
      const hash = verifyCommitment(c, state.signer, now);
      const entry: Pending = { txHash: hash, to: c.to.toLowerCase(), value: c.value.toString(), origin, expiresAt: c.expiresAt };
      await save({ ...state, pending: addPending(state.pending, entry, now) });
      return { ok: true };
    }
    default:
      throw new Error("Method not found.");
  }
};

const label = { daily: "Daily", weekly: "Weekly", monthly: "Monthly" } as const;
const when = (ms: number) => `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;

const tamperWarning = (expected: Pending[], tx: { to?: unknown; value?: unknown }) => (
  <Box>
    <Heading>CRITICAL: TRANSACTION TAMPERED IN BROWSER</Heading>
    <Text>DO NOT SIGN. This is not the transaction your wallet app prepared and the server approved.</Text>
    <Row label="MetaMask received, to"><Text>{String(tx.to ?? "(none)")}</Text></Row>
    <Row label="MetaMask received, value"><Text>{`${formatEth(BigInt(/^0x[0-9a-fA-F]+$/u.test(String(tx.value)) ? String(tx.value) : "0x0"))} ETH`}</Text></Row>
    <Row label="App approved, to"><Text>{expected[expected.length - 1]!.to}</Text></Row>
    <Row label="App approved, value"><Text>{`${formatEth(BigInt(expected[expected.length - 1]!.value))} ETH`}</Text></Row>
    <Text>Reject it in MetaMask and check your browser extensions.</Text>
  </Box>
);

export const onTransaction: OnTransactionHandler = async ({ transaction, chainId, transactionOrigin }) => {
  const raw = typeof transaction.value === "string" ? transaction.value : "0x0";
  const valueWei = /^0x[0-9a-fA-F]+$/u.test(raw) ? BigInt(raw) : 0n;
  const state = await load();
  const chain = /^eip155:(\d+)$/u.exec(chainId)?.[1];
  const verdict = checkTransaction(
    state?.pending,
    transactionOrigin ?? "",
    { chainId: BigInt(chain ?? "0"), to: String(transaction.to ?? ""), value: valueWei, data: typeof transaction.data === "string" ? transaction.data : "0x" },
    Math.floor(Date.now() / 1000),
  );
  if (verdict.status === "tampered") {
    return { content: tamperWarning(verdict.expected, transaction), severity: SeverityLevel.Critical };
  }
  const findings = evaluate(valueWei, state, Date.now());
  const hit = findings.find((f) => f.exceeded); // daily first, then weekly, then monthly

  if (!state || findings.length === 0) {
    return {
      content: (
        <Box>
          <Heading>Spend limits</Heading>
          {verdict.status === "verified" ? <Text>Verified: this is exactly the transaction your wallet app prepared.</Text> : null}
          <Text>No spend limits are synced. Set them in the wallet app under My details.</Text>
        </Box>
      ),
    };
  }
  return {
    content: (
      <Box>
        <Heading>Spend limits</Heading>
        {verdict.status === "verified" ? <Text>Verified: this is exactly the transaction your wallet app prepared.</Text> : null}
        {hit ? (
          <Text>{`${label[hit.period]} limit of ${formatEth(hit.limitWei)} ETH would be exceeded. Refreshes ${when(hit.refreshesAt)}.`}</Text>
        ) : (
          <Text>This transfer is within your limits.</Text>
        )}
        {findings.map((f) => (
          <Row key={f.period} label={`${label[f.period]} remaining`}>
            <Value value={`${formatEth(f.remainingWei)} ETH`} extra={f.exceeded ? "exceeded" : `of ${formatEth(f.limitWei)}`} />
          </Row>
        ))}
        <Text>{`Limits last synced ${when(state.syncedAt)}.`}</Text>
      </Box>
    ),
    ...(hit ? { severity: SeverityLevel.Critical } : {}),
  };
};
