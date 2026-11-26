/**
 * Spend-limit logic of the Snap. Pure: no Snap APIs, so it is unit-tested with bun.
 *
 * The web app owns the transaction history and the calendar periods; it pushes, per period, the limit, how much is already
 * spent and when the period refreshes (all wei as decimal strings, time as ms since epoch). The Snap only compares. When a
 * pushed period has already ended, its spend is unknown and counted as zero: the web app re-syncs on every visit.
 */
export type Period = "daily" | "weekly" | "monthly";
/** Priority order for reporting, as in the web app. */
export const PERIODS: Period[] = ["daily", "weekly", "monthly"];

export type PeriodState = { limitWei: string; spentWei: string; refreshesAt: number };
export type SnapState = { limits: Partial<Record<Period, PeriodState>>; syncedAt: number };

const isDecimal = (v: unknown): v is string => typeof v === "string" && /^\d{1,40}$/u.test(v);

/** Validates what the dapp sent; anything malformed is rejected, nothing is guessed. */
export function parseSync(params: unknown, now: number): SnapState {
  const limits: SnapState["limits"] = {};
  const raw = (params as { limits?: Record<string, unknown> } | null)?.limits;
  if (!raw || typeof raw !== "object") throw new Error("limits is required");
  for (const p of PERIODS) {
    const v = raw[p] as Partial<PeriodState> | undefined;
    if (v === undefined) continue;
    if (!isDecimal(v.limitWei) || !isDecimal(v.spentWei) || typeof v.refreshesAt !== "number" || !Number.isFinite(v.refreshesAt)) {
      throw new Error(`invalid ${p} limit`);
    }
    limits[p] = { limitWei: v.limitWei, spentWei: v.spentWei, refreshesAt: v.refreshesAt };
  }
  return { limits, syncedAt: now };
}

export type Finding = { period: Period; limitWei: bigint; spentWei: bigint; remainingWei: bigint; exceeded: boolean; refreshesAt: number };

/** One finding per configured limit (priority order). `exceeded` when sending `valueWei` now would pass it. */
export function evaluate(valueWei: bigint, state: SnapState | null, now: number): Finding[] {
  if (!state) return [];
  return PERIODS.flatMap((period) => {
    const s = state.limits[period];
    if (!s) return [];
    const limitWei = BigInt(s.limitWei);
    const spentWei = now >= s.refreshesAt ? 0n : BigInt(s.spentWei);
    const remainingWei = limitWei > spentWei ? limitWei - spentWei : 0n;
    return [{ period, limitWei, spentWei, remainingWei, exceeded: spentWei + valueWei > limitWei, refreshesAt: s.refreshesAt }];
  });
}

export function formatEth(wei: bigint): string {
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, "0").replace(/0+$/u, "");
  return frac ? `${whole}.${frac.slice(0, 6)}` : `${whole}`;
}
