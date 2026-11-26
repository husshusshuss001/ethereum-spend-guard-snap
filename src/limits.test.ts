// Run with: bun test
import { describe, expect, test } from "bun:test";

import { evaluate, formatEth, parseSync } from "./limits";

const eth = (n: number) => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const now = 1_000;
const state = parseSync(
  {
    limits: {
      weekly: { limitWei: eth(3).toString(), spentWei: eth(2).toString(), refreshesAt: 5_000 },
      daily: { limitWei: eth(1).toString(), spentWei: "0", refreshesAt: 2_000 },
    },
  },
  now,
);

describe("snap limits", () => {
  test("daily is listed before weekly and exceeded flags are per period", () => {
    const f = evaluate(eth(1.5), state, now);
    expect(f.map((x) => [x.period, x.exceeded])).toEqual([["daily", true], ["weekly", true]]);
    expect(evaluate(eth(0.5), state, now).map((x) => x.exceeded)).toEqual([false, false]);
  });
  test("a period that already ended counts as unspent", () => {
    expect(evaluate(eth(3), state, 6_000).map((x) => x.exceeded)).toEqual([true, false]);
  });
  test("no sync, no findings; bad input is rejected", () => {
    expect(evaluate(1n, null, now)).toEqual([]);
    expect(() => parseSync({ limits: { daily: { limitWei: "x", spentWei: "0", refreshesAt: 1 } } }, now)).toThrow();
    expect(() => parseSync({}, now)).toThrow();
  });
  test("formatEth", () => {
    expect(formatEth(eth(1.25))).toBe("1.25");
    expect(formatEth(0n)).toBe("0");
  });
});
