import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseFlowsCsv } from "../src/lib/csv";
import { TreeEnsemble, type ModelJSON } from "../src/lib/model";
import { WindowedFilter, type PercolationConfig } from "../src/lib/percolation";
import { Pipeline, injectFlows, type Flow } from "../src/lib/pipeline";

// One tree: feature 3 >= 0.5 -> attack.
const model: ModelJSON = {
  features: ["L7_PROTO", "TCP_FLAGS", "FLOW_DURATION_MILLISECONDS", "s"],
  base: 0,
  threshold: 0.5,
  trees: [{ f: [3, -1, -1], t: [0.5, -5, 5], l: [1, -1, -1], r: [2, -1, -1] }],
};
const config: PercolationConfig = { windowMs: 1000, z: 2, alpha: 0.2, alphaFired: 0, baseline: {} };

function flow(t: number, x: number[], y: 0 | 1): Flow {
  return { t, x, y, attack: y ? "A" : "Benign", src: "s", dst: "d", port: 0, proto: 6 };
}

describe("injectFlows", () => {
  const bg = [flow(0, [0, 0, 0, 0], 0), flow(4000, [0, 0, 0, 0], 0), flow(9000, [0, 0, 0, 0], 0)];
  const atk = [flow(100, [0, 0, 0, 1], 1), flow(1100, [0, 0, 0, 1], 1), flow(5100, [0, 0, 0, 1], 1)];

  it("re-times the attack to start at atMs, cuts it at maxMs and merges in time order", () => {
    const out = injectFlows(bg, atk, 3000, 2500);
    expect(out.map((f) => [f.t, f.y])).toEqual([
      [0, 0],
      [3000, 1],
      [4000, 0],
      [4000, 1],
      [9000, 0],
    ]);
  });

  it("returns a copy of the background when there is no attack", () => {
    const out = injectFlows(bg, [], 0, 1000);
    expect(out).toEqual(bg);
    expect(out).not.toBe(bg);
  });
});

describe("Pipeline tally", () => {
  it("counts what the filter passes and what the filtered classifier would miss", () => {
    const pipe = new Pipeline(new TreeEnsemble(model), config);
    // Window 0: five attack flows on the same nodes (count 5 > threshold 2 -> fire), one quiet benign flow.
    for (let i = 0; i < 5; i++) pipe.push(flow(i * 10, [7, 2, 0, 1], 1));
    pipe.push(flow(60, [5, 24, 2000, 0], 0));
    // Window 1: a lone attack flow on fresh nodes: not fired, so it slips past the filter.
    const w0 = pipe.push(flow(1500, [9, 17, 50, 1], 1));
    expect(w0?.escalated).toEqual([true, true, true, true, true, false]);
    expect(w0?.alerts).toEqual([true, true, true, true, true, false]);
    pipe.flush();
    const t = pipe.tally;
    expect([t.flows, t.attacks, t.escalated, t.attacksEscalated]).toEqual([7, 6, 5, 5]);
    expect(t.model).toEqual({ tp: 6, fp: 0, fn: 0, tn: 1 });
    expect(t.filtered).toEqual({ tp: 5, fp: 0, fn: 1, tn: 1 });
  });

  it("rejects a model without the monitored features", () => {
    expect(() => new Pipeline(new TreeEnsemble({ ...model, features: ["a", "b", "c", "d"] }), config)).toThrow(/monitored/);
  });
});

describe("WindowedFilter edge cases", () => {
  const keys = (k: string) => [k];
  const thresholdAfterGap = (gapMs: number) => {
    const f = new WindowedFilter<string>({ ...config, baseline: { N: [10, 0] } }, keys);
    f.push("other", 0);
    f.push("other", gapMs);
    return f.threshold("N");
  };

  it("feeds empty gap windows to the moving average, capped at 50", () => {
    expect(thresholdAfterGap(10_000)).toBeLessThan(thresholdAfterGap(1_000));
    expect(thresholdAfterGap(60_000)).toBeCloseTo(thresholdAfterGap(1_000_000), 12);
  });

  it("puts out-of-order items into the open window instead of reopening a closed one", () => {
    const f = new WindowedFilter<string>(config, keys);
    expect(f.push("a", 0)).toBeNull();
    expect(f.push("b", 1500)?.items).toEqual(["a"]);
    expect(f.push("c", 500)).toBeNull();
    const last = f.flush();
    expect(last?.items).toEqual(["b", "c"]);
    expect(last?.startMs).toBe(1000);
  });
});

describe("parseFlowsCsv blank cells", () => {
  it("skips rows with blank feature cells instead of scoring them as 0", () => {
    const out = parseFlowsCsv("a,b\n1,\n2,3\n , 4\n", ["a", "b"]);
    expect(out.rows).toEqual([[2, 3]]);
    expect(out.skipped).toBe(2);
  });
});

describe("shipped metrics.json", () => {
  const m = JSON.parse(readFileSync("public/data/metrics.json", "utf8"));
  it("has every field the results section reads", () => {
    for (const d of ["CSE-CIC-IDS2018", "UNSW-NB15"]) {
      expect(m.heldOut[d].f1).toBeTypeOf("number");
      expect(m.ablationWithoutSrcPort[d].f1).toBeTypeOf("number");
      for (const key of ["percolationTest", "percolationOriginal"]) {
        const p = m[key][d];
        expect(p.escalatedShare).toBeTypeOf("number");
        expect(p.attackFlowsEscalated).toBeTypeOf("number");
        expect(p.benignFlowsEscalated).toBeTypeOf("number");
        expect(p.withPercolation.recall).toBeTypeOf("number");
      }
    }
    for (const key of ["percolation", "percolationOriginalSettings"]) {
      expect(Object.keys(m[key]).sort()).toEqual(["alpha", "alphaFired", "windowMs", "z"]);
    }
    expect(Object.keys(m.perAttackRecall).length).toBeGreaterThan(10);
  });
});
