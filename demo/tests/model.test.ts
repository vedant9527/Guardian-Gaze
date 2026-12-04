import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { TreeEnsemble, sigmoid, validateModel, type ModelJSON } from "../src/lib/model";

// A hand-built two-tree model: tree 0 splits on feature 0 at 10, tree 1 on feature 1 at 0.5.
const tiny: ModelJSON = {
  features: ["a", "b"],
  base: -1,
  threshold: 0.5,
  trees: [
    { f: [0, -1, -1], t: [10, -0.5, 1.5], l: [1, -1, -1], r: [2, -1, -1] },
    { f: [1, -1, -1], t: [0.5, 0.25, -0.25], l: [1, -1, -1], r: [2, -1, -1] },
  ],
};

describe("TreeEnsemble", () => {
  it("sums leaf values plus the base margin", () => {
    const m = new TreeEnsemble(tiny);
    expect(m.margin([5, 0])).toBeCloseTo(-1 - 0.5 + 0.25);
    expect(m.margin([20, 1])).toBeCloseTo(-1 + 1.5 - 0.25);
    expect(m.predictProba([20, 1])).toBeCloseTo(sigmoid(0.25));
    expect(m.isAttack([20, 1])).toBe(true);
    expect(m.isAttack([5, 0])).toBe(false);
  });

  it("goes right when the value equals the threshold (XGBoost uses <)", () => {
    const m = new TreeEnsemble(tiny);
    expect(m.margin([10, 0])).toBeCloseTo(-1 + 1.5 + 0.25);
  });

  it("rejects malformed models", () => {
    expect(() => validateModel({ ...tiny, trees: [] })).toThrow(/no trees/);
    const bad = structuredClone(tiny);
    bad.trees[0].f[0] = 7;
    expect(() => validateModel(bad)).toThrow(/unknown feature/);
    const ragged = structuredClone(tiny);
    ragged.trees[1].t.pop();
    expect(() => validateModel(ragged)).toThrow(/ragged/);
  });
});

// Parity with XGBoost itself: fixture written by training/export_demo.py.
const MODEL = "public/data/model.json";
const FIXTURE = "tests/fixtures/model-parity.json";

describe("parity with XGBoost", () => {
  it("matches XGBoost's probabilities on held-out flows", () => {
    const model = new TreeEnsemble(JSON.parse(readFileSync(MODEL, "utf8")));
    const fx = JSON.parse(readFileSync(FIXTURE, "utf8")) as { x: number[][]; proba: number[] };
    let maxDiff = 0;
    let flips = 0;
    fx.x.forEach((row, i) => {
      const p = model.predictProba(row);
      maxDiff = Math.max(maxDiff, Math.abs(p - fx.proba[i]));
      if (p >= model.threshold !== fx.proba[i] >= model.threshold) flips++;
    });
    expect(fx.x.length).toBeGreaterThan(1000);
    expect(maxDiff).toBeLessThan(1e-5);
    expect(flips).toBe(0);
  });
});
