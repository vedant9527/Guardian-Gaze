/**
 * Cross-language parity: the browser pipeline must make exactly the decisions
 * the Python code (training/percolation.py) used to compute the published
 * numbers. Fixtures are written by training/export_demo.py.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { TreeEnsemble } from "../src/lib/model";
import { Pipeline, decodeFlows, type ScenarioData } from "../src/lib/pipeline";

const SCENARIOS = "public/data/scenarios.json";
const MODEL = "public/data/model.json";
const FIXTURE = "tests/fixtures/percolation-parity.json";

describe("percolation parity with Python", () => {
  const data = JSON.parse(readFileSync(SCENARIOS, "utf8"));
  const model = new TreeEnsemble(JSON.parse(readFileSync(MODEL, "utf8")));
  const expected = JSON.parse(readFileSync(FIXTURE, "utf8")) as Record<string, number[]>;

  for (const sc of data.scenarios as (ScenarioData & { id: string; dataset: string })[]) {
    it(`escalates the same flows as Python in "${sc.id}"`, () => {
      const flows = decodeFlows(sc, data.features.length, data.ips, data.attacks);
      const pipe = new Pipeline(model, { ...data.percolation, baseline: data.baselines[sc.dataset] });
      const escalated: number[] = [];
      let i = 0;
      const take = (r: ReturnType<Pipeline["push"]>) => {
        r?.escalated.forEach((e) => {
          if (e) escalated.push(i);
          i++;
        });
      };
      for (const f of flows) take(pipe.push(f));
      take(pipe.flush());
      expect(i).toBe(flows.length);
      expect(escalated).toEqual(expected[sc.id]);
    });
  }
});
