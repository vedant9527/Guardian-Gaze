/**
 * The GuardianGaze pipeline as it runs in the browser. Every flow is scored by
 * the classifier (that is what raises alerts). The percolation pre-filter from
 * the original design runs alongside on the same time windows, and we track
 * what it would have passed on, so the page can show live whether filtering
 * first would have kept the attacks.
 */

import type { TreeEnsemble } from "./model";
import { MONITORED, WindowedFilter, nodeKeys, type PercolationConfig } from "./percolation";
import { addOutcome, emptyConfusion, type Confusion } from "./stats";

export interface Flow {
  /** time since the start of the stream, ms */
  t: number;
  /** feature vector in model order */
  x: number[];
  /** ground truth: 1 = attack (from the dataset labels) */
  y: 0 | 1;
  attack: string;
  src: string;
  dst: string;
  port: number;
  proto: number;
}

export interface ScenarioData {
  startMs: number;
  t: number[];
  x: number[];
  y: number[];
  a: number[];
  s: number[];
  d: number[];
  p: number[];
  proto: number[];
}

/** Turn the columnar JSON written by training/export_demo.py into Flow objects. */
export function decodeFlows(sc: ScenarioData, nFeatures: number, ips: string[], attacks: string[]): Flow[] {
  const n = sc.t.length;
  if (sc.x.length !== n * nFeatures) throw new Error("scenario: feature array has the wrong length");
  const out: Flow[] = new Array(n);
  for (let i = 0; i < n; i++) {
    out[i] = {
      t: sc.t[i],
      x: sc.x.slice(i * nFeatures, (i + 1) * nFeatures),
      y: sc.y[i] ? 1 : 0,
      attack: attacks[sc.a[i]] ?? "?",
      src: ips[sc.s[i]] ?? "?",
      dst: ips[sc.d[i]] ?? "?",
      port: sc.p[i],
      proto: sc.proto[i],
    };
  }
  return out;
}

/**
 * Insert attack flows into a benign background stream starting at atMs,
 * keeping the attack's own relative timing. Both inputs must be sorted by t.
 */
export function injectFlows(background: Flow[], attack: Flow[], atMs: number, maxMs: number): Flow[] {
  if (attack.length === 0) return background.slice();
  const t0 = attack[0].t;
  const shifted = attack
    .map((f) => ({ ...f, t: f.t - t0 + atMs }))
    .filter((f) => f.t < atMs + maxMs);
  const merged = [...background, ...shifted];
  merged.sort((a, b) => a.t - b.t);
  return merged;
}

export interface WindowReport {
  startMs: number;
  flows: Flow[];
  /** would the percolation filter have passed this flow to the classifier? */
  escalated: boolean[];
  proba: number[];
  /** classifier says attack */
  alerts: boolean[];
  fired: string[];
}

export interface Tally {
  flows: number;
  attacks: number;
  /** flows the percolation filter would have passed on */
  escalated: number;
  /** attack flows the percolation filter would have passed on */
  attacksEscalated: number;
  /** classifier on every flow (the alerts shown) */
  model: Confusion;
  /** filter first, then classifier on the escalated flows only */
  filtered: Confusion;
}

export function emptyTally(): Tally {
  return { flows: 0, attacks: 0, escalated: 0, attacksEscalated: 0, model: emptyConfusion(), filtered: emptyConfusion() };
}

export function flowKeys(featureIndex: Record<string, number>) {
  return (f: Flow) => {
    const v = Object.fromEntries(MONITORED.map((m) => [m, f.x[featureIndex[m]]])) as Record<(typeof MONITORED)[number], number>;
    return nodeKeys(v);
  };
}

export class Pipeline {
  readonly tally: Tally = emptyTally();
  private readonly filter: WindowedFilter<Flow>;
  private readonly model: TreeEnsemble;

  constructor(model: TreeEnsemble, config: PercolationConfig) {
    this.model = model;
    const index = Object.fromEntries(model.features.map((f, i) => [f, i]));
    for (const m of MONITORED) {
      if (!(m in index)) throw new Error(`pipeline: model lacks monitored feature ${m}`);
    }
    this.filter = new WindowedFilter<Flow>(config, flowKeys(index));
  }

  threshold(node: string): number {
    return this.filter.threshold(node);
  }

  push(flow: Flow): WindowReport | null {
    const closed = this.filter.push(flow, flow.t);
    return closed ? this.report(closed) : null;
  }

  flush(): WindowReport | null {
    const closed = this.filter.flush();
    return closed ? this.report(closed) : null;
  }

  private report(w: { startMs: number; items: Flow[]; escalated: boolean[]; fired: Set<string> }): WindowReport {
    const proba = w.items.map((f) => this.model.predictProba(f.x));
    const alerts = proba.map((p) => p >= this.model.threshold);
    w.items.forEach((f, i) => {
      const t = this.tally;
      t.flows++;
      if (f.y === 1) t.attacks++;
      if (w.escalated[i]) {
        t.escalated++;
        if (f.y === 1) t.attacksEscalated++;
      }
      addOutcome(t.model, f.y === 1, alerts[i]);
      addOutcome(t.filtered, f.y === 1, alerts[i] && w.escalated[i]);
    });
    return { startMs: w.startMs, flows: w.items, escalated: w.escalated, proba, alerts, fired: [...w.fired] };
  }
}
