/**
 * Percolation-style pre-filter, after the PercolationAnomalyDetector in the
 * original GuardianGaze prototype (guitest5.py) and Section 2.4 of its report.
 *
 * Idea: treat each (feature, value-bucket) pair as a "node". Count how many
 * flows hit each node per time window. When a node's count rises above its
 * threshold (baseline mean + z * std) a "percolation event" fires, and the
 * flows that hit a spiking node are the ones the filter would send on to the
 * ML classifier. (The demo scores every flow anyway, so it can show what the
 * filter would have let slip past.)
 *
 * Changes from the original sketch, documented in the README:
 *  - std has a Poisson floor (sqrt(mean), at least 1) so rare nodes do not fire
 *    on a single flow, matching the report's Poisson assumption;
 *  - a node that fired updates its moving average at a separate rate
 *    (alphaFired). The shipped setting is 0: a node's statistics are frozen
 *    while it fires, so a node that keeps spiking keeps being passed on.
 *    The original updated every node at the same rate.
 */

export const MONITORED = ["L7_PROTO", "TCP_FLAGS", "FLOW_DURATION_MILLISECONDS"] as const;
export type MonitoredFeature = (typeof MONITORED)[number];

export interface Baseline {
  /** node key -> [mean count per window, std of count per window] */
  [node: string]: [number, number];
}

export interface PercolationConfig {
  windowMs: number;
  z: number;
  /** weight of the newest window in the moving-average update */
  alpha: number;
  /** update weight for nodes that fired in this window (0 = freeze) */
  alphaFired: number;
  baseline: Baseline;
}

/** Bucket a flow duration (ms) into the coarse ranges the report describes. */
export function durationBucket(ms: number): string {
  if (ms <= 0) return "0";
  if (ms <= 100) return "<=100ms";
  if (ms <= 1000) return "<=1s";
  if (ms <= 10000) return "<=10s";
  return ">10s";
}

/**
 * Node keys a flow contributes to. Values are turned into integers with
 * floor(x + 0.5) so Python (training/percolation.py) builds identical keys.
 * L7_PROTO is an nDPI id like 7.178 (master.app); we keep one decimal.
 */
export function nodeKeys(values: Record<MonitoredFeature, number>): string[] {
  return [
    `L7_PROTO=${Math.floor(values.L7_PROTO * 10 + 0.5)}`,
    `TCP_FLAGS=${Math.floor(values.TCP_FLAGS + 0.5)}`,
    `FLOW_DURATION=${durationBucket(values.FLOW_DURATION_MILLISECONDS)}`,
  ];
}

export function nodeThreshold(mean: number, std: number, z: number): number {
  const floored = Math.max(std, Math.sqrt(mean), 1);
  return mean + z * floored;
}

export interface WindowResult {
  /** window index since the first flow seen */
  index: number;
  counts: Map<string, number>;
  /** nodes whose count exceeded their threshold in this window */
  fired: Set<string>;
}

/**
 * Stateful detector. Feed it one window of flows at a time with
 * processWindow; it returns which nodes fired so the caller can decide which
 * flows to escalate (see escalate()).
 */
export class PercolationDetector {
  private readonly z: number;
  private readonly alpha: number;
  private readonly alphaFired: number;
  private readonly stats = new Map<string, { mean: number; variance: number }>();
  private windowIndex = 0;

  constructor(config: Pick<PercolationConfig, "z" | "alpha" | "alphaFired" | "baseline">) {
    this.z = config.z;
    this.alpha = config.alpha;
    this.alphaFired = config.alphaFired;
    for (const [node, [mean, std]] of Object.entries(config.baseline)) {
      this.stats.set(node, { mean, variance: std * std });
    }
  }

  threshold(node: string): number {
    const s = this.stats.get(node);
    return s ? nodeThreshold(s.mean, Math.sqrt(s.variance), this.z) : nodeThreshold(0, 0, this.z);
  }

  /** Process the node keys of every flow in one window. */
  processWindow(flowKeys: string[][]): WindowResult {
    const counts = new Map<string, number>();
    for (const keys of flowKeys) {
      for (const k of keys) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    const fired = new Set<string>();
    for (const [node, count] of counts) {
      if (count > this.threshold(node)) fired.add(node);
    }
    this.update(counts, fired);
    return { index: this.windowIndex++, counts, fired };
  }

  /** Exponential moving average of mean and variance, over all known nodes. */
  private update(counts: Map<string, number>, fired: Set<string>): void {
    const nodes = new Set([...this.stats.keys(), ...counts.keys()]);
    for (const node of nodes) {
      const a = fired.has(node) ? this.alphaFired : this.alpha;
      if (a === 0) continue;
      const x = counts.get(node) ?? 0;
      const s = this.stats.get(node) ?? { mean: 0, variance: 0 };
      const diff = x - s.mean;
      const mean = s.mean + a * diff;
      const variance = (1 - a) * (s.variance + a * diff * diff);
      this.stats.set(node, { mean, variance });
    }
  }
}

/** A flow is escalated to the classifier if any of its nodes fired. */
export function escalate(keys: string[], fired: Set<string>): boolean {
  return keys.some((k) => fired.has(k));
}

/** Gap windows with no flows are fed to the EMA as quiet windows, up to this many. */
export const MAX_EMPTY_WINDOWS = 50;

export interface ClosedWindow<T> extends WindowResult {
  /** window start, in the stream's own clock (ms) */
  startMs: number;
  items: T[];
  /** escalation decision per item, same order as items */
  escalated: boolean[];
}

/**
 * Streaming wrapper used by the demo (and mirrored by run_filter in
 * training/percolation.py). Push items in time order; each time the clock
 * moves into a new window the previous window is closed and returned.
 */
export class WindowedFilter<T> {
  private readonly detector: PercolationDetector;
  private readonly windowMs: number;
  private readonly keysOf: (item: T) => string[];
  private origin: number | null = null;
  private current = -1;
  private buffer: T[] = [];

  constructor(config: PercolationConfig, keysOf: (item: T) => string[]) {
    this.detector = new PercolationDetector(config);
    this.windowMs = config.windowMs;
    this.keysOf = keysOf;
  }

  threshold(node: string): number {
    return this.detector.threshold(node);
  }

  /** Add one item; returns the window it closed, if any. */
  push(item: T, timeMs: number): ClosedWindow<T> | null {
    if (this.origin === null) {
      this.origin = timeMs;
      this.current = 0;
    }
    // Out-of-order timestamps (never in the shipped clips) join the open window
    // instead of reopening a closed one.
    const w = Math.max(this.current, Math.floor((timeMs - this.origin) / this.windowMs));
    let closed: ClosedWindow<T> | null = null;
    if (w !== this.current) {
      closed = this.close();
      for (let i = 0; i < Math.min(w - this.current - 1, MAX_EMPTY_WINDOWS); i++) {
        this.detector.processWindow([]);
      }
      this.current = w;
    }
    this.buffer.push(item);
    return closed;
  }

  /** Close the open window (call once at the end of a stream). */
  flush(): ClosedWindow<T> | null {
    return this.buffer.length ? this.close() : null;
  }

  private close(): ClosedWindow<T> {
    const items = this.buffer;
    this.buffer = [];
    const keys = items.map(this.keysOf);
    const result = this.detector.processWindow(keys);
    return {
      ...result,
      startMs: (this.origin ?? 0) + this.current * this.windowMs,
      items,
      escalated: keys.map((k) => escalate(k, result.fired)),
    };
  }
}
