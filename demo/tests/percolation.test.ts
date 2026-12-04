import { describe, expect, it } from "vitest";
import {
  PercolationDetector,
  WindowedFilter,
  durationBucket,
  escalate,
  nodeKeys,
  nodeThreshold,
} from "../src/lib/percolation";

describe("durationBucket", () => {
  it("maps durations to the report's coarse ranges", () => {
    expect(durationBucket(0)).toBe("0");
    expect(durationBucket(50)).toBe("<=100ms");
    expect(durationBucket(100)).toBe("<=100ms");
    expect(durationBucket(101)).toBe("<=1s");
    expect(durationBucket(5000)).toBe("<=10s");
    expect(durationBucket(60000)).toBe(">10s");
  });
});

describe("nodeKeys", () => {
  it("builds integer keys that match the Python twin", () => {
    expect(nodeKeys({ L7_PROTO: 7.178, TCP_FLAGS: 22, FLOW_DURATION_MILLISECONDS: 0 })).toEqual([
      "L7_PROTO=72",
      "TCP_FLAGS=22",
      "FLOW_DURATION=0",
    ]);
    // floor(x + 0.5): halves round up, like Python's math.floor(x + 0.5)
    expect(nodeKeys({ L7_PROTO: 0.25, TCP_FLAGS: 1.5, FLOW_DURATION_MILLISECONDS: 2 })[0]).toBe("L7_PROTO=3");
  });
});

describe("nodeThreshold", () => {
  it("uses a Poisson floor on the standard deviation", () => {
    expect(nodeThreshold(100, 0, 2)).toBeCloseTo(120); // sqrt(100) = 10
    expect(nodeThreshold(0, 0, 1.645)).toBeCloseTo(1.645); // floor of 1
    expect(nodeThreshold(4, 30, 1)).toBeCloseTo(34); // real std wins when larger
  });
});

describe("PercolationDetector", () => {
  const baseline = { "TCP_FLAGS=22": [10, 2] as [number, number] };

  it("fires when a node's count rises above mean + z * std", () => {
    const det = new PercolationDetector({ z: 1.645, alpha: 0.2, alphaFired: 0, baseline });
    // threshold = 10 + 1.645 * max(2, sqrt(10), 1) = 15.2
    const quiet = det.processWindow(Array.from({ length: 12 }, () => ["TCP_FLAGS=22"]));
    expect(quiet.fired.size).toBe(0);
    const burst = det.processWindow(Array.from({ length: 40 }, () => ["TCP_FLAGS=22"]));
    expect([...burst.fired]).toEqual(["TCP_FLAGS=22"]);
  });

  it("raises a fired node's threshold only at the alphaFired rate", () => {
    const slow = new PercolationDetector({ z: 1.645, alpha: 0.2, alphaFired: 0.02, baseline });
    const before = slow.threshold("TCP_FLAGS=22");
    slow.processWindow(Array.from({ length: 500 }, () => ["TCP_FLAGS=22"]));
    const after = slow.threshold("TCP_FLAGS=22");
    expect(before).toBeCloseTo(10 + 1.645 * Math.sqrt(10));
    // EMA with a = 0.02: mean 10 + 0.02 * 490 = 19.8; variance 0.98 * (4 + 0.02 * 490^2) = 4709.92
    expect(after).toBeCloseTo(19.8 + 1.645 * Math.sqrt(4709.92));
  });

  it("freezes a fired node when alphaFired is 0", () => {
    const det = new PercolationDetector({ z: 1.645, alpha: 0.2, alphaFired: 0, baseline });
    const before = det.threshold("TCP_FLAGS=22");
    det.processWindow(Array.from({ length: 500 }, () => ["TCP_FLAGS=22"]));
    expect(det.threshold("TCP_FLAGS=22")).toBe(before);
  });

  it("adapts the baseline on quiet windows", () => {
    const det = new PercolationDetector({ z: 1.645, alpha: 0.5, alphaFired: 0, baseline });
    const before = det.threshold("TCP_FLAGS=22");
    det.processWindow(Array.from({ length: 14 }, () => ["TCP_FLAGS=22"]));
    expect(det.threshold("TCP_FLAGS=22")).toBeGreaterThan(before);
  });

  it("treats a never-seen node appearing repeatedly as an event", () => {
    const det = new PercolationDetector({ z: 1.645, alpha: 0.2, alphaFired: 0, baseline });
    const r = det.processWindow([["TCP_FLAGS=2"], ["TCP_FLAGS=2"]]);
    expect(r.fired.has("TCP_FLAGS=2")).toBe(true);
  });
});

describe("escalate", () => {
  it("escalates a flow if any of its nodes fired", () => {
    expect(escalate(["a", "b"], new Set(["b"]))).toBe(true);
    expect(escalate(["a", "b"], new Set(["c"]))).toBe(false);
  });
});

describe("WindowedFilter", () => {
  it("closes windows as time advances and flags only flows on spiking nodes", () => {
    const f = new WindowedFilter<{ k: string }>(
      { windowMs: 1000, z: 1.645, alpha: 0.2, alphaFired: 0, baseline: { a: [5, 1], b: [5, 1] } },
      (x) => [x.k],
    );
    const closed = [];
    for (let i = 0; i < 5; i++) {
      const c = f.push({ k: "a" }, i * 100);
      if (c) closed.push(c);
    }
    // second window: a burst of "b" plus a few "a"
    for (let i = 0; i < 30; i++) {
      const c = f.push({ k: i < 3 ? "a" : "b" }, 1000 + i * 10);
      if (c) closed.push(c);
    }
    const last = f.flush();
    expect(closed).toHaveLength(1);
    expect(closed[0].fired.size).toBe(0);
    expect(last?.fired.has("b")).toBe(true);
    expect(last?.escalated.slice(0, 3)).toEqual([false, false, false]);
    expect(last?.escalated.slice(3).every(Boolean)).toBe(true);
    expect(last?.startMs).toBe(1000);
  });
});
