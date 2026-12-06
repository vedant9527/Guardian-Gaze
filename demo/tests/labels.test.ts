import { describe, expect, it } from "vitest";
import { attackName, nodeLabel, share, tcpFlagsName, verdict } from "../src/lib/labels";

describe("labels", () => {
  it("names percolation nodes in plain words", () => {
    expect(nodeLabel("L7_PROTO=72")).toBe("HTTP");
    expect(nodeLabel("L7_PROTO=920")).toBe("SSH");
    expect(nodeLabel("L7_PROTO=1880")).toBe("app protocol 188");
    expect(nodeLabel("TCP_FLAGS=18")).toBe("SYN+ACK");
    expect(nodeLabel("TCP_FLAGS=0")).toBe("no TCP flags");
    expect(nodeLabel("FLOW_DURATION=<=100ms")).toBe("flows ≤100 ms");
    expect(tcpFlagsName(27)).toBe("SYN+FIN+PSH+ACK");
    expect(attackName("SSH-Bruteforce")).toBe("SSH brute force");
  });
});

describe("verdict", () => {
  const base = { flows: 1000, attacks: 200, passed: 400, attacksPassed: 200, caught: 190, falseAlarms: 1, caughtIfAll: 190 };
  it("reports savings and catches when every attack flow was inspected", () => {
    expect(verdict(base).headline).toBe("Saved 60% of classifier calls. Every attack flow was inspected; 95% were caught.");
  });
  it("leads with what slipped past", () => {
    const v = verdict({ ...base, attacksPassed: 100, caught: 95 });
    expect(v.headline).toBe("Saved 60% of classifier calls, but 50% of attack flows slipped past the filter.");
    expect(v.detail).toMatch(/Scoring every flow would have caught 95%/);
  });
  it("blames the classifier when it misses what it was sent", () => {
    expect(verdict({ ...base, caught: 10 }).headline).toBe("The filter passed the attack, but the classifier missed it.");
  });
  it("handles normal-only traffic", () => {
    expect(verdict({ ...base, attacks: 0, attacksPassed: 0, caught: 0, falseAlarms: 7, flows: 4560, passed: 640 }).headline).toBe(
      "Saved 86% of classifier calls. 7 false alarms in 4,560 normal flows.",
    );
  });
  it("does not call a tiny miss 0%", () => {
    expect(verdict({ ...base, attacks: 3000, attacksPassed: 2999, caught: 2990 }).headline).toMatch(/All but 1 attack flow were inspected/);
  });
});

describe("share", () => {
  it("never rounds a partial result to 100% or 0%", () => {
    expect(share(0.998)).toBe("99.8%");
    expect(share(0.9995)).toBe("99.9%");
    expect(share(0.0027)).toBe("0.3%");
    expect(share(0.42)).toBe("42%");
    expect(share(1)).toBe("100%");
    expect(share(0)).toBe("0%");
  });
  it("keeps verdicts consistent when a few attack flows slip past", () => {
    const v = verdict({ flows: 7251, attacks: 3112, passed: 4400, attacksPassed: 3105, caught: 3105, falseAlarms: 1, caughtIfAll: 3112 });
    expect(v.headline).toBe("Saved 39% of classifier calls. All but 7 attack flows were inspected; 99.8% were caught.");
    expect(v.detail).toMatch(/including 99\.8% of attack flows/);
  });
});
