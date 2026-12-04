import { describe, expect, it } from "vitest";
import { CsvFormatError, parseFlowsCsv, splitCsvLine } from "../src/lib/csv";
import { addOutcome, emptyConfusion, pct, summarize } from "../src/lib/stats";

describe("splitCsvLine", () => {
  it("handles quotes and escaped quotes", () => {
    expect(splitCsvLine('a,"b,c","d ""e"""')).toEqual(["a", "b,c", 'd "e"']);
    expect(splitCsvLine("1,,3")).toEqual(["1", "", "3"]);
  });
});

describe("parseFlowsCsv", () => {
  const features = ["A", "B"];

  it("reads features in model order regardless of column order", () => {
    const csv = "﻿B,X,A,Label,Attack\r\n2,zz,1,1,DoS\r\n4,yy,3,0,Benign\r\n";
    const r = parseFlowsCsv(csv, features);
    expect(r.rows).toEqual([
      [1, 2],
      [3, 4],
    ]);
    expect(r.labels).toEqual([1, 0]);
    expect(r.attacks).toEqual(["DoS", "Benign"]);
  });

  it("skips rows with non-numeric features and reports them", () => {
    const r = parseFlowsCsv("A,B\n1,2\nfoo,3\n", features);
    expect(r.rows).toEqual([[1, 2]]);
    expect(r.skipped).toBe(1);
    expect(r.labels).toBeNull();
  });

  it("names missing columns", () => {
    expect(() => parseFlowsCsv("A,C\n1,2\n", features)).toThrow(CsvFormatError);
    expect(() => parseFlowsCsv("A,C\n1,2\n", features)).toThrow(/Missing column: B/);
  });

  it("caps the number of rows read", () => {
    const r = parseFlowsCsv("A,B\n1,1\n2,2\n3,3\n", features, 2);
    expect(r.rows).toHaveLength(2);
    expect(r.skipped).toBe(1);
  });
});

describe("stats", () => {
  it("summarizes a confusion matrix", () => {
    const c = emptyConfusion();
    addOutcome(c, true, true);
    addOutcome(c, true, false);
    addOutcome(c, false, true);
    addOutcome(c, false, false);
    addOutcome(c, false, false);
    const s = summarize(c);
    expect(s.total).toBe(5);
    expect(s.precision).toBe(0.5);
    expect(s.recall).toBe(0.5);
    expect(s.falsePositiveRate).toBeCloseTo(1 / 3);
    expect(pct(0.1234)).toBe("12.3%");
    expect(pct(null)).toBe("n/a");
    expect(summarize(emptyConfusion()).accuracy).toBeNull();
  });
});
