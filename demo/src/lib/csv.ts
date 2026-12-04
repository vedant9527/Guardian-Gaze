/**
 * Minimal CSV reader for NetFlow v2/v3 exports (the NF-* dataset format).
 * Handles quoted fields, CRLF line endings and a UTF-8 BOM.
 */

export interface ParsedFlows {
  /** feature vectors in model feature order */
  rows: number[][];
  /** 0/1 ground truth when the file has a Label column */
  labels: (0 | 1)[] | null;
  /** attack names when the file has an Attack column */
  attacks: string[] | null;
  /** rows dropped: blank or non-numeric features, or past maxRows */
  skipped: number;
}

export function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') {
        quoted = false;
      } else {
        cur += c;
      }
    } else if (c === '"') {
      quoted = true;
    } else if (c === ",") {
      out.push(cur);
      cur = "";
    } else {
      cur += c;
    }
  }
  out.push(cur);
  return out;
}

export class CsvFormatError extends Error {}

/** Parse NetFlow CSV text. Throws CsvFormatError if required columns are missing. */
export function parseFlowsCsv(text: string, features: string[], maxRows = 50_000): ParsedFlows {
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/).filter((l) => l.trim() !== "");
  if (lines.length < 2) throw new CsvFormatError("The file needs a header row and at least one flow.");
  const header = splitCsvLine(lines[0]).map((h) => h.trim());
  const idx = features.map((f) => header.indexOf(f));
  const missing = features.filter((_, i) => idx[i] === -1);
  if (missing.length) {
    throw new CsvFormatError(`Missing column${missing.length > 1 ? "s" : ""}: ${missing.join(", ")}`);
  }
  const labelIdx = header.indexOf("Label");
  const attackIdx = header.indexOf("Attack");

  const rows: number[][] = [];
  const labels: (0 | 1)[] = [];
  const attacks: string[] = [];
  let skipped = 0;
  for (const line of lines.slice(1, maxRows + 1)) {
    const cells = splitCsvLine(line);
    // Number("") is 0, so blank cells must be rejected before conversion.
    const raw = idx.map((i) => (cells[i] ?? "").trim());
    const row = raw.map(Number);
    if (raw.some((c) => c === "") || row.some((v) => !Number.isFinite(v))) {
      skipped++;
      continue;
    }
    rows.push(row);
    if (labelIdx !== -1) labels.push(parseLabel(cells[labelIdx]));
    if (attackIdx !== -1) attacks.push((cells[attackIdx] ?? "").trim());
  }
  return {
    rows,
    labels: labelIdx !== -1 ? labels : null,
    attacks: attackIdx !== -1 ? attacks : null,
    skipped: skipped + Math.max(0, lines.length - 1 - maxRows),
  };
}

function parseLabel(v: string | undefined): 0 | 1 {
  const s = (v ?? "").trim().toLowerCase();
  return s === "1" || s === "attack" || s === "malicious" ? 1 : 0;
}
