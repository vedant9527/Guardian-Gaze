/** Plain-language labels and the per-scenario verdict. Pure functions, unit-tested. */

const PRETTY_ATTACK: Record<string, string> = {
  "DDOS_attack-HOIC": "DDoS (HOIC)",
  "DDoS_attacks-LOIC-HTTP": "DDoS (LOIC, HTTP)",
  "DDOS_attack-LOIC-UDP": "DDoS (LOIC, UDP)",
  "DoS_attacks-Hulk": "DoS (Hulk)",
  "DoS_attacks-SlowHTTPTest": "DoS (SlowHTTPTest)",
  "DoS_attacks-GoldenEye": "DoS (GoldenEye)",
  "DoS_attacks-Slowloris": "DoS (Slowloris)",
  "Brute_Force_-Web": "Web brute force",
  "Brute_Force_-XSS": "Cross-site scripting",
  SQL_Injection: "SQL injection",
  Infilteration: "Infiltration",
  "SSH-Bruteforce": "SSH brute force",
  "FTP-BruteForce": "FTP brute force",
};

export function attackName(raw: string): string {
  return PRETTY_ATTACK[raw] ?? raw.replace(/_/g, " ");
}

/** nDPI master protocol ids we are sure of; anything else is shown by number. */
const L7_NAMES: Record<number, string> = { 0: "unknown app", 1: "FTP", 2: "POP3", 3: "SMTP", 4: "IMAP", 5: "DNS", 7: "HTTP", 91: "TLS", 92: "SSH" };
const TCP_BITS: [number, string][] = [
  [2, "SYN"],
  [1, "FIN"],
  [4, "RST"],
  [8, "PSH"],
  [16, "ACK"],
  [32, "URG"],
];
const DURATION: Record<string, string> = {
  "0": "zero-length flows",
  "<=100ms": "flows ≤100 ms",
  "<=1s": "flows ≤1 s",
  "<=10s": "flows ≤10 s",
  ">10s": "flows >10 s",
};

export function tcpFlagsName(v: number): string {
  if (v === 0) return "no TCP flags";
  const names = TCP_BITS.filter(([bit]) => (v & bit) !== 0).map(([, n]) => n);
  return names.length ? names.join("+") : `flags ${v}`;
}

/** Turn a percolation node key (see nodeKeys) into a short label for the page. */
export function nodeLabel(key: string): string {
  const eq = key.indexOf("=");
  const name = key.slice(0, eq);
  const value = key.slice(eq + 1);
  if (name === "L7_PROTO") {
    const master = Math.floor(Number(value) / 10);
    return L7_NAMES[master] ?? `app protocol ${master}`;
  }
  if (name === "TCP_FLAGS") return tcpFlagsName(Number(value));
  if (name === "FLOW_DURATION") return DURATION[value] ?? value;
  return key;
}

/**
 * Whole-number percentage that never rounds up to 100% or down to 0%:
 * 0.998 -> "99.8%", 0.0027 -> "0.3%", 0.42 -> "42%".
 */
export function share(x: number): string {
  if (!Number.isFinite(x)) return "–";
  if (x >= 1) return "100%";
  if (x <= 0) return "0%";
  const r = Math.round(x * 100);
  if (r >= 100) return `${Math.min(99.9, Math.round(x * 1000) / 10).toFixed(1)}%`;
  if (r <= 0) return `${Math.max(0.1, Math.round(x * 1000) / 10).toFixed(1)}%`;
  return `${r}%`;
}

export interface VerdictInput {
  flows: number;
  attacks: number;
  /** flows the filter sent to the classifier */
  passed: number;
  attacksPassed: number;
  /** attack flows the classifier flagged among those it was sent */
  caught: number;
  /** normal flows the classifier flagged among those it was sent */
  falseAlarms: number;
  /** attack flows the classifier would flag if it scored every flow */
  caughtIfAll: number;
}

export interface Verdict {
  headline: string;
  detail: string;
}

export function verdict(v: VerdictInput): Verdict {
  const saved = v.flows ? 1 - v.passed / v.flows : 0;
  const savedTxt = `Saved ${share(saved)} of classifier calls`;
  const detail = `The filter sent ${share(v.flows ? v.passed / v.flows : 0)} of ${v.flows.toLocaleString("en-US")} flows to the classifier` +
    (v.attacks ? `, including ${share(v.attacksPassed / v.attacks)} of attack flows.` : ".");
  if (v.attacks === 0) {
    const normal = v.flows.toLocaleString("en-US");
    return { headline: `${savedTxt}. ${v.falseAlarms} false alarm${v.falseAlarms === 1 ? "" : "s"} in ${normal} normal flows.`, detail };
  }
  const slipped = v.attacks - v.attacksPassed;
  if (v.attacksPassed > 0 && v.caught / v.attacksPassed < 0.5) {
    return { headline: "The filter passed the attack, but the classifier missed it.", detail: `${detail} The classifier flagged ${share(v.caught / v.attacksPassed)} of them.` };
  }
  if (slipped / v.attacks >= 0.005) {
    return {
      headline: `${savedTxt}, but ${share(slipped / v.attacks)} of attack flows slipped past the filter.`,
      detail: `${detail} Scoring every flow would have caught ${share(v.caughtIfAll / v.attacks)}.`,
    };
  }
  const caughtTxt = share(v.caught / v.attacks);
  if (slipped > 0) {
    return { headline: `${savedTxt}. All but ${slipped} attack flow${slipped === 1 ? "" : "s"} were inspected; ${caughtTxt} were caught.`, detail };
  }
  return { headline: `${savedTxt}. Every attack flow was inspected; ${caughtTxt} were caught.`, detail };
}
