/** Renders "Measured results", limits, then-and-now and credits from metrics.json. */

import { attackName } from "../lib/labels";
import { pct } from "../lib/stats";
import { $, el, fmtInt } from "./dom";

interface Binary {
  flows: number;
  attacks: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  falsePositiveRate: number;
  rocAuc?: number;
}

interface PercSettings {
  windowMs: number;
  z: number;
  alpha: number;
  alphaFired: number;
}

interface Metrics {
  generatedAt: string;
  trainFlows: number;
  testFlows: number;
  percolation: PercSettings;
  percolationOriginalSettings: PercSettings;
  percolationOriginal: Metrics["percolationTest"];
  heldOut: Record<string, Binary>;
  perAttackRecall: Record<string, { flows: number; recall: number }>;
  ablationWithoutSrcPort: Record<string, Binary>;
  percolationTest: Record<
    string,
    { escalatedShare: number; attackFlowsEscalated: number; benignFlowsEscalated: number; modelOnly: Binary; withPercolation: Binary }
  >;
}

const DATASETS = ["CSE-CIC-IDS2018", "UNSW-NB15"];
function table(head: string[], rows: (string | HTMLElement)[][], cls = "data"): HTMLElement {
  return el(
    "div",
    { class: "table-scroll" },
    el(
      "table",
      { class: cls },
      el("thead", {}, el("tr", {}, ...head.map((h) => el("th", {}, h)))),
      el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, c))))),
    ),
  );
}

export function renderResults(raw: Record<string, unknown>, shippedFlows: number): void {
  const m = raw as unknown as Metrics;
  $("results-intro").textContent =
    `All numbers below were computed on ${fmtInt(m.testFlows)} held-out flows: time blocks the model never trained on ` +
    `(training used a sample of ${fmtInt(m.trainFlows)} flows from the other blocks). The same lab machines and attack tools appear ` +
    `in both, so this measures new traffic from known attacks, not attack types the model has never seen. ` +
    `Generated ${m.generatedAt} by training/train.py.`;

  const body = $("results-body");
  const rows = DATASETS.filter((d) => m.heldOut[d]).map((d) => {
    const r = m.heldOut[d];
    return [d, fmtInt(r.flows), fmtInt(r.attacks), pct(r.accuracy), pct(r.precision), pct(r.recall), pct(r.f1), pct(r.falsePositiveRate, 2), r.rocAuc?.toFixed(3) ?? "–"];
  });
  body.append(
    el(
      "article",
      { class: "card wide" },
      el("h3", {}, "Classifier on held-out traffic"),
      table(["test network", "flows", "attack flows", "accuracy", "precision", "attack recall", "F1", "false alarms", "ROC AUC"], rows),
      el(
        "p",
        { class: "muted small" },
        "Accuracy is inflated by how much normal traffic there is, so read recall (share of attack flows caught) and false alarms (share of normal flows flagged) first. " +
          `Retrained without the source-port feature, F1 is ${DATASETS.map((d) => `${pct(m.ablationWithoutSrcPort[d]?.f1)} (${d})`).join(" and ")}, so the model doesn't need it.`,
      ),
    ),
  );

  const settingLabel = (p: PercSettings, name: string) =>
    `${name} (z = ${p.z}, fired nodes update at ${p.alphaFired})`;
  const percRows: string[][] = [];
  for (const d of DATASETS) {
    for (const [name, res, set] of [
      ["2024 settings", m.percolationOriginal, m.percolationOriginalSettings],
      ["tuned on training data", m.percolationTest, m.percolation],
    ] as const) {
      const p = res?.[d];
      if (!p) continue;
      percRows.push([
        d,
        settingLabel(set, name),
        pct(1 - p.escalatedShare),
        pct(1 - p.attackFlowsEscalated),
        `${pct(p.modelOnly.recall)} → ${pct(p.withPercolation.recall)}`,
      ]);
    }
  }
  const pc = m.percolation;
  const noSignal = DATASETS.filter((d) => {
    const p = m.percolationTest[d];
    return p && p.attackFlowsEscalated <= p.benignFlowsEscalated;
  });
  body.append(
    el(
      "article",
      { class: "card wide" },
      el("h3", {}, "Does the percolation filter help?"),
      el(
        "p",
        { class: "muted small" },
        "The original idea was to classify only the traffic the filter passes, to save work. A useful filter skips a large share of traffic while letting almost no attack flows slip past. " +
          "Last column: attack recall of the classifier on every flow → when it only sees what the filter passes.",
      ),
      table(["test network", "filter settings", "traffic skipped (classifier work saved)", "attack flows that slip past", "attack recall: all flows → filtered"], percRows),
      noSignal.length
        ? el(
            "p",
            { class: "small" },
            `On ${noSignal.join(" and ")} the tuned filter passes attack flows no more often than normal ones, so there it saves work only by losing attacks.`,
          )
        : "",
      el(
        "p",
        { class: "muted small" },
        `Both use ${pc.windowMs / 1000} s windows and a moving-average weight of ${pc.alpha} for quiet nodes. The tuned settings were picked on training blocks with a rule fixed in advance: ` +
          "pass at least 90% of attack flows on both networks, then pass as little traffic as possible. The normal-traffic baseline was learned from the same training blocks it was tuned on, which flatters the training numbers; the table shows test blocks only. " +
          "The 2024 report's percolation speed and accuracy tables could not be reproduced (no code or logs for them survive in the repository), so they are not repeated here.",
      ),
    ),
  );

  const attackRows = Object.entries(m.perAttackRecall)
    .map(([k, v]) => {
      const [ds, attack] = k.split("|");
      return { ds, attack, ...v };
    })
    .sort((a, b) => b.flows - a.flows)
    .map((r) => [attackName(r.attack), r.ds, fmtInt(r.flows), recallCell(r.recall, r.flows)]);
  body.append(
    el(
      "article",
      { class: "card wide" },
      el("h3", {}, "Attack recall by type"),
      el("p", { class: "muted small" }, "Share of each attack's held-out flows the classifier flags. Small counts are noisy."),
      table(["attack", "dataset", "held-out flows", "caught"], attackRows),
    ),
  );

  renderLimits(m);
  renderThenNow(m);
  renderCredits(shippedFlows);
}

function recallCell(recall: number, flows: number): HTMLElement {
  const word = recall >= 0.9 ? "" : recall >= 0.5 ? " · partial" : " · weak";
  return el("span", { class: `pill${recall < 0.5 ? " weak" : ""}` }, `${pct(recall)}${word}${flows < 500 ? " (few flows)" : ""}`);
}

/** "At scale" strip under the demo: classifier work saved vs attack flows lost, per test network. */
export function renderAtScale(raw: Record<string, unknown>): void {
  const m = raw as unknown as Metrics;
  const host = document.getElementById("at-scale-body");
  if (!host) return;
  const max = 0.35;
  const bar = (v: number, cls: string, text: string) =>
    el(
      "div",
      { class: "bar-row" },
      el("span", { class: "bar-label" }, text),
      el("span", { class: "bar-track" }, el("span", { class: `bar ${cls}`, style: `width:${Math.min(100, (v / max) * 100).toFixed(1)}%` })),
      el("span", { class: "bar-value" }, pct(v)),
    );
  const groups = DATASETS.filter((d) => m.percolationTest[d]).map((d) => {
    const p = m.percolationTest[d];
    const skipped = 1 - p.escalatedShare;
    const lost = 1 - p.attackFlowsEscalated;
    return el(
      "div",
      { class: "scale-group" },
      el("h3", {}, d, el("span", { class: "muted small" }, ` · ${fmtInt(p.modelOnly.flows)} flows`)),
      bar(skipped, "skipped", "Flows skipped (classifier work saved)"),
      bar(lost, "lost", "Attack flows lost (slipped past)"),
      el(
        "p",
        { class: "small" },
        `Attack recall ${pct(p.modelOnly.recall)} → ${pct(p.withPercolation.recall)} if only filtered flows are classified.` +
          (lost >= skipped ? " No better than skipping flows at random." : ""),
      ),
    );
  });
  const cic = m.percolationOriginal["CSE-CIC-IDS2018"];
  host.replaceChildren(
    ...groups,
    el(
      "p",
      { class: "muted small scale-note" },
      "If the filter skipped flows at random, the two bars would be the same length. " +
        (cic ? `With its original 2024 settings the filter lost ${pct(1 - cic.attackFlowsEscalated, 0)} of CIC attack flows. ` : "") +
        `The classifier alone scores F1 ${DATASETS.map((d) => `${pct(m.heldOut[d]?.f1)} (${d})`).join(" and ")}.`,
    ),
  );
}

function renderLimits(m: Metrics): void {
  const weak = Object.entries(m.perAttackRecall)
    .filter(([, v]) => v.recall < 0.5 && v.flows >= 50)
    .map(([k, v]) => `${attackName(k.split("|")[1])} (${pct(v.recall, 0)})`);
  const items = [
    "It reads NetFlow records (connection summaries), not raw packets. A browser can't capture network traffic, so this page replays recorded datasets instead of watching your network.",
    "It was trained and tested on two lab captures (UNSW-NB15 from 2015, CSE-CIC-IDS2018 from 2018). On a different network, with different machines and traffic, expect it to do worse until it is retrained.",
    "Held-out means unseen time windows, not unseen attackers: the same lab machines and tools appear in training. Attack types it has never seen would likely be caught less often.",
    "It only says attack or normal. The attack names on this page come from the dataset labels, not from the model.",
    weak.length
      ? `It misses most of some attack types: ${weak.join(", ")}. Those flows look like normal traffic in these 10 features.`
      : "Some attack types have very few held-out flows, so their recall numbers are noisy.",
    "The percolation filter needs a record of that network's normal traffic, and its gains depend on its settings. Uploaded files are scored by the classifier alone.",
    "It is a research demo. It doesn't block anything, and it hasn't been tested against attackers who try to evade it.",
  ];
  $("limits").replaceChildren(...items.map((t) => el("li", {}, t)));
}

function renderThenNow(m: Metrics): void {
  const cic = m.heldOut["CSE-CIC-IDS2018"];
  const rows: [string, string, string][] = [
    ["Data", "NF-UQ-NIDS-v2 (76M NetFlow records merged from four lab datasets)", "NF-CSE-CIC-IDS2018-v3 and NF-UNSW-NB15-v3, the newer releases of two of those datasets, which add flow timestamps"],
    ["Model", "Random Forest, XGBoost, Extra Trees and Naive Bayes on 10 NetFlow features", "XGBoost on the same 10 features, running in the browser"],
    [
      "Evaluation",
      "Report: 0.98 accuracy, measured on rows that included the training sample",
      `Separate held-out time blocks: ${pct(cic?.accuracy)} accuracy, ${pct(cic?.recall)} attack recall on CSE-CIC-IDS2018`,
    ],
    ["Percolation", "Designed (a detector class in the prototype) but not yet connected to the classifier", "Built, run live next to the classifier, and measured (results above)"],
    ["Interface", "Desktop app with live packet capture (scapy); live packets weren't yet turned into the flow features the model expects", "Web page replaying recorded flows; nothing to install"],
    ["Attack explainer", "Text from the Gemini API", "Dropped: it needs an API key and isn't part of the detection"],
  ];
  $("then-now").replaceChildren(table(["", "2024 project", "This demo"], rows, "data then-now-table"));
}

function renderCredits(shippedFlows: number): void {
  const items: (string | HTMLElement)[][] = [
    [
      el("strong", {}, "Original GuardianGaze team"),
      "Max Gonsalves, Vedant Chawardol, Saville D'silva and Ivan Dsouza, guided by Dr. Vijay Shelake (B.E. Computer Engineering mini project, University of Mumbai, 2024–25).",
    ],
    [
      el("strong", {}, "NetFlow v3 datasets"),
      `NF-CSE-CIC-IDS2018-v3 and NF-UNSW-NB15-v3 by Majed Luay, Siamak Layeghy, Seyedehfaezeh Hosseininoorbin, Mohanad Sarhan, Nour Moustafa and Marius Portmann, University of Queensland. Licence: UQ "Permitted Re-Use with Commercial Use Restriction" (academic use with citation; commercial use needs the authors' agreement). This non-commercial demo ships ${fmtInt(shippedFlows)} held-out flow records, a small sample CSV, and a model trained on the datasets. Cite: Luay et al., Temporal Analysis of NetFlow Datasets for Network Intrusion Detection Systems, arXiv:2503.04404 (2025); Sarhan, Layeghy and Portmann, Towards a Standard Feature Set for Network Intrusion Detection System Datasets, Mobile Networks and Applications (2022), doi:10.1007/s11036-021-01843-0.`,
    ],
    [
      el("strong", {}, "Underlying captures"),
      "CSE-CIC-IDS2018 (Communications Security Establishment and Canadian Institute for Cybersecurity; Sharafaldin, Habibi Lashkari and Ghorbani, ICISSP 2018) and UNSW-NB15 (Moustafa and Slay, MilCIS 2015).",
    ],
    [el("strong", {}, "Software"), "Model trained with XGBoost (Apache-2.0) and scikit-learn (BSD-3-Clause); site built with Vite (MIT) and TypeScript (Apache-2.0). The page loads no third-party scripts. The IP addresses shown are lab testbed hosts and the public servers they contacted, as published in the datasets."],
  ];
  $("credits").replaceChildren(...items.map((r) => el("p", {}, ...r.flatMap((c, i) => (i ? [" ", c] : [c])))));
}
