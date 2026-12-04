import "./style.css";
import { $, el, fmtInt } from "./app/dom";
import { Player, type Stream } from "./app/player";
import { renderAtScale, renderResults } from "./app/results";
import { prefersReducedMotion } from "./app/theme";
import { CsvFormatError, parseFlowsCsv } from "./lib/csv";
import { attackName } from "./lib/labels";
import { TreeEnsemble, type ModelJSON } from "./lib/model";
import type { Baseline, PercolationConfig } from "./lib/percolation";
import { decodeFlows, injectFlows, type Flow, type ScenarioData } from "./lib/pipeline";
import { addOutcome, emptyConfusion, pct, summarize } from "./lib/stats";

interface ScenarioJSON extends ScenarioData {
  id: string;
  dataset: string;
  title: string;
  blurb: string;
}

interface ScenariosFile {
  features: string[];
  percolation: Omit<PercolationConfig, "baseline">;
  baselines: Record<string, Baseline>;
  scenarios: ScenarioJSON[];
  background: ScenarioData & { dataset: string };
  ips: string[];
  attacks: string[];
}

interface Clip extends Stream {
  attackFlows: Flow[];
}

const BASE = import.meta.env.BASE_URL;
/** dataset ms per real ms: one 5 s window plays in one second */
const SPEED = 5;
const ADVANCE_MS = 6000;
const INJECT_AT_MS = 30_000;
const DEMO_ORDER = ["opener", "unsw-mixed", "dos-hulk", "ddos-loic", "dos-slowloris", "ftp-brute", "bot", "infiltration"];

async function getJSON<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return (await res.json()) as T;
}

function button(text: string, cls = "button ghost"): HTMLButtonElement {
  return el("button", { class: cls, type: "button" }, text) as HTMLButtonElement;
}

/** Tabs with the ARIA keyboard pattern (arrows, Home, End, roving tabindex). */
function setupTabs(onChange: (tab: "demo" | "try") => void): void {
  const keys = ["demo", "try"] as const;
  const tabs = { demo: $("tab-demo"), try: $("tab-try") };
  const panels = { demo: $("panel-demo"), try: $("panel-try") };
  let current: "demo" | "try" = "demo";
  const select = (key: "demo" | "try", focus = false) => {
    for (const k of keys) {
      tabs[k].setAttribute("aria-selected", String(k === key));
      tabs[k].tabIndex = k === key ? 0 : -1;
      panels[k].hidden = k !== key;
    }
    if (focus) tabs[key].focus();
    if (key !== current) {
      current = key;
      onChange(key);
    }
  };
  keys.forEach((key, i) => {
    tabs[key].addEventListener("click", () => select(key));
    tabs[key].addEventListener("keydown", (ev) => {
      const k = (ev as KeyboardEvent).key;
      const next = k === "ArrowRight" ? i + 1 : k === "ArrowLeft" ? i - 1 : k === "Home" ? 0 : k === "End" ? keys.length - 1 : null;
      if (next === null) return;
      ev.preventDefault();
      select(keys[(next + keys.length) % keys.length], true);
    });
  });
  select("demo");
}

function buildStreams(data: ScenariosFile) {
  const config = (ds: string): PercolationConfig => ({ ...data.percolation, baseline: data.baselines[ds] ?? {} });
  const decode = (sc: ScenarioData) => decodeFlows(sc, data.features.length, data.ips, data.attacks);
  const background = decode(data.background);
  const clips: Clip[] = data.scenarios.map((sc) => {
    const flows = decode(sc);
    return {
      id: sc.id,
      title: sc.title,
      caption: sc.blurb,
      source: `${sc.dataset}, held-out time window`,
      dataset: sc.dataset,
      config: config(sc.dataset),
      flows,
      attackFlows: flows.filter((f) => f.y === 1),
    };
  });
  /** Title for use mid-sentence: drop "Hard case: ", lowercase a leading ordinary word, keep acronyms and names. */
  const mid = (t: string) => {
    const u = t.replace(/^Hard case: /, "");
    return /^[A-Z][a-z]/.test(u) && !u.startsWith("Slowloris") ? u[0].toLowerCase() + u.slice(1) : u;
  };
  const injected = (title: string, attack: Flow[], cropMs: number): Stream => ({
    id: `inject-${title}`,
    title: attack.length ? `Normal traffic, then ${mid(title)}` : "Normal traffic only (control)",
    caption: attack.length
      ? `Quiet normal traffic, then ${mid(title)} starts at 0:30. Watch the filter fire.`
      : "No attack at all: the filter should skip most traffic, and anything flagged is a false alarm.",
    source: attack.length
      ? `${data.background.dataset}: held-out normal traffic with held-out ${title} flows mixed in from 0:30`
      : `${data.background.dataset}: held-out normal traffic`,
    dataset: data.background.dataset,
    config: config(data.background.dataset),
    flows: injectFlows(background, attack, INJECT_AT_MS, cropMs - INJECT_AT_MS).filter((f) => f.t < cropMs),
  });
  const ssh = clips.find((c) => c.id === "ssh-brute");
  const opener = ssh ? { ...injected("SSH password guessing", ssh.attackFlows, 60_000), id: "opener" } : null;
  const byId = new Map<string, Stream>(clips.map((c) => [c.id, c]));
  if (opener) byId.set("opener", opener);
  const demo = [...DEMO_ORDER.map((id) => byId.get(id)), ...clips.filter((c) => !DEMO_ORDER.includes(c.id) && c.id !== "ssh-brute")].filter(
    (s): s is Stream => !!s,
  );
  return { clips, demo, background, injected };
}

function setupDemo(model: TreeEnsemble, streams: Stream[], reduced: boolean) {
  const host = $("demo-player");
  let index = 0;
  let auto = !reduced;
  let timer = 0;
  const player = new Player(host, model, { speed: SPEED, reducedMotion: reduced, onFinish: () => finished() });
  const counter = el("span", { class: "counter" });
  const pauseBtn = button("Pause", "button ghost small");
  const nextBtn = button("Next →", "button ghost small");
  const playAll = button("Play all", "button ghost small");
  nextBtn.setAttribute("aria-label", "Next scenario");
  player.controls.append(counter, pauseBtn, nextBtn, playAll);
  const list = el("ul", { class: "chips", "aria-label": "Scenarios" });
  const chips = streams.map((s, i) => {
    const b = button(s.title, "chip");
    b.addEventListener("click", () => {
      auto = false;
      start(i);
    });
    list.append(el("li", {}, b));
    return b;
  });
  player.chips.append(list);

  const sync = () => {
    playAll.hidden = auto;
    pauseBtn.textContent = player.isPaused ? "Resume" : "Pause";
    pauseBtn.setAttribute("aria-pressed", String(player.isPaused));
  };
  const start = (i: number) => {
    window.clearTimeout(timer);
    index = (i + streams.length) % streams.length;
    chips.forEach((c, k) => c.setAttribute("aria-pressed", String(k === index)));
    counter.textContent = `${index + 1} of ${streams.length}`;
    player.play(streams[index]);
    sync();
  };
  const resultsLink = () => el("a", { class: "button ghost small", href: "#results" }, "Results & limits");
  const stay = () => {
    auto = false;
    window.clearTimeout(timer);
    if (player.isFinished) finished();
    sync();
  };
  function finished() {
    window.clearTimeout(timer);
    chips[index].classList.add("seen");
    if (auto) {
      const stayBtn = button("Stay here", "button ghost small");
      stayBtn.addEventListener("click", stay);
      player.actions.replaceChildren(
        el("div", { class: "countdown" }, el("span", { class: "countdown-bar", style: `animation-duration:${ADVANCE_MS}ms` })),
        el("span", { class: "muted small" }, "Next scenario in 6 s"),
        stayBtn,
        resultsLink(),
      );
      timer = window.setTimeout(() => start(index + 1), ADVANCE_MS);
    } else {
      const next = button("Next scenario →", "button small");
      next.addEventListener("click", () => start(index + 1));
      player.actions.replaceChildren(next, resultsLink());
    }
  }
  pauseBtn.addEventListener("click", () => {
    if (player.isFinished) return stay();
    auto = false;
    player.setPaused(!player.isPaused);
    sync();
  });
  nextBtn.addEventListener("click", () => start(index + 1));
  playAll.addEventListener("click", () => {
    auto = true;
    if (player.isFinished) start(index + 1);
    else player.setPaused(false);
    sync();
  });
  new IntersectionObserver((entries) => player.setHold("offscreen", !entries[0].isIntersecting), { threshold: 0.15 }).observe(player.root);
  start(0);
  return { hold: (on: boolean) => player.setHold("tab", on) };
}

function setupInject(model: TreeEnsemble, clips: Clip[], dataset: string, injected: ReturnType<typeof buildStreams>["injected"], reduced: boolean) {
  const player = new Player($("inject-player"), model, { speed: SPEED, reducedMotion: reduced, compact: true });
  player.root.hidden = true;
  const list = el("ul", { class: "chips", "aria-label": "Attack to inject" });
  const options: [string, Flow[]][] = [["No attack (control)", []], ...clips.filter((c) => c.dataset === dataset).map((c): [string, Flow[]] => [c.title, c.attackFlows])];
  const buttons = options.map(([title, flows]) => {
    const b = button(title, "chip");
    b.addEventListener("click", () => {
      buttons.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      player.root.hidden = false;
      player.play(injected(title, flows, 90_000));
    });
    list.append(el("li", {}, b));
    return b;
  });
  $("inject-buttons").append(list);
  return { hold: (on: boolean) => player.setHold("tab", on) };
}

function setupFlowScorer(model: TreeEnsemble, clips: Clip[], background: Flow[]): void {
  const select = $("flow-preset") as HTMLSelectElement;
  const fields = $("flow-fields");
  const result = $("flow-result");
  const presets: { label: string; flow: Flow }[] = [];
  const normal = background.filter((f) => f.y === 0);
  [0.1, 0.5, 0.9].forEach((q, i) => {
    const f = normal[Math.floor(q * normal.length)];
    if (f) presets.push({ label: `Normal flow #${i + 1}`, flow: f });
  });
  for (const c of clips) {
    const caught = c.attackFlows.find((f) => model.isAttack(f.x));
    const missed = c.attackFlows.find((f) => !model.isAttack(f.x));
    if (caught) presets.push({ label: `${c.title}: attack flow`, flow: caught });
    if (missed) presets.push({ label: `${c.title}: attack flow the model misses`, flow: missed });
  }
  presets.forEach((p, i) => select.append(el("option", { value: String(i) }, p.label)));

  const inputs = model.features.map((name) => {
    const input = el("input", { type: "number", step: "any", inputmode: "decimal", id: `f-${name}` }) as HTMLInputElement;
    fields.append(el("label", { class: "field", for: `f-${name}` }, el("span", { class: "mono small" }, name), input));
    input.addEventListener("input", score);
    return input;
  });
  function load(i: number) {
    presets[i]?.flow.x.forEach((v, k) => (inputs[k].value = String(v)));
    score();
  }
  function score() {
    const x = inputs.map((inp) => (inp.value.trim() === "" ? NaN : Number(inp.value)));
    if (x.some((v) => !Number.isFinite(v))) {
      result.replaceChildren(el("p", { class: "muted" }, "Every feature needs a number."));
      return;
    }
    const p = model.predictProba(x);
    const attack = p >= model.threshold;
    const truth = presets[Number(select.value)];
    const edited = !truth || truth.flow.x.some((v, k) => v !== x[k]);
    result.replaceChildren(
      el("div", { class: "meter" }, el("div", { class: `meter-fill ${attack ? "attack" : "normal"}`, style: `width:${(p * 100).toFixed(1)}%` })),
      el("p", {}, el("strong", {}, attack ? "Attack" : "Normal"), ` · attack probability ${p.toFixed(3)} (threshold ${model.threshold})`),
      el("p", { class: "muted small" }, edited ? "Edited flow: no ground truth." : `Dataset label: ${truth.flow.y ? attackName(truth.flow.attack) : "normal"}.`),
    );
  }
  select.addEventListener("change", () => load(Number(select.value)));
  load(0);
}

function setupUpload(model: TreeEnsemble): void {
  $("needed-cols").textContent = model.features.join(", ");
  ($("sample-link") as HTMLAnchorElement).href = `${BASE}data/sample-flows.csv`;
  const out = $("csv-result");
  const fail = (msg: string) => out.replaceChildren(el("p", { class: "error" }, `Error: ${msg}`));
  const run = (text: string, name: string) => {
    try {
      const parsed = parseFlowsCsv(text, model.features);
      const conf = emptyConfusion();
      const perAttack = new Map<string, { n: number; caught: number }>();
      let alerts = 0;
      parsed.rows.forEach((x, i) => {
        const hit = model.isAttack(x);
        if (hit) alerts++;
        if (parsed.labels) addOutcome(conf, parsed.labels[i] === 1, hit);
        if (parsed.labels?.[i] === 1 && parsed.attacks) {
          const a = parsed.attacks[i] || "attack";
          const e = perAttack.get(a) ?? { n: 0, caught: 0 };
          e.n++;
          if (hit) e.caught++;
          perAttack.set(a, e);
        }
      });
      const s = summarize(conf);
      const lines: (HTMLElement | null)[] = [
        el("p", {}, el("strong", {}, name), ` · ${fmtInt(parsed.rows.length)} flows scored, ${fmtInt(alerts)} flagged as attacks.`),
        parsed.skipped ? el("p", { class: "muted small" }, `${fmtInt(parsed.skipped)} rows skipped (blank or non-numeric values, or over the 50,000-row limit).`) : null,
      ];
      if (parsed.labels) {
        lines.push(el("p", {}, `Against the file's labels: accuracy ${pct(s.accuracy)}, attack recall ${pct(s.recall)}, precision ${pct(s.precision)}, false alarms ${pct(s.falsePositiveRate, 2)} of normal flows.`));
      }
      if (perAttack.size) {
        lines.push(
          el(
            "div",
            { class: "table-scroll" },
            el(
              "table",
              { class: "mini" },
              el("thead", {}, el("tr", {}, el("th", {}, "attack"), el("th", {}, "flows"), el("th", {}, "caught"))),
              el("tbody", {}, ...[...perAttack].sort((a, b) => b[1].n - a[1].n).map(([a, e]) => el("tr", {}, el("td", {}, attackName(a)), el("td", {}, fmtInt(e.n)), el("td", {}, pct(e.caught / e.n))))),
            ),
          ),
        );
      }
      lines.push(el("p", { class: "muted small" }, "Uploads are scored by the classifier alone. The spike filter needs a record of that network's normal traffic, which an arbitrary file doesn't come with."));
      out.replaceChildren(...lines.filter((n): n is HTMLElement => n !== null));
    } catch (e) {
      fail(e instanceof CsvFormatError ? e.message : `could not read the file (${String(e)})`);
    }
  };
  ($("csv-input") as HTMLInputElement).addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    if (file.size > 50 * 1024 * 1024) return fail("that file is over 50 MB; please upload a smaller slice.");
    try {
      run(await file.text(), file.name);
    } catch (e) {
      fail(`could not read the file (${String(e)})`);
    }
  });
  $("sample-run").addEventListener("click", async () => {
    try {
      const res = await fetch(`${BASE}data/sample-flows.csv`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      run(await res.text(), "sample-flows.csv");
    } catch (e) {
      fail(`could not load the sample (${String(e)})`);
    }
  });
}

async function main(): Promise<void> {
  const loading = el("p", { class: "muted loading", role: "status" }, "Loading the model and held-out traffic…");
  $("demo-player").append(loading);
  let data: ScenariosFile;
  let model: TreeEnsemble;
  try {
    const [modelJson, scenarios] = await Promise.all([getJSON<ModelJSON>("data/model.json"), getJSON<ScenariosFile>("data/scenarios.json")]);
    model = new TreeEnsemble(modelJson);
    data = scenarios;
  } catch (e) {
    loading.textContent = `Error: could not load the demo data (${String(e)}). Try reloading the page.`;
    loading.classList.add("error");
    return;
  }
  const reduced = prefersReducedMotion();
  const { clips, demo, background, injected } = buildStreams(data);
  loading.remove();
  const demoCtl = setupDemo(model, demo, reduced);
  let tryCtl: { hold: (on: boolean) => void } | null = null;
  setupTabs((tab) => {
    demoCtl.hold(tab === "try");
    if (tab === "try" && !tryCtl) {
      tryCtl = setupInject(model, clips, data.background.dataset, injected, reduced);
      setupFlowScorer(model, clips, background);
      setupUpload(model);
    }
    tryCtl?.hold(tab === "demo");
  });
  try {
    const metrics = await getJSON<Record<string, unknown>>("data/metrics.json");
    renderAtScale(metrics);
    renderResults(metrics, data.scenarios.reduce((n, sc) => n + sc.t.length, data.background.t.length));
  } catch (e) {
    $("results-body").replaceChildren(el("p", { class: "error" }, `Error: could not show the measured results (${String(e)}).`));
  }
}

void main();
