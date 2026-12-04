/**
 * Replays a stream of flows through the Pipeline and renders the pipeline
 * view, live funnel, verdict, timeline and flow log. Used by the demo and by
 * the "inject an attack" card. Playback control (auto-advance etc.) belongs to
 * the caller; the player only plays, pauses and reports when it finishes.
 */

import { attackName, nodeLabel, verdict, type Verdict } from "../lib/labels";
import { TreeEnsemble } from "../lib/model";
import type { PercolationConfig } from "../lib/percolation";
import { Pipeline, type Flow, type Tally, type WindowReport } from "../lib/pipeline";
import { pct } from "../lib/stats";
import { TrafficChart, clock } from "./chart";
import { el, fmtInt } from "./dom";
import { FlowView } from "./flowView";

export interface Stream {
  id: string;
  title: string;
  /** shown while the scenario plays */
  caption: string;
  /** where the flows come from, shown under the caption */
  source: string;
  dataset: string;
  flows: Flow[];
  config: PercolationConfig;
}

export interface PlayerOptions {
  /** dataset milliseconds replayed per real millisecond */
  speed: number;
  reducedMotion: boolean;
  compact?: boolean;
  onFinish?: (v: Verdict) => void;
}

const DOTS_PER_BUSY_WINDOW = 48;
const LOG_ROWS = 30;

export class Player {
  readonly root: HTMLElement;
  /** caller-owned slots */
  readonly controls: HTMLElement;
  readonly chips: HTMLElement;
  readonly actions: HTMLElement;
  private readonly model: TreeEnsemble;
  private readonly opts: PlayerOptions;
  private readonly view: FlowView;
  private readonly chart: TrafficChart;
  private readonly canvas: HTMLCanvasElement;
  private readonly e: Record<string, HTMLElement>;
  private stream: Stream | null = null;
  private pipeline: Pipeline | null = null;
  private cursor = 0;
  private clockMs = 0;
  private durationMs = 0;
  private last = 0;
  private raf = 0;
  private userPaused = false;
  private finished = false;
  private holds = new Set<string>();
  private sampleK = 1;
  private sampleWin = -1;
  private sampleN = 0;
  private sampleA = 0;
  private shownSecond = -1;
  private logCount = 0;

  constructor(container: HTMLElement, model: TreeEnsemble, opts: PlayerOptions) {
    this.model = model;
    this.opts = opts;
    this.canvas = el("canvas", { class: "flow-canvas", role: "img", "aria-label": "Animated view of the traffic pipeline" }) as HTMLCanvasElement;
    const timeline = el("canvas", { class: "timeline", role: "img", "aria-label": "Timeline of flows per 5 second window" }) as HTMLCanvasElement;
    const cell = (label: string, big: HTMLElement, sub: HTMLElement, cls = "") =>
      el("div", { class: `cell ${cls}` }, el("span", { class: "cell-label" }, label), big, sub);
    this.e = {
      title: el(opts.compact ? "h3" : "h2", { class: "p-title" }),
      status: el("span", { class: "status", role: "status" }),
      fired: el("div", { class: "fired", "aria-hidden": "true" }),
      caption: el("p", { class: "v-head" }),
      detail: el("p", { class: "v-detail" }),
      arriving: el("strong"),
      arrivingSub: el("span", { class: "cell-sub" }),
      sent: el("strong"),
      sentSub: el("span", { class: "cell-sub saved" }),
      caught: el("strong"),
      caughtSub: el("span", { class: "cell-sub" }),
      slipped: el("strong"),
      slippedSub: el("span", { class: "cell-sub" }, "attack flows never inspected"),
      k: el("span", { class: "k" }),
      log: el("tbody"),
    };
    this.controls = el("div", { class: "p-controls" });
    this.chips = el("div", { class: "p-chips" });
    this.actions = el("div", { class: "v-actions" });
    this.root = el(
      "div",
      { class: `player${opts.compact ? " compact" : ""}` },
      el("div", { class: "p-head" }, el("div", { class: "p-headline" }, this.e.title, this.e.status), this.controls),
      this.chips,
      el("div", { class: "stage" }, this.canvas, this.e.fired),
      legend(this.e.k),
      el("div", { class: "verdict", "aria-live": "polite" }, this.e.caption, this.e.detail, this.actions),
      el(
        "div",
        { class: "funnel" },
        cell("Arriving", this.e.arriving, this.e.arrivingSub),
        cell("Sent to classifier", this.e.sent, this.e.sentSub),
        cell("Attacks caught", this.e.caught, this.e.caughtSub),
        cell("Slipped past filter", this.e.slipped, this.e.slippedSub, "slip"),
      ),
      timeline,
      el(
        "details",
        { class: "flowlog" },
        el("summary", {}, "Show individual flows"),
        el(
          "div",
          { class: "table-scroll" },
          el("table", { class: "log" }, el("thead", {}, el("tr", {}, ...["time", "flow", "source → destination", "result"].map((h) => el("th", {}, h)))), this.e.log),
        ),
      ),
    );
    container.append(this.root);
    this.view = new FlowView(this.canvas, opts.reducedMotion);
    this.chart = new TrafficChart(timeline);
    document.addEventListener("visibilitychange", () => this.setHold("hidden", document.hidden));
  }

  get isPaused(): boolean {
    return this.userPaused;
  }

  get isFinished(): boolean {
    return this.finished;
  }

  play(stream: Stream): void {
    cancelAnimationFrame(this.raf);
    this.raf = 0;
    this.stream = stream;
    this.pipeline = new Pipeline(this.model, stream.config);
    this.cursor = 0;
    this.clockMs = 0;
    this.finished = false;
    this.userPaused = false;
    this.shownSecond = -1;
    this.logCount = 0;
    this.e.log.replaceChildren();
    const flows = stream.flows;
    const t0 = flows.length ? flows[0].t : 0;
    this.durationMs = flows.length ? flows[flows.length - 1].t : 0;
    const win = stream.config.windowMs;
    // Dot sampling: 1 dot per k flows of each class, k set by the busiest window.
    const perWindow = new Map<number, number>();
    for (const f of flows) {
      const w = Math.floor((f.t - t0) / win);
      perWindow.set(w, (perWindow.get(w) ?? 0) + 1);
    }
    this.sampleK = Math.max(1, Math.ceil(Math.max(0, ...perWindow.values()) / DOTS_PER_BUSY_WINDOW));
    this.sampleWin = -1;
    this.e.k.textContent = this.sampleK > 1 ? `1 dot ≈ ${this.sampleK} flows (counts below are exact)` : "1 dot = 1 flow";
    const firstAttack = flows.find((f) => f.y === 1);
    this.chart.reset(Math.ceil((this.durationMs + 1) / win), win, firstAttack ? firstAttack.t : null);
    this.view.reset();
    this.e.title.textContent = stream.title;
    this.e.caption.textContent = stream.caption;
    this.e.detail.textContent = `Source: ${stream.source}. Replayed at ${this.opts.speed}× speed.`;
    this.e.fired.replaceChildren();
    this.actions.replaceChildren();
    this.root.classList.remove("done");
    this.renderTally();
    this.setStatus();
    this.kick();
  }

  setPaused(paused: boolean): void {
    if (this.finished) return;
    this.userPaused = paused;
    this.setStatus();
    this.kick();
  }

  /** Pause for an outside reason (tab hidden, card off screen, other tab) without touching the user's choice. */
  setHold(reason: string, on: boolean): void {
    if (on) this.holds.add(reason);
    else this.holds.delete(reason);
    this.setStatus();
    this.kick();
  }

  private running(): boolean {
    return !!this.stream && !this.finished && !this.userPaused && this.holds.size === 0;
  }

  private kick(): void {
    if (this.raf || (!this.running() && this.holds.size)) return;
    this.last = performance.now();
    this.raf = requestAnimationFrame(this.loop);
  }

  private loop = (now: number): void => {
    this.raf = 0;
    const dt = Math.min(Math.max(0, now - this.last), 100);
    this.last = now;
    if (this.running()) this.advance(dt, now);
    this.view.draw(now);
    if (this.running() || (this.holds.size === 0 && this.view.busy(now))) this.raf = requestAnimationFrame(this.loop);
  };

  private advance(dt: number, now: number): void {
    const stream = this.stream;
    const pipe = this.pipeline;
    if (!stream || !pipe) return;
    this.clockMs += dt * this.opts.speed;
    const flows = stream.flows;
    const t0 = flows.length ? flows[0].t : 0;
    const win = stream.config.windowMs;
    while (this.cursor < flows.length && flows[this.cursor].t <= this.clockMs) {
      const f = flows[this.cursor++];
      const report = pipe.push(f);
      if (report) this.onWindow(report, now);
      const w = Math.floor((f.t - t0) / win);
      if (w !== this.sampleWin) {
        this.sampleWin = w;
        this.sampleN = this.sampleA = 0;
      }
      const n = f.y === 1 ? this.sampleA++ : this.sampleN++;
      if (n % this.sampleK === 0) this.view.arrive(f, now);
    }
    const sec = Math.floor(Math.min(this.clockMs, this.durationMs) / 1000);
    if (sec !== this.shownSecond) {
      this.shownSecond = sec;
      this.setStatus();
    }
    if (this.cursor >= flows.length) {
      const last = pipe.flush();
      if (last) this.onWindow(last, now);
      this.finish();
    }
  }

  private onWindow(r: WindowReport, now: number): void {
    this.view.release(r, now);
    const c = { normalIn: 0, normalSkip: 0, attackIn: 0, attackSkip: 0, caught: 0, fired: r.fired.length > 0 };
    r.flows.forEach((f, i) => {
      if (f.y === 1) {
        if (r.escalated[i]) {
          c.attackIn++;
          if (r.alerts[i]) c.caught++;
        } else c.attackSkip++;
      } else if (r.escalated[i]) c.normalIn++;
      else c.normalSkip++;
    });
    this.chart.add(c);
    this.renderFired(r.fired);
    this.renderTally();
    this.logWindow(r);
  }

  private renderFired(fired: string[]): void {
    if (!fired.length) {
      this.e.fired.replaceChildren(el("span", { class: "quiet" }, "Nothing spiking: this window is skipped"));
      return;
    }
    const names = [...new Set(fired.map(nodeLabel))];
    this.e.fired.replaceChildren(
      el("span", { class: "fired-lead" }, "Spike in:"),
      ...names.slice(0, 2).map((n) => el("span", { class: "fchip" }, n)),
      ...(names.length > 2 ? [el("span", { class: "fchip more" }, `+${names.length - 2}`)] : []),
    );
  }

  private logWindow(r: WindowReport): void {
    const rows: HTMLElement[] = [];
    for (let i = r.flows.length - 1; i >= 0 && rows.length < 6; i--) {
      const f = r.flows[i];
      const passed = r.escalated[i];
      const alert = passed && r.alerts[i];
      let result: string | null = null;
      if (f.y === 1) result = !passed ? "slipped past filter" : alert ? "caught" : "missed by classifier";
      else if (alert) result = "false alarm";
      if (!result) continue;
      rows.push(
        el(
          "tr",
          {},
          el("td", {}, clock(f.t / 1000)),
          el("td", {}, f.y === 1 ? attackName(f.attack) : "normal"),
          el("td", { class: "mono" }, `${f.src} → ${f.dst}:${f.port}`),
          el("td", {}, result),
        ),
      );
    }
    if (!rows.length) return;
    this.e.log.prepend(...rows);
    this.logCount += rows.length;
    while (this.logCount > LOG_ROWS && this.e.log.lastElementChild) {
      this.e.log.lastElementChild.remove();
      this.logCount--;
    }
  }

  private numbers(t: Tally) {
    return {
      flows: t.flows,
      attacks: t.attacks,
      passed: t.escalated,
      attacksPassed: t.attacksEscalated,
      caught: t.filtered.tp,
      falseAlarms: t.filtered.fp,
      caughtIfAll: t.model.tp,
    };
  }

  private renderTally(): void {
    const t = this.pipeline?.tally;
    if (!t) return;
    const n = this.numbers(t);
    const saved = n.flows - n.passed;
    const slipped = n.attacks - n.attacksPassed;
    this.e.arriving.textContent = `${fmtInt(n.flows)} flows`;
    this.e.arrivingSub.textContent = n.attacks ? `${fmtInt(n.attacks)} are attacks (dataset label)` : "no attack flows yet";
    this.e.sent.textContent = n.flows ? `${fmtInt(n.passed)} (${pct(n.passed / n.flows, 0)})` : "–";
    this.e.sentSub.textContent = n.flows ? `${fmtInt(saved)} calls avoided (${pct(saved / n.flows, 0)})` : "calls avoided appear here";
    this.e.caught.textContent = n.attacks ? `${fmtInt(n.caught)} of ${fmtInt(n.attacks)}` : "–";
    this.e.caughtSub.textContent = `by the classifier · ${fmtInt(n.falseAlarms)} false alarm${n.falseAlarms === 1 ? "" : "s"}`;
    this.e.slipped.textContent = fmtInt(slipped);
    this.e.slipped.parentElement?.classList.toggle("bad", slipped > 0);
    this.view.setCounts({ saved, flagged: n.caught + n.falseAlarms, slipped });
  }

  private finish(): void {
    this.finished = true;
    const t = this.pipeline?.tally;
    if (!t) return;
    const v = verdict(this.numbers(t));
    this.e.caption.textContent = v.headline;
    this.e.detail.textContent = v.detail;
    this.canvas.setAttribute("aria-label", `${v.headline} ${v.detail}`);
    this.root.classList.add("done");
    this.setStatus();
    this.opts.onFinish?.(v);
  }

  private setStatus(): void {
    const s = this.e.status;
    if (!this.stream) return;
    const state = this.finished ? "done" : this.userPaused || this.holds.size ? "paused" : "playing";
    s.dataset.state = state;
    const pos = `${clock(Math.min(this.clockMs, this.durationMs) / 1000)} / ${clock(this.durationMs / 1000)}`;
    s.textContent = state === "done" ? "Finished" : state === "paused" ? `Paused · ${pos}` : `Playing · ${pos}`;
  }
}

function glyph(kind: "normal" | "attack" | "hollow" | "ring" | "fired"): SVGSVGElement {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("glyph");
  const add = (tag: string, attrs: Record<string, string>) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    svg.append(n);
  };
  if (kind === "normal") add("circle", { cx: "8", cy: "8", r: "3.5", class: "g-normal" });
  if (kind === "attack") add("path", { d: "M8 2.5 13.5 8 8 13.5 2.5 8Z", class: "g-attack" });
  if (kind === "hollow") add("path", { d: "M8 3.5 12.5 8 8 12.5 3.5 8Z", class: "g-hollow" });
  if (kind === "ring") {
    add("circle", { cx: "8", cy: "8", r: "2.8", class: "g-normal" });
    add("circle", { cx: "8", cy: "8", r: "6", class: "g-ring" });
  }
  if (kind === "fired") add("rect", { x: "1", y: "6", width: "14", height: "4", rx: "1", class: "g-fired" });
  return svg;
}

function legend(k: HTMLElement): HTMLElement {
  const item = (g: SVGSVGElement, text: string) => el("span", { class: "lg" }, g, text);
  return el(
    "div",
    { class: "legend" },
    item(glyph("normal"), "Normal flow"),
    item(glyph("attack"), "Attack flow (dataset label)"),
    item(glyph("hollow"), "Hollow: skipped, never inspected"),
    item(glyph("ring"), "Ring: classifier alert"),
    item(glyph("fired"), "Filter fired on a spike"),
    k,
  );
}
