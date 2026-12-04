/**
 * The hero visual: a sample of the replayed flows drawn as dots that arrive,
 * wait in the open 5 s window, then go through the spike filter's gate to the
 * classifier (top lane) or past it, uninspected (bottom lane).
 *
 * Encoding (one meaning per channel, see theme.ts):
 *   shape + hue  = truth from the dataset label (circle normal, diamond attack)
 *   solid/hollow = the filter's decision (solid: sent to classifier, hollow: skipped)
 *   white ring   = the classifier raised an alert
 *   amber        = the filter fired / the inspected path
 */

import type { Flow, WindowReport } from "../lib/pipeline";
import { C } from "./theme";

type Bin = "flagged" | "cleared" | "slipped";
type Pt = [number, number];
type Rect = [number, number, number, number]; // x0, y0, x1, y1 as fractions

interface Dot {
  attack: boolean;
  /** null until the window closes and the filter decides */
  passed: boolean | null;
  alert: boolean;
  phase: "arrive" | "wait" | "move" | "rest";
  start: number;
  dur: number;
  /** waypoints in fractions of the canvas; the end point is the bin slot when bin is set */
  pts: Pt[];
  wait: Pt;
  bin: Bin | null;
  /** fade out at the end of the move instead of resting */
  fade: boolean;
  /** last drawn position, in fractions */
  pos: Pt;
  /** progress along the current move (0..1); decisions show once the dot passes the gate / classifier */
  prog: number;
}

interface Fading {
  dot: Dot;
  start: number;
}

interface Layout {
  narrow: boolean;
  gate: number;
  box: [number, number];
  topY: number;
  botY: number;
  arrive: Rect;
  flagged: Rect;
  cleared: Rect;
  slipped: Rect;
  skipEnd: number;
}

const MAX_REST = 40;
const ARRIVE_MS = 600;
const MOVE_MS = 700;
const FADE_MS = 220;
const SLOT_PX = 10;

function layoutFor(narrow: boolean): Layout {
  return {
    narrow,
    gate: narrow ? 0.27 : 0.3,
    box: narrow ? [0.37, 0.6] : [0.42, 0.62],
    topY: 0.34,
    botY: 0.85,
    arrive: [0.02, 0.3, 0.22, 0.74],
    flagged: narrow ? [0.65, 0.16, 0.82, 0.54] : [0.67, 0.16, 0.83, 0.54],
    cleared: narrow ? [0.84, 0.16, 0.995, 0.54] : [0.85, 0.16, 0.995, 0.54],
    slipped: narrow ? [0.65, 0.68, 0.995, 0.98] : [0.67, 0.68, 0.995, 0.98],
    skipEnd: narrow ? 0.6 : 0.63,
  };
}

const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
const easeOut = (t: number) => 1 - Math.pow(1 - t, 3);

export interface ViewCounts {
  saved: number;
  flagged: number;
  slipped: number;
}

export class FlowView {
  private readonly canvas: HTMLCanvasElement;
  private readonly reduced: boolean;
  private pending = new Map<Flow, Dot>();
  private moving: Dot[] = [];
  private bins: Record<Bin, Dot[]> = { flagged: [], cleared: [], slipped: [] };
  private fading: Fading[] = [];
  private gateFlash = -1;
  private boxFlash = -1;
  private counts: ViewCounts = { saved: 0, flagged: 0, slipped: 0 };
  private w = 0;
  private h = 0;
  private L: Layout = layoutFor(false);

  constructor(canvas: HTMLCanvasElement, reducedMotion: boolean) {
    this.canvas = canvas;
    this.reduced = reducedMotion;
    new ResizeObserver(() => this.draw(performance.now())).observe(canvas);
  }

  reset(): void {
    this.pending.clear();
    this.moving = [];
    this.bins = { flagged: [], cleared: [], slipped: [] };
    this.fading = [];
    this.gateFlash = this.boxFlash = -1;
    this.counts = { saved: 0, flagged: 0, slipped: 0 };
  }

  setCounts(c: ViewCounts): void {
    this.counts = c;
  }

  /** A sampled flow enters the open window. */
  arrive(flow: Flow, now: number): void {
    const [x0, y0, x1, y1] = this.L.arrive;
    const wait: Pt = [x0 + 0.015 + Math.random() * (x1 - x0 - 0.03), y0 + 0.05 + Math.random() * (y1 - y0 - 0.1)];
    const startPt: Pt = [0, wait[1]];
    this.pending.set(flow, {
      attack: flow.y === 1,
      passed: null,
      alert: false,
      phase: this.reduced ? "wait" : "arrive",
      start: now,
      dur: this.reduced ? 0 : ARRIVE_MS,
      pts: [startPt, wait],
      wait,
      bin: null,
      fade: false,
      pos: this.reduced ? wait : startPt,
      prog: 0,
    });
  }

  /** The window closed: send each waiting dot on to its fate. */
  release(r: WindowReport, now: number): void {
    if (r.fired.length) this.gateFlash = now;
    if (!this.pending.size) return;
    const index = new Map<Flow, number>();
    r.flows.forEach((f, i) => index.set(f, i));
    const L = this.L;
    let order = 0;
    let anyPassed = false;
    for (const [flow, dot] of this.pending) {
      const i = index.get(flow);
      if (i === undefined) continue;
      this.pending.delete(flow);
      dot.passed = r.escalated[i];
      dot.alert = dot.passed && r.alerts[i];
      const from = dot.pos;
      const lane = dot.passed ? L.topY : L.botY;
      const gatePt: Pt = [L.gate, lane];
      if (dot.passed) {
        anyPassed = true;
        const boxPt: Pt = [(L.box[0] + L.box[1]) / 2, L.topY];
        if (dot.alert || dot.attack) {
          dot.bin = dot.alert ? "flagged" : "cleared";
          this.bins[dot.bin].push(dot);
          dot.pts = [from, gatePt, boxPt, [0, 0]];
        } else {
          const [x0, y0, x1, y1] = L.cleared;
          dot.fade = true;
          dot.pts = [from, gatePt, boxPt, [x0 + Math.random() * (x1 - x0), y0 + 0.1 + Math.random() * (y1 - y0 - 0.2)]];
        }
      } else if (dot.attack) {
        dot.bin = "slipped";
        this.bins.slipped.push(dot);
        dot.pts = [from, gatePt, [0, 0]];
      } else {
        dot.fade = true;
        dot.pts = [from, gatePt, [L.skipEnd, L.botY + (Math.random() - 0.5) * 0.08]];
      }
      dot.phase = "move";
      dot.start = now + (this.reduced ? 0 : Math.min(order++ * 8, 200));
      dot.dur = this.reduced ? 0 : MOVE_MS;
      this.moving.push(dot);
    }
    if (anyPassed) this.boxFlash = now + (this.reduced ? 0 : MOVE_MS * 0.45);
    for (const bin of Object.keys(this.bins) as Bin[]) this.trim(bin, now);
  }

  /** How many dots fit in a bin at the current size (never more than MAX_REST). */
  private capacity(bin: Bin): number {
    if (!this.w || !this.h) return MAX_REST;
    const [x0, y0, x1, y1] = this.L[bin];
    const cols = Math.max(1, Math.floor(((x1 - x0) * this.w - 6) / SLOT_PX));
    const rows = Math.max(1, Math.floor(((y1 - y0) * this.h - 8) / SLOT_PX));
    return Math.min(MAX_REST, cols * rows);
  }

  /** Keep only as many dots as fit in each bin; the oldest fade where they sit. */
  private trim(bin: Bin, now: number): void {
    const list = this.bins[bin];
    const cap = this.capacity(bin);
    while (list.length > cap) {
      const old = list.shift();
      if (!old) break;
      if (old.phase === "rest") this.fading.push({ dot: old, start: now });
      else old.bin = null;
    }
  }

  busy(now: number): boolean {
    return (
      this.moving.length > 0 ||
      this.fading.length > 0 ||
      [...this.pending.values()].some((d) => d.phase === "arrive") ||
      now - this.gateFlash < 300 ||
      (now >= this.boxFlash && now - this.boxFlash < 150)
    );
  }

  draw(now: number): void {
    const dpr = window.devicePixelRatio || 1;
    const cw = this.canvas.clientWidth;
    const ch = this.canvas.clientHeight;
    if (!cw || !ch) return;
    if (this.canvas.width !== Math.round(cw * dpr) || this.canvas.height !== Math.round(ch * dpr)) {
      this.canvas.width = Math.round(cw * dpr);
      this.canvas.height = Math.round(ch * dpr);
    }
    this.w = cw;
    this.h = ch;
    this.L = layoutFor(cw < 560);
    const ctx = this.canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cw, ch);
    this.drawScene(ctx, now);

    // pending (arriving / waiting) dots
    for (const d of this.pending.values()) {
      if (d.phase === "arrive") {
        const t = Math.min(1, (now - d.start) / d.dur);
        d.pos = lerp(d.pts[0], d.wait, easeOut(t));
        if (t >= 1) d.phase = "wait";
      } else d.pos = d.wait;
      this.dot(ctx, d, d.pos, 1);
    }
    // resting dots
    for (const bin of Object.keys(this.bins) as Bin[]) {
      this.bins[bin].forEach((d, i) => {
        if (d.phase === "rest") {
          d.prog = 1;
          d.pos = this.slot(bin, i);
          this.dot(ctx, d, d.pos, 1);
        }
      });
    }
    // moving dots
    const still: Dot[] = [];
    for (const d of this.moving) {
      const t = d.dur ? Math.max(0, Math.min(1, (now - d.start) / d.dur)) : 1;
      const pts = d.pts.slice();
      if (d.bin) pts[pts.length - 1] = this.slot(d.bin, Math.max(0, this.bins[d.bin].indexOf(d)));
      d.pos = along(pts, ease(t), this.w, this.h);
      d.prog = t;
      if (t >= 1) {
        if (d.fade || !d.bin) this.fading.push({ dot: d, start: now });
        else d.phase = "rest";
      } else still.push(d);
      if (t < 1) this.dot(ctx, d, d.pos, 1);
      else if (d.phase === "rest") this.dot(ctx, d, d.pos, 1);
    }
    this.moving = still;
    // fading dots
    this.fading = this.fading.filter((f) => {
      const t = this.reduced ? 1 : (now - f.start) / FADE_MS;
      if (t >= 1) return false;
      this.dot(ctx, f.dot, f.dot.pos, 1 - t);
      return true;
    });
  }

  private slot(bin: Bin, i: number): Pt {
    const [x0, y0, x1, y1] = this.L[bin];
    const wPx = (x1 - x0) * this.w;
    const cols = Math.max(1, Math.floor((wPx - 6) / SLOT_PX));
    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = x0 * this.w + 3 + (col + 0.5) * SLOT_PX;
    const y = y1 * this.h - 4 - (row + 0.5) * SLOT_PX;
    return [x / this.w, Math.max(y0 * this.h + 4, y) / this.h];
  }

  private drawScene(ctx: CanvasRenderingContext2D, now: number): void {
    const { w, h, L } = this;
    const X = (f: number) => f * w;
    const Y = (f: number) => f * h;
    ctx.font = "11px ui-sans-serif, system-ui, sans-serif";
    ctx.textBaseline = "alphabetic";

    // arrival window
    ctx.strokeStyle = C.line;
    ctx.lineWidth = 1.5;
    roundRect(ctx, X(L.arrive[0]), Y(L.arrive[1]), X(L.arrive[2] - L.arrive[0]), Y(L.arrive[3] - L.arrive[1]), 8);
    ctx.stroke();
    label(ctx, L.narrow ? "Open 5 s window" : "Arriving · open 5 s window", X(L.arrive[0]), Y(L.arrive[1]) - 6, C.muted, "left");

    // lanes
    ctx.setLineDash([4, 4]);
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = withAlpha(C.filter, 0.55);
    line(ctx, X(L.gate), Y(L.topY), X(L.flagged[0]) - 4, Y(L.topY));
    ctx.strokeStyle = withAlpha(C.muted, 0.45);
    line(ctx, X(L.gate), Y(L.botY), X(L.slipped[0]) - 4, Y(L.botY));
    ctx.setLineDash([]);

    // classifier box
    const boxOn = now >= this.boxFlash && now - this.boxFlash < 150;
    ctx.fillStyle = C.bg;
    ctx.strokeStyle = boxOn ? C.text : C.muted;
    ctx.lineWidth = boxOn ? 2 : 1.25;
    roundRect(ctx, X(L.box[0]), Y(0.16), X(L.box[1] - L.box[0]), Y(0.36), 8);
    ctx.fill();
    ctx.stroke();
    label(ctx, "Classifier", X((L.box[0] + L.box[1]) / 2), Y(0.16) - 6, C.text, "center");
    label(ctx, L.narrow ? "ML model" : "XGBoost model", X((L.box[0] + L.box[1]) / 2), Y(0.47), C.muted, "center");

    // bins
    const bins: [Bin, string, string][] = [
      ["flagged", L.narrow ? "Flagged" : `Flagged · ${this.counts.flagged.toLocaleString("en-US")}`, C.text],
      ["cleared", L.narrow ? "OK" : "Cleared", C.muted],
      ["slipped", `Slipped past · ${this.counts.slipped.toLocaleString("en-US")}`, C.text],
    ];
    for (const [bin, text, color] of bins) {
      const [x0, y0, x1, y1] = L[bin];
      ctx.strokeStyle = C.line;
      ctx.lineWidth = 1.25;
      roundRect(ctx, X(x0), Y(y0), X(x1 - x0), Y(y1 - y0), 6);
      ctx.stroke();
      label(ctx, text, X(x0) + 2, Y(y0) - 6, color, "left");
    }
    const saved = this.counts.saved.toLocaleString("en-US");
    label(ctx, L.narrow ? `Skipped · ${saved} saved` : `Not inspected · ${saved} classifier calls saved`, X(L.gate) + 8, Y(L.botY) - 8, C.muted, "left");

    // gate
    const flash = now - this.gateFlash < 300;
    ctx.strokeStyle = flash ? C.filter : C.muted;
    ctx.lineWidth = flash ? 4 : 2;
    line(ctx, X(L.gate), Y(0.2), X(L.gate), Y(0.97));
    label(ctx, "Spike filter", X(L.gate), Y(0.2) - 6, flash ? C.filter : C.text, "center");
  }

  private dot(ctx: CanvasRenderingContext2D, d: Dot, p: Pt, alpha: number): void {
    const x = p[0] * this.w;
    const y = p[1] * this.h;
    ctx.globalAlpha = alpha;
    const color = d.attack ? C.attack : C.normal;
    const hollow = d.passed === false && d.prog > 0.3;
    ctx.beginPath();
    if (d.attack) {
      const r = 4.2;
      ctx.moveTo(x, y - r);
      ctx.lineTo(x + r, y);
      ctx.lineTo(x, y + r);
      ctx.lineTo(x - r, y);
      ctx.closePath();
    } else {
      ctx.arc(x, y, 2.6, 0, Math.PI * 2);
    }
    if (hollow) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.4;
      ctx.stroke();
    } else {
      ctx.fillStyle = color;
      ctx.fill();
    }
    if (d.alert && d.prog > 0.6) {
      ctx.beginPath();
      ctx.arc(x, y, d.attack ? 6.6 : 5.4, 0, Math.PI * 2);
      ctx.strokeStyle = C.alert;
      ctx.lineWidth = 1.3;
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
  }
}

function lerp(a: Pt, b: Pt, t: number): Pt {
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t];
}

/** Position at fraction t along a polyline, measured in pixels so speed is even. */
function along(pts: Pt[], t: number, w: number, h: number): Pt {
  const seg: number[] = [];
  let total = 0;
  for (let i = 1; i < pts.length; i++) {
    const d = Math.hypot((pts[i][0] - pts[i - 1][0]) * w, (pts[i][1] - pts[i - 1][1]) * h);
    seg.push(d);
    total += d;
  }
  if (total === 0) return pts[pts.length - 1];
  let target = t * total;
  for (let i = 0; i < seg.length; i++) {
    if (target <= seg[i] || i === seg.length - 1) return lerp(pts[i], pts[i + 1], seg[i] ? Math.min(1, target / seg[i]) : 1);
    target -= seg[i];
  }
  return pts[pts.length - 1];
}

function line(ctx: CanvasRenderingContext2D, x0: number, y0: number, x1: number, y1: number): void {
  ctx.beginPath();
  ctx.moveTo(x0, y0);
  ctx.lineTo(x1, y1);
  ctx.stroke();
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number): void {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function label(ctx: CanvasRenderingContext2D, text: string, x: number, y: number, color: string, align: CanvasTextAlign): void {
  ctx.fillStyle = color;
  ctx.textAlign = align;
  ctx.fillText(text, x, y);
}

function withAlpha(hex: string, a: number): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}
