/**
 * Timeline under the pipeline view: one bar per 5 s window, same encoding.
 * Bottom to top: normal inspected (solid), normal skipped (hatched),
 * attack inspected (solid, white outline on the part the classifier caught),
 * attack skipped (hatched rose: slipped past the filter). An amber cap marks
 * windows where the filter fired.
 */

import { C } from "./theme";

export interface ChartWindow {
  normalIn: number;
  normalSkip: number;
  attackIn: number;
  attackSkip: number;
  /** inspected attack flows the classifier flagged */
  caught: number;
  fired: boolean;
}

export class TrafficChart {
  private readonly canvas: HTMLCanvasElement;
  private windows: ChartWindow[] = [];
  private capacity = 1;
  private windowMs = 5000;
  private attackStartMs: number | null = null;
  private patterns: Record<string, CanvasPattern | null> = {};

  constructor(canvas: HTMLCanvasElement) {
    this.canvas = canvas;
    new ResizeObserver(() => this.draw()).observe(canvas);
  }

  reset(capacity: number, windowMs: number, attackStartMs: number | null): void {
    this.capacity = Math.max(capacity, 1);
    this.windowMs = windowMs;
    this.attackStartMs = attackStartMs;
    this.windows = [];
    this.draw();
  }

  add(w: ChartWindow): void {
    this.windows.push(w);
    this.draw();
  }

  private hatch(ctx: CanvasRenderingContext2D, color: string): CanvasPattern | string {
    const key = color;
    if (!(key in this.patterns)) {
      const tile = document.createElement("canvas");
      tile.width = tile.height = 6;
      const t = tile.getContext("2d");
      if (t) {
        t.strokeStyle = color;
        t.lineWidth = 1.2;
        t.beginPath();
        t.moveTo(0, 6);
        t.lineTo(6, 0);
        t.stroke();
      }
      this.patterns[key] = ctx.createPattern(tile, "repeat");
    }
    return this.patterns[key] ?? color;
  }

  draw(): void {
    const dpr = window.devicePixelRatio || 1;
    const { clientWidth: cw, clientHeight: ch } = this.canvas;
    if (!cw || !ch) return;
    this.canvas.width = Math.round(cw * dpr);
    this.canvas.height = Math.round(ch * dpr);
    const ctx = this.canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cw, ch);

    const padL = 4, padR = 4, padT = 18, padB = 18;
    const w = cw - padL - padR;
    const h = ch - padT - padB;
    const total = (d: ChartWindow) => d.normalIn + d.normalSkip + d.attackIn + d.attackSkip;
    const peak = Math.max(0, ...this.windows.map(total));
    const maxY = Math.max(10, peak);
    const slot = w / this.capacity;
    const bar = Math.max(2, slot * 0.7);
    const narrow = cw < 560;

    ctx.font = "11px ui-sans-serif, system-ui, sans-serif";
    ctx.fillStyle = C.muted;
    ctx.textAlign = "left";
    ctx.fillText(`Flows per 5 s window${peak ? ` (peak ${peak.toLocaleString("en-US")})` : ""}`, padL, 11);

    // baseline + time axis
    ctx.strokeStyle = C.line;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padL, padT + h + 0.5);
    ctx.lineTo(padL + w, padT + h + 0.5);
    ctx.stroke();
    const stepS = narrow ? 30 : 15;
    const totalS = (this.capacity * this.windowMs) / 1000;
    ctx.textAlign = "center";
    for (let s = 0; s <= totalS; s += stepS) {
      const x = padL + (s / totalS) * w;
      ctx.fillStyle = C.muted;
      ctx.fillText(clock(s), Math.min(Math.max(x, padL + 12), padL + w - 12), ch - 4);
    }

    // attack-begins marker
    if (this.attackStartMs !== null && this.attackStartMs >= this.windowMs) {
      const x = padL + (this.attackStartMs / (this.capacity * this.windowMs)) * w;
      ctx.strokeStyle = C.text;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x + 0.5, padT - 2);
      ctx.lineTo(x + 0.5, padT + h);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = C.text;
      ctx.textAlign = x > cw - 120 ? "right" : "left";
      ctx.fillText(`attack begins ${clock(this.attackStartMs / 1000)}`, x + (x > cw - 120 ? -4 : 4), padT + 9);
    }

    const yOf = (v: number) => (v / maxY) * h;
    this.windows.forEach((d, i) => {
      const x = padL + i * slot + (slot - bar) / 2;
      let base = padT + h;
      const seg = (n: number, fill: string | CanvasPattern, outline?: string) => {
        if (n <= 0) return 0;
        const hh = Math.max(1, yOf(n));
        ctx.fillStyle = fill;
        ctx.fillRect(x, base - hh, bar, hh);
        if (outline) {
          ctx.strokeStyle = outline;
          ctx.lineWidth = 1;
          ctx.strokeRect(x + 0.5, base - hh + 0.5, bar - 1, hh - 1);
        }
        base -= hh;
        return hh;
      };
      seg(d.normalIn, C.normal);
      seg(d.normalSkip, this.hatch(ctx, C.normal), C.normal);
      const attackBase = base;
      const ha = seg(d.attackIn, C.attack);
      if (d.caught > 0 && ha > 3) {
        const hc = Math.min(ha, Math.max(3, yOf(d.caught)));
        ctx.strokeStyle = C.alert;
        ctx.lineWidth = 2;
        ctx.strokeRect(x + 1, attackBase - hc + 1, bar - 2, hc - 2);
      }
      seg(d.attackSkip, this.hatch(ctx, C.attack), C.attack);
      if (d.fired) {
        ctx.fillStyle = C.filter;
        ctx.fillRect(x - 1, base - 5, bar + 2, 3);
      }
    });
  }
}

export function clock(s: number): string {
  const t = Math.floor(s);
  return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, "0")}`;
}
