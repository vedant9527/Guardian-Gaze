/** Colour tokens shared by the canvases. Each colour has exactly one meaning (see style.css). */
export const C = {
  bg: "#0b1220",
  surface: "#131f36",
  text: "#e5edf7",
  muted: "#94a3b8",
  brand: "#22d3c5",
  /** normal traffic */
  normal: "#6f8fb8",
  /** attack traffic (dataset label) */
  attack: "#fb7185",
  /** the spike filter fired / the inspected path */
  filter: "#fbbf24",
  /** classifier alert */
  alert: "#ffffff",
  line: "#22324f",
} as const;

export function prefersReducedMotion(): boolean {
  return typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}
