import { defineConfig } from "vitest/config";

// Relative base: the built site works from any subpath (e.g. GitHub Pages at /Guardian-Gaze/).
// BASE_PATH can still force an absolute base if ever needed.
export default defineConfig({
  base: process.env.BASE_PATH ?? "./",
  build: { outDir: "dist", assetsInlineLimit: 0 },
  test: { environment: "node", include: ["tests/**/*.test.ts"] },
});
