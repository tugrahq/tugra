import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";
import type { Plugin } from "vite";

// The build goes to the Go package that embeds it. Vite empties the folder, and
// the committed placeholder in it has to survive, so it is written again.
const keepPlaceholder: Plugin = {
  name: "keep-placeholder",
  generateBundle() {
    this.emitFile({ type: "asset", fileName: ".gitkeep", source: "" });
  },
};

export default defineConfig({
  base: "/admin/",
  plugins: [react(), keepPlaceholder],
  build: {
    outDir: "../internal/panel/dist",
    emptyOutDir: true,
    // The policy of the panel allows images and scripts from Tugra only, so
    // nothing may become a data: URL or an inline script.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  server: {
    // npm run dev: the API of a Tugra that runs on this port.
    proxy: { "/api": "http://localhost:8080" },
  },
  // css: the theme test reads the stylesheets as text.
  test: { include: ["src/**/*.test.{ts,tsx}"], css: { include: /.+/ } },
});
