import { defineConfig } from "vite";

// The design mockup: one JS chunk and one CSS file, which scripts/inline-mockup.mjs folds into
// mockup/index.html (fonts sit beside it in mockup/fonts/).
export default defineConfig({
  build: {
    target: "safari16",
    outDir: "mockup-dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    rolldownOptions: { input: "mockup.html", output: { codeSplitting: false } },
  },
});
