import { defineConfig } from "vite";

// Preact through the compiler's automatic JSX runtime (tsconfig jsxImportSource): no plugin needed.
// Tauri expects a fixed port and no screen clearing, so its own logs stay visible.
export default defineConfig({
  clearScreen: false,
  server: { port: 1440, strictPort: true },
  build: { target: "safari16", outDir: "dist", assetsInlineLimit: 0 },
});
