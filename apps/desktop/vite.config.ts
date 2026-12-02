import { defineConfig } from "vite";

// Tauri serves the dev build on a fixed port and expects no browser auto-open.
export default defineConfig({
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "es2022", outDir: "dist", emptyOutDir: true },
});
