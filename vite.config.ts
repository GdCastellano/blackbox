import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],

  // Options tailored for Tauri development.
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: {
      // src-tauri is watched by the Tauri CLI, not by Vite.
      ignored: ["**/src-tauri/**"],
    },
  },
  build: {
    // WebView2 is Evergreen Chromium, so modern output is safe.
    target: "es2022",
  },
});
