import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// base "./" so the static demo build works from any sub-path (GitHub Pages)
export default defineConfig({
  base: "./",
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
});
