import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The API key never reaches the browser: the frontend only talks to the backend via /api.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": process.env.VITE_API_TARGET || "http://127.0.0.1:8000" } },
});
