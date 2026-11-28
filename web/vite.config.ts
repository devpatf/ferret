/// <reference types="vitest/config" />
import { defineConfig, type PluginOption } from "vite";
import react from "@vitejs/plugin-react";
import { mockApi } from "./mock/plugin.ts";

const backend = "http://127.0.0.1:8080";

export default defineConfig(({ mode }) => {
  const mock = mode === "mock";
  const plugins: PluginOption[] = [react()];
  if (mock) plugins.push(mockApi());
  return {
    plugins,
    build: {
      outDir: "../internal/webui/dist/app",
      emptyOutDir: true,
      // Strict CSP (default-src 'self'): never inline assets as data: URIs and never inject inline scripts.
      assetsInlineLimit: 0,
      modulePreload: { polyfill: false },
      sourcemap: false,
      chunkSizeWarningLimit: 900,
    },
    server: {
      port: 5173,
      proxy: mock
        ? undefined
        : {
            "/api": { target: backend, changeOrigin: false, ws: true },
            "/auth": { target: backend, changeOrigin: false },
            "/cli": { target: backend, changeOrigin: false },
          },
    },
    test: {
      environment: "jsdom",
      include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    },
  };
});
