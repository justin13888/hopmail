/// <reference types="vitest/config" />
import { defineConfig, loadEnv, type Plugin } from "vite";
import solid from "vite-plugin-solid";

// Same-origin only. Added to the build alone: the dev server injects CSS inline.
const CSP = "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'";
const csp: Plugin = {
  name: "hopmail-csp",
  apply: "build",
  transformIndexHtml: () => [
    {
      tag: "meta",
      attrs: { "http-equiv": "Content-Security-Policy", content: CSP },
      injectTo: "head-prepend",
    },
  ],
};

export default defineConfig(({ mode }) => {
  // `pnpm dev` proxies the API to a local queue; HOPMAIL_API overrides where.
  const api = loadEnv(mode, ".", "HOPMAIL_").HOPMAIL_API ?? "http://127.0.0.1:8080";
  return {
    plugins: [solid(), csp],
    build: {
      // Embedded by the queue crate; committed so crates.io packages carry it.
      outDir: "../crates/hopmail-relay/web-dist",
      emptyOutDir: true,
      target: "es2022",
      sourcemap: false,
      assetsInlineLimit: 0,
    },
    server: {
      proxy: Object.fromEntries(["/api", "/jmap", "/auth", "/.well-known"].map((p) => [p, api])),
    },
    test: { environment: "jsdom" },
  };
});
