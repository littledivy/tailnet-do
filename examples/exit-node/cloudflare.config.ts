import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
  worker: {
    name: "exit-do",
    entrypoint: "src/index.js",
    compatibilityDate: "2026-10-01",
    env: {
      EXIT: bindings.durableObject({ worker: "exit-do", exportName: "ExitNode" }),
    },
    exports: {
      ExitNode: exports.durableObject({ storage: "sqlite" }),
    },
    limits: { cpuMs: 300000 },
    observability: { enabled: true },
  },
});
