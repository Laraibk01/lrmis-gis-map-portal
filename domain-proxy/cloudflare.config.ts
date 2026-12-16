import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "lrmis-gis-domain-proxy",
    entrypoint,
    compatibilityDate: "2026-12-16",
    domains: ["gis.panixailab.com"],
    workersDev: false,
    observability: {
      enabled: true,
      logs: { enabled: true, headSamplingRate: 1 },
    },
    env: {
      UPSTREAM_ORIGIN: bindings.text("https://lrmis-gis-map-portal.saoud-panizai.workers.dev"),
    },
  },
});
