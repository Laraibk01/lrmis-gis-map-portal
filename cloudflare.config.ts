import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "lrmis-gis-map-portal",
    entrypoint,
    compatibilityDate: "2026-12-16",
    compatibilityFlags: ["nodejs_compat"],
    workersDev: true,
    observability: {
      enabled: true,
      logs: { enabled: true, headSamplingRate: 1 },
      traces: { enabled: true, headSamplingRate: 1 },
    },
    assets: {
      notFoundHandling: "none",
      runWorkerFirst: [
        "/",
        "/app",
        "/admin",
        "/account",
        "/login",
        "/setup",
        "/logout",
        "/healthz",
        "/api/*",
        "/_views/*",
      ],
    },
    env: {
      DB: bindings.d1({ id: "5730f42e-c75d-42d9-a4bb-97c060cecaaf", name: "lrmis-gis-db" }),
      BUCKET: bindings.r2({ name: "lrmis-gis-storage" }),
      ASSETS: bindings.assets(),
      SESSION_HOURS: bindings.text("12"),
      TZ: bindings.text("Asia/Karachi"),
      SETUP_CODE: bindings.secret(),
    },
  },
});
