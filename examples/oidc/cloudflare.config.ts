import { bindings, defineConfig, exports } from "cf/config";

const clientID = "<CLIENT_ID>";

export default defineConfig({
  worker: {
    name: "tailnet-oidc",
    entrypoint: "src/index.js",
    compatibilityDate: "2026-10-01",
    env: {
      NODE: bindings.durableObject({ worker: "tailnet-oidc", exportName: "OidcNode" }),
      // Signs the tokens that Tailscale trades for an auth key. Tailscale picks
      // the audience and client ID; see README.md. Neither is a secret.
      TS_OIDC: bindings.oidcToken({
        alg: "RS256",
        audience: `api.tailscale.com/${clientID}`,
      }),
      TS_CLIENT_ID: bindings.text(clientID),
      TS_TAGS: bindings.text("tag:cf-worker"),
      TS_HOSTNAME: bindings.text("cf-oidc"),
    },
    exports: {
      OidcNode: exports.durableObject({ storage: "sqlite" }),
    },
    observability: { enabled: true },
  },
});
