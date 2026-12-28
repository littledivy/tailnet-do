// Tailscale workload identity federation: trade an OIDC token, such as one
// from a Cloudflare `oidc_tokens` binding, for a single-use auth key.

const TAILSCALE_API = "https://api.tailscale.com";

/**
 * Returns a function that mints an auth key from the clientID, idToken, tags,
 * ephemeral, preauthorized and controlURL options, or null if the options
 * don't ask for federation.
 */
export function authKeyMinter({ clientID, idToken, tags, ephemeral, preauthorized, controlURL }) {
  if (!clientID && !idToken) {
    return null;
  }
  if (!clientID) {
    throw new Error("tailnet: idToken needs clientID, the Tailscale federated identity's client ID");
  }
  if (!idToken) {
    throw new Error("tailnet: clientID needs idToken, an oidc_tokens binding (or authKey instead)");
  }
  if (!tags?.length) {
    throw new Error("tailnet: logging in with clientID needs at least one tag in tags");
  }
  const base = (controlURL || TAILSCALE_API).replace(/\/+$/, "");
  return async () => {
    // Each token lives five minutes, so get a new one for every attempt.
    const jwt = await idToken.getToken();
    const { access_token } = await post("token exchange", `${base}/api/v2/oauth/token-exchange`, {
      body: new URLSearchParams({
        client_id: clientID, jwt
      }),
    });
    if (!access_token) {
      throw new Error("Tailscale token exchange returned no access token");
    }
    const { key } = await post("auth key creation", `${base}/api/v2/tailnet/-/keys`, {
      headers: {
        authorization: `Bearer ${access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        capabilities: {
          devices: {
            create: {
              reusable: false,
              ephemeral: !!ephemeral,
              preauthorized: !!preauthorized,
              tags
            },
          },
        },
      }),
    });
    if (!key) {
      throw new Error("Tailscale auth key creation returned no key");
    }
    return key;
  };
}

async function post(what, url, init) {
  // Never follow a redirect: it would carry the credentials to another host.
  const res = await fetch(url, {
    method: "POST",
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
    ...init,
  });
  if (!res.ok) {
    const detail = (await res.text()).trim().slice(0, 200);
    throw new Error(`Tailscale ${what} failed: HTTP ${res.status} ${detail}`);
  }
  return res.json();
}
