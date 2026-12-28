import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { authKeyMinter } from "../src/federation.js";

const realFetch = globalThis.fetch;
afterEach(() => (globalThis.fetch = realFetch));

const options = { clientID: "client-1", idToken: { getToken: async () => "the.jwt" }, tags: ["tag:do"] };

// Answers each fetch with the next response and records the requests.
function stubFetch(...responses) {
  const requests = [];
  globalThis.fetch = async (url, init) => {
    requests.push({ url, ...init });
    return responses.shift();
  };
  return requests;
}

test("trades an OIDC token for a single-use auth key", async () => {
  const requests = stubFetch(Response.json({ access_token: "at" }), Response.json({ key: "tskey-auth-1" }));
  assert.equal(await authKeyMinter({ ...options, preauthorized: true })(), "tskey-auth-1");

  const [exchange, create] = requests;
  assert.equal(exchange.url, "https://api.tailscale.com/api/v2/oauth/token-exchange");
  assert.equal(exchange.body.toString(), "client_id=client-1&jwt=the.jwt");
  assert.equal(create.url, "https://api.tailscale.com/api/v2/tailnet/-/keys");
  assert.equal(create.headers.authorization, "Bearer at");
  assert.deepEqual(JSON.parse(create.body).capabilities.devices.create, {
    reusable: false,
    ephemeral: false,
    preauthorized: true,
    tags: ["tag:do"],
  });
  for (const r of requests) assert.equal(r.redirect, "manual");
});

test("uses the control server's API when controlURL is set", async () => {
  const requests = stubFetch(Response.json({ access_token: "at" }), Response.json({ key: "k" }));
  await authKeyMinter({ ...options, controlURL: "https://control.example/" })();
  assert.equal(requests[0].url, "https://control.example/api/v2/oauth/token-exchange");
});

test("reports why Tailscale refused, without the token", async () => {
  stubFetch(new Response("subject does not match", { status: 403 }));
  await assert.rejects(authKeyMinter(options)(), (e) => {
    assert.match(e.message, /token exchange failed: HTTP 403 subject does not match/);
    assert.doesNotMatch(e.message, /the\.jwt/);
    return true;
  });
});

test("checks the options up front", () => {
  assert.equal(authKeyMinter({ tags: ["tag:do"] }), null);
  assert.throws(() => authKeyMinter({ ...options, idToken: undefined }), /idToken/);
  assert.throws(() => authKeyMinter({ ...options, clientID: undefined }), /clientID/);
  assert.throws(() => authKeyMinter({ ...options, tags: [] }), /tag/);
});
