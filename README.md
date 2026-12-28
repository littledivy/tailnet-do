# tailnet-do

Put a Cloudflare Durable Object on your Tailscale tailnet. The object becomes a normal tailnet device with its own `100.x` address. It can serve HTTP or TCP to your other devices, dial into private machines, and act as an exit node or subnet router.

Under the hood this is Tailscale's own userspace client (WireGuard, netstack, DERP) compiled to WebAssembly. The control plane and DERP relays are reached over outbound WebSockets. Traffic that leaves an exit node goes out through `cloudflare:sockets`.

```js
import { TailnetObject } from "tailnet-do";

export class Node extends TailnetObject {
  async onTailnet(tailnet) {
    // Tailnet-only HTTP. `who` says which user and device is calling.
    tailnet.serve(80, (req, who) => new Response(`hi ${who.loginName}`));
  }
}

export default {
  async fetch(req, env) {
    const node = env.NODE.getByName("main");
    // Reach a private machine from a plain Worker, through the DO.
    return node.tailnetFetch("http://homelab:8080/status");
  },
};
```

Set `TS_AUTHKEY` (and optionally `TS_HOSTNAME`, `TS_CONTROL_URL`) as secrets. Without an auth key, the node starts an interactive login and puts the URL in `status().loginURL`.

## Logging in without an auth key

An [OIDC token binding](https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-tokens/) can replace `TS_AUTHKEY` through Tailscale's [workload identity federation](https://tailscale.com/docs/features/workload-identity-federation), so there is no secret to store or rotate. Under `worker.env` in `cloudflare.config.ts`:

```ts
TS_OIDC: bindings.oidcToken({ audience: "<from Tailscale>", alg: "RS256" }),
TS_CLIENT_ID: bindings.text("<from Tailscale>"),
TS_TAGS: bindings.text("tag:cf-worker"),
```

Or in `wrangler.jsonc`, with Wrangler 4.169 or later:

```jsonc
"oidc_tokens": [{ "binding": "TS_OIDC", "audience": "<from Tailscale>", "alg": "RS256" }],
"vars": { "TS_CLIENT_ID": "<from Tailscale>", "TS_TAGS": "tag:cf-worker" }
```

[`examples/oidc`](examples/oidc) is a complete Worker and walks through the setup on both sides.

The node gets a single-use auth key when it has to log in. Restarts reuse the stored identity and don't need one. If Tailscale refuses the token, the reason is in `status().error` and the node keeps retrying.

An auth key wins if both are set. When you call `Tailnet.start` yourself, pass `clientID`, `idToken: env.TS_OIDC` and `tags`.

## API

Inside a Durable Object, `Tailnet.start(ctx, options)` returns a node. `TailnetObject` wraps it for you.

- `connect("host:port")` opens TCP to a tailnet host. It returns a socket shaped like `cloudflare:sockets`, and MagicDNS names work.
- `fetch(url, init)` is HTTP over the tailnet.
- `serve(port, (request, who) => Response)` is an HTTP server on the node's tailnet address.
- `listen(port, (socket, who) => {})` accepts raw TCP.
- `whois("ip:port")`, `status()`, `ready()` and `logout()` do what their names say.

Options: `authKey`, `clientID`, `idToken`, `preauthorized`, `hostname`, `controlURL`, `ephemeral`, `tags`, `exitNode`, `advertiseRoutes`, `dohURL`, `keepAlive`, `statePrefix`, `onLog`.

`TailnetObject` also exposes `tailnetConnect`, `tailnetFetch` and `tailnetStatus` as RPC methods, so Workers without their own node can use the tailnet through a DO stub.

## Limits

- An exit node only forwards TCP, plus DNS answered over DoH. Workers have no UDP sockets, so QUIC falls back to TCP. Outbound port 25 is blocked, and outbound sockets to Cloudflare IP ranges may be blocked.
- A Durable Object lives in one location, so traffic exits from where the object was created. Use `locationHint` to place exit nodes in specific regions.

## Layout and building

- `go/` holds the Go engine: a js/wasm main built against the vendored Tailscale tree.
- `vendor/tailscale` is a git submodule pinned to the tested commit.
- `patches/tailscale/` holds our changes to Tailscale as `git format-patch` files.
- `src/` is the JS library. `src/tailnet.wasm` is a build output.
- `examples/exit-node/` is an exit node that also serves a page on the tailnet.
- `examples/oidc/` serves a page on the tailnet and logs in without an auth key.

```sh
git submodule update --init --depth 1
npm run build                      # apply patches, then build src/tailnet.wasm
cd examples/exit-node && npm install && npm run dev
```

The examples use [`cf`](https://developers.cloudflare.com/cf/), the Cloudflare CLI, with Wrangler as its bundler. It needs Node.js 22.19 or later. The library itself works with `cf` and Wrangler projects alike.

To change Tailscale, commit on top of the existing patches and regenerate them:

```sh
git submodule update --force vendor/tailscale
git -C vendor/tailscale am "$PWD"/patches/tailscale/*.patch
# edit and commit in vendor/tailscale; ./scripts/build-wasm.sh builds it as it is
./scripts/update-patches.sh
```

To move to a newer Tailscale, run `./scripts/bump-tailscale.sh`. It takes a release tag, or picks the latest stable release, and updates the patches, `go/go.mod` and `go/tags.txt` to match.
