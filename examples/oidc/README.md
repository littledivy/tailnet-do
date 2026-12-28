# Logging in with OIDC

A tailnet device that serves a page on port 80 and has no auth key. The Worker proves who it is with a token signed by Cloudflare, and Tailscale trades that for a single-use auth key.

You need the engine built (`npm run build` in the repository root) and a tailnet you administer.

## 1. Allow the tag

A device that logs in this way must have a tag. Add it to your [tailnet policy file](https://login.tailscale.com/admin/acls/file), next to any `tagOwners` you already have:

```jsonc
"tagOwners": { "tag:cf-worker": ["autogroup:admin"] },
```

If your policy doesn't allow everything, also let your users reach port 80:

```jsonc
"grants": [{ "src": ["autogroup:member"], "dst": ["tag:cf-worker"], "ip": ["tcp:80"] }],
```

## 2. Deploy once to get the Worker's identity

```sh
npm install
npx wrangler deploy
```

The output names the issuer and subject that Tailscale should trust:

```txt
OIDC tokens for this Worker:
  Issuer:  https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>
  Subject: worker:<WORKER_ID>
```

The node can't log in yet, so don't open the Worker's URL until step 4.

## 3. Trust the Worker in Tailscale

In the admin console, under Settings → Trust credentials, add an OpenID Connect credential with a custom issuer. Fill in the issuer and subject from step 2, the write scope for auth keys, and `tag:cf-worker`.

Or use the API, with an [access token](https://login.tailscale.com/admin/settings/keys) in `TS_API_KEY`:

```sh
curl -u "$TS_API_KEY:" https://api.tailscale.com/api/v2/tailnet/-/keys \
  -H "Content-Type: application/json" -d '{
    "keyType": "federated",
    "description": "tailnet-do OIDC example",
    "issuer": "https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>",
    "subject": "worker:<WORKER_ID>",
    "scopes": ["auth_keys"],
    "tags": ["tag:cf-worker"]
  }'
```

Use the exact subject. Tailscale accepts `*` in it, but `worker:<WORKER_ID>*` would also trust every preview of the Worker.

Either way you get a client ID (`id` in the API response) and an audience.

## 4. Deploy again and connect

Put both in `wrangler.jsonc`. They aren't secrets.

```jsonc
"oidc_tokens": [{ "binding": "TS_OIDC", "audience": "<AUDIENCE>", "alg": "RS256" }],
"vars": {
  "TS_CLIENT_ID": "<CLIENT_ID>",
  "TS_TAGS": "tag:cf-worker",
  "TS_HOSTNAME": "cf-oidc"
}
```

```sh
npx wrangler deploy
curl https://tailnet-oidc.<SUBDOMAIN>.workers.dev   # starts the node
```

The first answer may say `NeedsLogin`. Within a few seconds it should be `{"state":"Running"}`, and from a device on your tailnet:

```sh
curl http://cf-oidc
```

## If it stays in `NeedsLogin`

Run `npx wrangler tail` and open the Worker's URL again. `error` in the logged status has Tailscale's reason. For a failed token exchange, check that the issuer, subject, audience and client ID match on both sides. The node retries by itself, waiting up to five minutes between tries, and a new deploy makes it retry within seconds.

## Local development

`wrangler dev` can't sign tokens. Put an ordinary auth key in `.dev.vars`, and it is used instead:

```sh
TS_AUTHKEY=tskey-auth-...
```
