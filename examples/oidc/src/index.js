import { TailnetObject } from "../../../src/index.js";

// A tailnet device that logs in as this Worker, with no auth key. TailnetObject
// takes TS_OIDC, TS_CLIENT_ID, TS_TAGS and TS_HOSTNAME from cloudflare.config.ts.
export class OidcNode extends TailnetObject {
  async onTailnet(tailnet) {
    tailnet.serve(80, (request, who) => new Response(`hello ${who?.displayName ?? "stranger"}\n`));
  }
}

export default {
  // Starts the node. This URL is public, so it only reports the state. The rest,
  // such as why a login failed, goes to the log.
  async fetch(request, env) {
    const status = await env.NODE.getByName("main").tailnetStatus();
    console.log(status);
    return Response.json({ state: status.state });
  },
};
