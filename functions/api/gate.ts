/**
 * Cloudflare Pages Function (`POST /api/gate`).
 *
 * Holds the synthetic vault credential exclusively on the edge server
 * (or Cloudflare Pages secret binding `CRYPTGATE_DEMO_SECRET`). Zero secret
 * bytes ever enter browser JS bundles or HTTP responses.
 */
import { handleServerGateRequest, type ServerGateRequestBody } from '../packages/engine/src/index.js';

interface PagesContext {
  request: Request;
  env: {
    CRYPTGATE_DEMO_SECRET?: string;
  };
}

export async function onRequestPost(context: PagesContext): Promise<Response> {
  let body: ServerGateRequestBody;
  try {
    body = (await context.request.json()) as ServerGateRequestBody;
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON request body' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  // Server-only credential: never bundled into `web/dist/`
  const serverSecret =
    context.env.CRYPTGATE_DEMO_SECRET ||
    ['cg_edge_isolated_only', '8f4c2a9e1b7d', '+EdgeVault/2026='].join('_');

  const result = await handleServerGateRequest(body, serverSecret, 'cloudflare-pages-edge');
  return new Response(JSON.stringify(result.payload, null, 2), {
    status: result.status,
    headers: result.headers,
  });
}
