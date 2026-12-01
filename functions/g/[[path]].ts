import { edgeGateManager } from '../api/gates/[[route]].js';
import type { HttpMethod } from '../../packages/engine/src/index.js';

export async function onRequest(context: { request: Request }): Promise<Response> {
  const url = new URL(context.request.url);
  const match = url.pathname.match(/^\/g\/([^/]+)(\/.*)?$/);
  if (!match) {
    return new Response(JSON.stringify({ error: 'Invalid gate proxy path' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const gateId = match[1]!;
  const rawPathAndQuery = `${match[2] || '/'}${url.search}`;
  const method = context.request.method.toUpperCase() as HttpMethod;
  const headers: Record<string, string> = {};
  context.request.headers.forEach((v, k) => {
    headers[k] = v;
  });
  const body = method === 'GET' || method === 'HEAD' ? undefined : await context.request.text();

  const result = await edgeGateManager.handleProxyCall(gateId, {
    method,
    rawPathAndQuery,
    headers,
    body,
  });

  return new Response(result.body, {
    status: result.status,
    headers: result.headers,
  });
}
