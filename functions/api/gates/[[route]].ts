import { LiveGateManager, type CreateLiveGateInput, type HttpMethod } from '../../packages/engine/src/index.js';

/**
 * Shared edge isolate manager for Cloudflare Pages Functions.
 * For multi-region persistence across isolates, attach a Cloudflare Durable Object
 * namespace; within a single edge POP/isolate this serves live scoped gates directly.
 */
export const edgeGateManager = new LiveGateManager();

function json(status: number, data: unknown): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

export async function onRequest(context: { request: Request }): Promise<Response> {
  const url = new URL(context.request.url);
  const method = context.request.method.toUpperCase() as HttpMethod;
  const path = url.pathname;

  if (path === '/api/gates' && method === 'GET') {
    return json(200, { gates: edgeGateManager.listSnapshots() });
  }
  if (path === '/api/gates' && method === 'POST') {
    try {
      const input = (await context.request.json()) as CreateLiveGateInput;
      return json(201, edgeGateManager.createGate(input));
    } catch (err) {
      return json(400, { error: err instanceof Error ? err.message : 'Invalid gate config' });
    }
  }

  const appMatch = path.match(/^\/api\/gates\/([^/]+)\/approvals\/([^/]+)$/);
  if (appMatch && method === 'POST') {
    const body = (await context.request.json().catch(() => ({}))) as { decision?: 'approve' | 'deny' };
    const ok = edgeGateManager.decideApproval(
      appMatch[1]!,
      appMatch[2]!,
      body.decision === 'approve' ? 'approve' : 'deny',
    );
    if (!ok) return json(404, { error: 'Approval ticket not found' });
    return json(200, { ok: true, gate: edgeGateManager.getSnapshot(appMatch[1]!) });
  }

  const revMatch = path.match(/^\/api\/gates\/([^/]+)\/revoke$/);
  if (revMatch && method === 'POST') {
    const snap = edgeGateManager.revokeGate(revMatch[1]!);
    return snap ? json(200, snap) : json(404, { error: 'Gate not found' });
  }

  const getMatch = path.match(/^\/api\/gates\/([^/]+)$/);
  if (getMatch && method === 'GET') {
    const snap = edgeGateManager.getSnapshot(getMatch[1]!);
    return snap ? json(200, snap) : json(404, { error: 'Gate not found' });
  }

  return json(404, { error: 'Unknown gates route' });
}
