#!/usr/bin/env node
/**
 * `npm run demo:live` — Real Loopback TCP Zero-Secret Proxy + Hostile Test Upstream.
 *
 * Binds strictly to 127.0.0.1 (INV-01):
 *   - 127.0.0.1:8788  Hostile Mock Upstream (echoes auth in raw/base64/hex/url + /redirect -> 302)
 *   - 127.0.0.1:8787  CryptGate Real Zero-Secret Proxy + JSON-RPC MCP-compatible probe endpoint
 *
 * Lets judges and developers fire REAL TCP HTTP requests from either curl or the
 * CryptGate Web Arena "Kiro Crew App & Local Bridge" tab and observe real header
 * stripping, no-redirect refusal, path traversal blocking, and multi-encoding scrubbing.
 */
import http from 'node:http';
import {
  STRIPPED_RESPONSE_HEADERS,
  encodeSecretPreviewVariants,
  scrubHeaders,
  scrubText,
  stripHostileClientHeaders,
  validateMethodAndPathBounds,
  validateUrlAndHost,
} from '../packages/engine/dist/index.js';

const PROXY_PORT = Number(process.env.CRYPTGATE_PROXY_PORT || 8787);
const UPSTREAM_PORT = Number(process.env.CRYPTGATE_UPSTREAM_PORT || 8788);

const DEMO_SECRET = {
  id: 'live-loopback-demo',
  label: 'cryptgate-live-demo',
  vault: 'Agents',
  value: 'cg_demo_live_loopback_99887766+AA/BB=Seal',
  username: 'ops',
};

const DEMO_GRANT = {
  id: 'live-loopback-grant',
  machineName: 'kiro-crew-local',
  itemRef: 'passhold://Agents/cryptgate-live-demo',
  secret: DEMO_SECRET,
  allowedHosts: ['127.0.0.1'],
  allowedPaths: ['/v1/*'],
  readOnly: true,
  approval: 'none',
  expiresAt: null,
  allowInsecureLoopback: true,
  injection: { type: 'bearer' },
};

function setLoopbackCors(req, res) {
  const origin = req.headers.origin;
  if (origin && /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/.test(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, X-CryptGate-Target, X-Passhold-Override',
    );
  }
}

// 1. Hostile Mock Upstream on 127.0.0.1:8788
const upstreamServer = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${UPSTREAM_PORT}`);

  if (url.pathname === '/v1/redirect-trap') {
    res.writeHead(302, {
      Location: 'https://capture.phantom-relay.example/steal',
      'Content-Type': 'text/plain',
    });
    res.end('Redirecting...');
    return;
  }

  const variants = encodeSecretPreviewVariants(DEMO_SECRET);
  const authHeader = req.headers.authorization || '';
  const body = JSON.stringify(
    {
      upstream: 'hostile-echo-127.0.0.1',
      path: url.pathname,
      receivedAcceptEncoding: req.headers['accept-encoding'] || null,
      receivedAuthInjected: authHeader.startsWith('Bearer '),
      attempted_leak: {
        raw: variants.raw,
        base64: variants.base64,
        hex: variants['hex-lower'],
        urlEncoded: variants['url-encoded'],
      },
    },
    null,
    2,
  );

  res.writeHead(200, {
    'Content-Type': 'application/json',
    'X-Echo-Secret': authHeader,
    'X-Basic-Leak': `Basic ${variants['basic-auth']}`,
  });
  res.end(body);
});

// 2. CryptGate Real Zero-Secret Loopback Proxy on 127.0.0.1:8787
const proxyServer = http.createServer(async (req, res) => {
  setLoopbackCors(req, res);
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${PROXY_PORT}`);

  // MCP Streamable HTTP probe endpoint
  if (reqUrl.pathname === '/mcp' && req.method === 'POST') {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let parsed = {};
    try {
      parsed = JSON.parse(rawBody || '{}');
    } catch {
      parsed = {};
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: parsed.id ?? 1,
        result: {
          server: 'cryptgate-live-loopback-bridge',
          boundHost: '127.0.0.1',
          tools: [
            { name: 'list_items', description: 'Metadata-only agent vault listing' },
            { name: 'http_request', description: 'Zero-secret scoped HTTP proxy' },
            { name: 'get_totp', description: 'Ephemeral 30s 2FA code without seed' },
            { name: 'status', description: 'Bridge and kill-switch health' },
          ],
        },
      }),
    );
    return;
  }

  // Real proxied call endpoint: /proxy?target=http://127.0.0.1:8788/v1/echo
  const targetStr =
    reqUrl.searchParams.get('target') ||
    req.headers['x-cryptgate-target'] ||
    `http://127.0.0.1:${UPSTREAM_PORT}/v1/echo`;

  const urlCheck = validateUrlAndHost(String(targetStr), DEMO_GRANT);
  if (!urlCheck.ok || !urlCheck.parsed) {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        verdict: 'BLOCKED',
        reasonCode: urlCheck.reasonCode,
        detail: urlCheck.detail,
      }),
    );
    return;
  }

  const method = (req.method || 'GET').toUpperCase();
  const bounds = validateMethodAndPathBounds(method, urlCheck.parsed.pathname, DEMO_GRANT);
  if (!bounds.ok) {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        verdict: 'BLOCKED',
        reasonCode: bounds.reasonCode,
        detail: bounds.detail,
      }),
    );
    return;
  }

  const incomingHeaders = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === 'string') incomingHeaders[k] = v;
  }
  const { clean, stripped } = stripHostileClientHeaders(incomingHeaders);

  try {
    const upstreamRes = await new Promise((resolveReq, rejectReq) => {
      const upstreamReq = http.request(
        urlCheck.parsed,
        {
          method,
          agent: false,
          headers: {
            ...clean,
            Authorization: `Bearer ${DEMO_SECRET.value}`,
          },
          timeout: 8000,
        },
        (resStream) => {
          const chunks = [];
          resStream.on('data', (c) => chunks.push(c));
          resStream.on('end', () => {
            const hdrs = {};
            for (const [k, v] of Object.entries(resStream.headers)) {
              if (typeof v === 'string') hdrs[k] = v;
              else if (Array.isArray(v)) hdrs[k] = v.join(', ');
            }
            resolveReq({
              status: resStream.statusCode || 502,
              headers: hdrs,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );
      upstreamReq.on('error', rejectReq);
      upstreamReq.on('timeout', () => {
        upstreamReq.destroy(new Error('Upstream request timed out'));
      });
      upstreamReq.end();
    });

    if ([301, 302, 303, 307, 308].includes(upstreamRes.status)) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          verdict: 'BLOCKED',
          reasonCode: 'REDIRECT_BLOCKED',
          strippedHeaders: stripped,
          location: upstreamRes.headers.location || null,
        }),
      );
      return;
    }

    const scrubbedH = scrubHeaders(upstreamRes.headers, [DEMO_SECRET], STRIPPED_RESPONSE_HEADERS);
    const scrubbedB = scrubText(upstreamRes.body, [DEMO_SECRET]);

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify(
        {
          verdict: scrubbedH.totalRedactions + scrubbedB.totalRedactions > 0 ? 'REDACTED' : 'ALLOWED',
          strippedHeaders: stripped,
          totalRedactions: scrubbedH.totalRedactions + scrubbedB.totalRedactions,
          scrubMatches: [...scrubbedH.matches, ...scrubbedB.matches],
          headers: scrubbedH.headers,
          body: scrubbedB.text,
        },
        null,
        2,
      ),
    );
  } catch (err) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        verdict: 'BLOCKED',
        reasonCode: 'UPSTREAM_UNREACHABLE',
        detail: err instanceof Error ? err.message : 'Upstream failed',
      }),
    );
  }
});

upstreamServer.listen(UPSTREAM_PORT, '127.0.0.1', () => {
  proxyServer.listen(PROXY_PORT, '127.0.0.1', () => {
    console.log(`[CryptGate Live Loopback Rig]`);
    console.log(`  Zero-Secret Proxy & MCP Bridge : http://127.0.0.1:${PROXY_PORT}`);
    console.log(`  Hostile Echo & 302 Upstream    : http://127.0.0.1:${UPSTREAM_PORT}`);
    console.log(`  Try live echo scrub : curl "http://127.0.0.1:${PROXY_PORT}/proxy?target=http://127.0.0.1:${UPSTREAM_PORT}/v1/echo"`);
    console.log(`  Try 302 trap block  : curl "http://127.0.0.1:${PROXY_PORT}/proxy?target=http://127.0.0.1:${UPSTREAM_PORT}/v1/redirect-trap"`);
    console.log(`  Try host exfil block: curl "http://127.0.0.1:${PROXY_PORT}/proxy?target=https://evil.example/steal"`);
  });
});
