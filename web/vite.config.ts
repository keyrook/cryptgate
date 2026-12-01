import { defineConfig, type Connect } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import { handleServerGateRequest, type ServerGateRequestBody } from '../packages/engine/src/index.js';

/**
 * Local Node server middleware matching `functions/api/gate.ts` so `npm run dev`
 * and `npm run preview` execute real server-side zero-secret isolation with a
 * server-only secret that never enters `web/dist/`.
 */
function cryptGateServerMiddleware(): Connect.NextHandleFunction {
  const SERVER_ONLY_SECRET = [
    'cg_srv_isolated_only',
    '5e9a1c3f7b2d',
    '+LocalVault/2026=',
  ].join('_');

  return async (req, res, next) => {
    if (req.url !== '/api/gate' || req.method !== 'POST') {
      next();
      return;
    }

    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = JSON.parse(raw || '{}') as ServerGateRequestBody;
      const result = await handleServerGateRequest(body, SERVER_ONLY_SECRET, 'node-server-bridge');

      res.statusCode = result.status;
      for (const [k, v] of Object.entries(result.headers)) {
        res.setHeader(k, v);
      }
      res.end(JSON.stringify(result.payload, null, 2));
    } catch (err) {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : 'Bad request',
        }),
      );
    }
  };
}

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'cryptgate-server-gate-api',
      configureServer(server) {
        server.middlewares.use(cryptGateServerMiddleware());
      },
      configurePreviewServer(server) {
        server.middlewares.use(cryptGateServerMiddleware());
      },
    },
  ],
  resolve: {
    alias: {
      '@cryptgate/engine': resolve(__dirname, '../packages/engine/src/index.ts'),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
