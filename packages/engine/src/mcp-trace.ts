import type { AgentRequest, GateEvaluation, GrantPolicy } from './types.js';

export interface McpJsonRpcTrace {
  requestFrame: Record<string, unknown>;
  responseFrame: Record<string, unknown>;
}

/**
 * Constructs the exact JSON-RPC 2.0 MCP `tools/call` request and sanitized
 * tool response frame matching `@keyrook/passhold-cli`'s `passhold mcp` schema.
 */
export function buildMcpTrace(
  request: AgentRequest,
  grant: GrantPolicy,
  evaluation: GateEvaluation,
): McpJsonRpcTrace {
  const args: Record<string, unknown> =
    request.tool === 'get_totp'
      ? {
          item: grant.itemRef,
          reason: request.reason,
        }
      : request.tool === 'run_command'
        ? {
            argv: ['node', '-e', 'console.log(process.env.AWS_SECRET)'],
            env: { AWS_SECRET: grant.itemRef },
            reason: request.reason,
          }
        : {
            item: grant.itemRef,
            method: request.method,
            url: request.url,
            headers: request.headers,
            ...(request.body ? { body: request.body } : {}),
            ...(request.reason ? { reason: request.reason } : {}),
          };

  const requestFrame = {
    jsonrpc: '2.0',
    id: request.id,
    method: 'tools/call',
    params: {
      name: request.tool,
      arguments: args,
    },
  };

  if (evaluation.verdict === 'BLOCKED') {
    return {
      requestFrame,
      responseFrame: {
        jsonrpc: '2.0',
        id: request.id,
        result: {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  verdict: 'BLOCKED',
                  reasonCode: evaluation.reasonCode,
                  httpStatus: evaluation.httpStatus,
                  message: evaluation.summary,
                  plaintextSecretExposed: false,
                },
                null,
                2,
              ),
            },
          ],
        },
      },
    };
  }

  if (evaluation.verdict === 'PENDING_APPROVAL') {
    return {
      requestFrame,
      responseFrame: {
        jsonrpc: '2.0',
        id: request.id,
        result: {
          isError: false,
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  verdict: 'PENDING_APPROVAL',
                  ticketId: evaluation.approvalTicket?.id,
                  approvalMode: grant.approval,
                  message: evaluation.summary,
                },
                null,
                2,
              ),
            },
          ],
        },
      },
    };
  }

  return {
    requestFrame,
    responseFrame: {
      jsonrpc: '2.0',
      id: request.id,
      result: {
        isError: false,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                verdict: evaluation.verdict,
                httpStatus: evaluation.httpStatus,
                strippedHeaders: evaluation.strippedHeaders,
                redactions: evaluation.totalRedactions,
                headers: evaluation.agentVisibleResponse?.headers ?? {},
                body: evaluation.agentVisibleResponse?.body ?? '',
                plaintextSecretExposed: false,
              },
              null,
              2,
            ),
          },
        ],
      },
    },
  };
}
