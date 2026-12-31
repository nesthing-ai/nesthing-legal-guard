import { randomUUID } from 'node:crypto';
import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { pathToFileURL } from 'node:url';
import { redactLegalText, rehydrateLegalText } from '../redact.ts';
import type { AuditReceipt, RedactOptions, RedactionResult } from '../types.ts';
import { MemoryVaultStore } from '../vault/store-adapter.ts';
import type { VaultStoreAdapter } from '../vault/store-adapter.ts';
import {
  verifyLegalWorkloadToken,
  WorkloadRevocationList,
  type LegalWorkloadAudience,
  type LegalWorkloadPayload,
  type LegalWorkloadScope,
} from '../workload-token.ts';

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;

export interface WorkloadAuthConfig {
  readonly signingSecret: string;
  readonly audience?: LegalWorkloadAudience;
  readonly revocationList?: WorkloadRevocationList;
  /** When true (default when workloadAuth is provided), all mutating routes require a valid WAG token. */
  readonly requireAuth?: boolean;
}

export interface HttpAdapterOptions {
  readonly vaultStore?: VaultStoreAdapter;
  readonly maxBodyBytes?: number;
  readonly requestTimeoutMs?: number;
  readonly defaultTtlMs?: number;
  readonly redactFn?: (inputText: string, options?: RedactOptions) => RedactionResult;
  readonly rehydrateFn?: (redactedText: string, localVault: Record<string, string>) => string;
  /** Optional WAG-aligned short-lived workload token enforcement (fail-closed when configured). */
  readonly workloadAuth?: WorkloadAuthConfig;
}

class HttpRequestError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

interface DialContentPart {
  readonly type?: string;
  readonly text?: string;
  readonly [key: string]: unknown;
}

interface DialMessage {
  readonly role?: string;
  readonly content?: string | DialContentPart[] | null;
  readonly [key: string]: unknown;
}

interface DialChoice {
  readonly index?: number;
  readonly message?: DialMessage;
  readonly delta?: DialMessage;
  readonly [key: string]: unknown;
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  if (res.writableEnded) {
    return;
  }
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8').toString(),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function readJsonBody(
  req: IncomingMessage,
  maxBodyBytes: number,
  timeoutMs: number
): Promise<Record<string, unknown>> {
  const contentType = req.headers['content-type'];
  if (contentType && !contentType.toLowerCase().includes('application/json')) {
    throw new HttpRequestError(
      400,
      'UNSUPPORTED_MEDIA_TYPE',
      'Content-Type must be application/json'
    );
  }

  const contentLengthHeader = req.headers['content-length'];
  if (typeof contentLengthHeader === 'string') {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
      req.resume();
      throw new HttpRequestError(
        400,
        'PAYLOAD_TOO_LARGE',
        `Payload exceeds maximum allowed size of ${maxBodyBytes} bytes`
      );
    }
  }

  const rawBody = await new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy();
      reject(new HttpRequestError(503, 'REQUEST_TIMEOUT', 'Request body read timed out'));
    }, timeoutMs);
    timer.unref();

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBodyBytes) {
        req.pause();
        finish(() =>
          reject(
            new HttpRequestError(
              400,
              'PAYLOAD_TOO_LARGE',
              `Payload exceeds maximum allowed size of ${maxBodyBytes} bytes`
            )
          )
        );
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      finish(() => resolve(Buffer.concat(chunks).toString('utf8')));
    });

    req.on('error', (err) => {
      finish(() =>
        reject(new HttpRequestError(400, 'REQUEST_STREAM_ERROR', err.message || 'Stream error'))
      );
    });

    req.on('aborted', () => {
      finish(() => reject(new HttpRequestError(400, 'REQUEST_ABORTED', 'Request was aborted')));
    });
  });

  if (rawBody.trim().length === 0) {
    throw new HttpRequestError(400, 'INVALID_JSON', 'Request body must not be empty');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new HttpRequestError(400, 'INVALID_JSON', 'Malformed JSON payload');
  }

  if (!isPlainObject(parsed)) {
    throw new HttpRequestError(400, 'INVALID_PAYLOAD', 'JSON root must be an object');
  }

  return parsed;
}

function resolveVaultId(
  body: Record<string, unknown>,
  req: IncomingMessage,
  generateIfMissing: boolean
): string | null {
  if (typeof body.vault_id === 'string' && body.vault_id.trim().length > 0) {
    return body.vault_id.trim();
  }
  const customFields = isPlainObject(body.custom_fields) ? body.custom_fields : null;
  if (customFields) {
    if (typeof customFields.vault_id === 'string' && customFields.vault_id.trim().length > 0) {
      return customFields.vault_id.trim();
    }
    const legalGuard = isPlainObject(customFields.legal_guard) ? customFields.legal_guard : null;
    if (
      legalGuard &&
      typeof legalGuard.vault_id === 'string' &&
      legalGuard.vault_id.trim().length > 0
    ) {
      return legalGuard.vault_id.trim();
    }
  }
  const headerId = req.headers['x-vault-id'];
  if (typeof headerId === 'string' && headerId.trim().length > 0) {
    return headerId.trim();
  }
  return generateIfMissing ? randomUUID() : null;
}

function resolveOptionalTtl(body: Record<string, unknown>, defaultTtlMs?: number): number | undefined {
  if (body.ttl_ms === undefined) {
    return defaultTtlMs;
  }
  if (typeof body.ttl_ms !== 'number' || !Number.isFinite(body.ttl_ms) || body.ttl_ms <= 0) {
    throw new HttpRequestError(400, 'INVALID_TTL', 'ttl_ms must be a positive finite number');
  }
  return body.ttl_ms;
}

function mergeSegmentRedaction(
  segmentResult: RedactionResult,
  combinedVault: Record<string, string>,
  combinedStats: Record<string, number>,
  riskClauses: Set<string>,
  receipts: AuditReceipt[]
): string {
  const tokenRemap: Record<string, string> = Object.create(null);

  for (const [token, rawValue] of Object.entries(segmentResult.local_vault)) {
    const existing = Object.prototype.hasOwnProperty.call(combinedVault, token)
      ? combinedVault[token]
      : undefined;

    if (existing === undefined || existing === rawValue) {
      combinedVault[token] = rawValue;
      tokenRemap[token] = token;
      continue;
    }

    const match = /^\[([A-Z0-9_]+)_\d+\]$/.exec(token);
    const category = match ? match[1] : 'TOKEN';
    let counter = 1;
    let candidate = `[${category}_${counter}]`;
    while (
      Object.prototype.hasOwnProperty.call(combinedVault, candidate) ||
      segmentResult.redacted_text.includes(candidate)
    ) {
      counter += 1;
      candidate = `[${category}_${counter}]`;
    }
    combinedVault[candidate] = rawValue;
    tokenRemap[token] = candidate;
  }

  for (const [category, count] of Object.entries(segmentResult.stats)) {
    combinedStats[category] = (combinedStats[category] || 0) + count;
  }
  for (const clause of segmentResult.detected_risk_clauses) {
    riskClauses.add(clause);
  }
  receipts.push(segmentResult.audit_receipt);

  return segmentResult.redacted_text.replace(/\[[A-Z0-9_]+_\d+\]/g, (token) =>
    Object.prototype.hasOwnProperty.call(tokenRemap, token) ? tokenRemap[token] : token
  );
}

/**
 * Create a Fail-Closed Node.js native HTTP server wrapping Legal Guard redaction/rehydration
 * and EPAM AI DIAL Interceptor routes.
 */
export function createLegalGuardServer(options: HttpAdapterOptions = {}): Server {
  const vaultStore: VaultStoreAdapter = options.vaultStore ?? new MemoryVaultStore();
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const redactFn = options.redactFn ?? redactLegalText;
  const rehydrateFn = options.rehydrateFn ?? rehydrateLegalText;
  const workloadAuth = options.workloadAuth;

  const enforceWorkloadScope = (
    req: IncomingMessage,
    requiredScope: LegalWorkloadScope
  ): Record<string, string> => {
    if (!workloadAuth || workloadAuth.requireAuth === false) {
      return {};
    }
    const authHeader = String(req.headers.authorization || '').trim();
    if (!authHeader.toLowerCase().startsWith('bearer ')) {
      throw new HttpRequestError(
        401,
        'WAG_TOKEN_REQUIRED',
        'Missing Authorization: Bearer nlg_wag_... workload token.'
      );
    }
    const rawToken = authHeader.slice(7).trim();
    const verified = verifyLegalWorkloadToken(rawToken, workloadAuth.signingSecret, {
      expectedAudience: workloadAuth.audience ?? 'legal-guard:http-adapter',
      requiredScope,
      revocationList: workloadAuth.revocationList,
    });
    if (!verified.valid) {
      const status =
        verified.code === 'WAG_INSUFFICIENT_SCOPE' || verified.code === 'WAG_AUDIENCE_MISMATCH'
          ? 403
          : 401;
      throw new HttpRequestError(status, verified.code, verified.error);
    }
    const p: LegalWorkloadPayload = verified.payload;
    return {
      'X-Nesthing-Agent-Id': p.sub,
      'X-Nesthing-Token-Jti': p.jti,
      'X-Nesthing-Human-Principal': p.act.human_principal,
    };
  };

  return http.createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', 'http://localhost');
      const pathname = url.pathname;

      if (method === 'GET' && pathname === '/health') {
        let healthy = true;
        if (vaultStore.healthCheck) {
          try {
            healthy = await vaultStore.healthCheck();
          } catch {
            healthy = false;
          }
        }
        if (!healthy) {
          sendJson(res, 503, {
            status: 'unhealthy',
            error: 'VAULT_UNAVAILABLE',
            timestamp: new Date().toISOString(),
          });
          return;
        }
        sendJson(res, 200, {
          status: 'ok',
          service: 'nesthing-legal-guard',
          version: '1.0.0',
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method !== 'POST') {
        sendJson(res, 404, {
          error: 'NOT_FOUND',
          message: `Route ${method} ${pathname} not found`,
        });
        return;
      }

      if (pathname === '/v1/redact') {
        const auditHeaders = enforceWorkloadScope(req, 'redact:execute');
        const body = await readJsonBody(req, maxBodyBytes, requestTimeoutMs);
        if (typeof body.text !== 'string') {
          throw new HttpRequestError(400, 'INVALID_INPUT', 'Field "text" must be a string');
        }
        if (body.options !== undefined && !isPlainObject(body.options)) {
          throw new HttpRequestError(400, 'INVALID_OPTIONS', 'Field "options" must be an object');
        }
        const vaultId = resolveVaultId(body, req, true);
        if (!vaultId) {
          throw new HttpRequestError(400, 'INVALID_VAULT_ID', 'Invalid vault_id');
        }
        const ttlMs = resolveOptionalTtl(body, options.defaultTtlMs);

        let result: RedactionResult;
        try {
          result = redactFn(body.text, body.options as RedactOptions | undefined);
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Redaction engine failure';
          throw new HttpRequestError(500, 'REDACTION_ENGINE_ERROR', message);
        }

        try {
          await vaultStore.set(vaultId, result.local_vault, ttlMs);
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Vault storage failure';
          throw new HttpRequestError(503, 'VAULT_UNAVAILABLE', message);
        }

        sendJson(
          res,
          200,
          {
            vault_id: vaultId,
            redacted_text: result.redacted_text,
            stats: result.stats,
            total_redactions: result.total_redactions,
            detected_risk_clauses: result.detected_risk_clauses,
            audit_receipt: result.audit_receipt,
          },
          { 'X-Vault-Id': vaultId, ...auditHeaders }
        );
        return;
      }

      if (pathname === '/v1/rehydrate') {
        const auditHeaders = enforceWorkloadScope(req, 'rehydrate:execute');
        const body = await readJsonBody(req, maxBodyBytes, requestTimeoutMs);
        if (typeof body.redacted_text !== 'string') {
          throw new HttpRequestError(
            400,
            'INVALID_INPUT',
            'Field "redacted_text" must be a string'
          );
        }
        const vaultId = resolveVaultId(body, req, false);
        if (!vaultId) {
          throw new HttpRequestError(
            400,
            'MISSING_VAULT_ID',
            'Field "vault_id" (or X-Vault-Id header) is required'
          );
        }

        let vault: Record<string, string> | null;
        try {
          vault = await vaultStore.get(vaultId);
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Vault lookup failure';
          throw new HttpRequestError(503, 'VAULT_UNAVAILABLE', message);
        }

        if (!vault) {
          throw new HttpRequestError(
            404,
            'VAULT_NOT_FOUND',
            `Vault "${vaultId}" was not found or has expired`
          );
        }

        let text: string;
        try {
          text = rehydrateFn(body.redacted_text, vault);
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Rehydration engine failure';
          throw new HttpRequestError(500, 'REHYDRATION_ENGINE_ERROR', message);
        }

        if (body.delete_after_rehydrate === true) {
          try {
            await vaultStore.delete(vaultId);
          } catch (err) {
            const message = err instanceof Error ? err.message : 'Vault delete failure';
            throw new HttpRequestError(503, 'VAULT_UNAVAILABLE', message);
          }
        }

        sendJson(
          res,
          200,
          {
            vault_id: vaultId,
            text,
          },
          { 'X-Vault-Id': vaultId, ...auditHeaders }
        );
        return;
      }

      if (pathname === '/v1/dial/intercept' || pathname === '/dial/intercept') {
        const body = await readJsonBody(req, maxBodyBytes, requestTimeoutMs);

        if (body.stream === true) {
          throw new HttpRequestError(
            400,
            'STREAMING_NOT_SUPPORTED',
            'SSE streaming interception is not enabled in Phase 1 (fail-closed)'
          );
        }

        // EPAM AI DIAL Response Interception (choices[].message / choices[].delta)
        if (Array.isArray(body.choices)) {
          const vaultId = resolveVaultId(body, req, false);
          if (!vaultId) {
            throw new HttpRequestError(
              400,
              'MISSING_VAULT_ID',
              'DIAL response interception requires vault_id or X-Vault-Id header'
            );
          }

          let vault: Record<string, string> | null;
          try {
            vault = await vaultStore.get(vaultId);
          } catch (err) {
            const message = err instanceof Error ? err.message : 'Vault lookup failure';
            throw new HttpRequestError(503, 'VAULT_UNAVAILABLE', message);
          }

          if (!vault) {
            throw new HttpRequestError(
              404,
              'VAULT_NOT_FOUND',
              `Vault "${vaultId}" was not found or has expired`
            );
          }

          const rehydrateMessage = (msg: DialMessage): DialMessage => {
            if (typeof msg.content === 'string') {
              return { ...msg, content: rehydrateFn(msg.content, vault) };
            }
            if (Array.isArray(msg.content)) {
              const parts = msg.content.map((part) => {
                if (isPlainObject(part) && part.type === 'text' && typeof part.text === 'string') {
                  return { ...part, text: rehydrateFn(part.text, vault) };
                }
                return part;
              });
              return { ...msg, content: parts };
            }
            return msg;
          };

          let rehydratedChoices: unknown[];
          try {
            rehydratedChoices = (body.choices as DialChoice[]).map((choice) => {
              if (!isPlainObject(choice)) return choice;
              return {
                ...choice,
                ...(isPlainObject(choice.message)
                  ? { message: rehydrateMessage(choice.message as DialMessage) }
                  : {}),
                ...(isPlainObject(choice.delta)
                  ? { delta: rehydrateMessage(choice.delta as DialMessage) }
                  : {}),
              };
            });
          } catch (err) {
            const message = err instanceof Error ? err.message : 'Rehydration engine failure';
            throw new HttpRequestError(500, 'REHYDRATION_ENGINE_ERROR', message);
          }

          sendJson(
            res,
            200,
            {
              ...body,
              choices: rehydratedChoices,
            },
            { 'X-Vault-Id': vaultId }
          );
          return;
        }

        // EPAM AI DIAL Request Interception (messages[])
        if (Array.isArray(body.messages)) {
          const vaultId = resolveVaultId(body, req, true);
          if (!vaultId) {
            throw new HttpRequestError(400, 'INVALID_VAULT_ID', 'Invalid vault_id');
          }
          const ttlMs = resolveOptionalTtl(body, options.defaultTtlMs);
          const customFields = isPlainObject(body.custom_fields) ? body.custom_fields : {};
          const redactOptions = isPlainObject(customFields.interceptor_configuration)
            ? (customFields.interceptor_configuration as RedactOptions)
            : undefined;

          const combinedVault: Record<string, string> = Object.create(null);
          const combinedStats: Record<string, number> = {};
          const riskClauses = new Set<string>();
          const receipts: AuditReceipt[] = [];

          const redactSegment = (text: string): string => {
            const result = redactFn(text, redactOptions);
            return mergeSegmentRedaction(
              result,
              combinedVault,
              combinedStats,
              riskClauses,
              receipts
            );
          };

          let redactedMessages: unknown[];
          try {
            redactedMessages = (body.messages as DialMessage[]).map((msg) => {
              if (!isPlainObject(msg)) {
                throw new HttpRequestError(
                  400,
                  'INVALID_DIAL_PAYLOAD',
                  'Each DIAL message must be an object'
                );
              }
              if (typeof msg.content === 'string') {
                return { ...msg, content: redactSegment(msg.content) };
              }
              if (Array.isArray(msg.content)) {
                const parts = msg.content.map((part) => {
                  if (isPlainObject(part) && part.type === 'text' && typeof part.text === 'string') {
                    return { ...part, text: redactSegment(part.text) };
                  }
                  return part;
                });
                return { ...msg, content: parts };
              }
              return msg;
            });
          } catch (err) {
            if (err instanceof HttpRequestError) throw err;
            const message = err instanceof Error ? err.message : 'Redaction engine failure';
            throw new HttpRequestError(500, 'REDACTION_ENGINE_ERROR', message);
          }

          try {
            await vaultStore.set(vaultId, combinedVault, ttlMs);
          } catch (err) {
            const message = err instanceof Error ? err.message : 'Vault storage failure';
            throw new HttpRequestError(503, 'VAULT_UNAVAILABLE', message);
          }

          const totalRedactions = Object.values(combinedStats).reduce((acc, n) => acc + n, 0);

          sendJson(
            res,
            200,
            {
              ...body,
              messages: redactedMessages,
              custom_fields: {
                ...customFields,
                legal_guard: {
                  vault_id: vaultId,
                  total_redactions: totalRedactions,
                  stats: combinedStats,
                  detected_risk_clauses: Array.from(riskClauses),
                  audit_receipts: receipts,
                },
              },
            },
            { 'X-Vault-Id': vaultId }
          );
          return;
        }

        throw new HttpRequestError(
          400,
          'INVALID_DIAL_PAYLOAD',
          'DIAL payload must include "messages" (request) or "choices" (response) array'
        );
      }

      sendJson(res, 404, {
        error: 'NOT_FOUND',
        message: `Route ${method} ${pathname} not found`,
      });
    } catch (err) {
      if (err instanceof HttpRequestError) {
        const extraHeaders: Record<string, string> =
          err.code === 'PAYLOAD_TOO_LARGE' ? { Connection: 'close' } : {};
        sendJson(
          res,
          err.statusCode,
          {
            error: err.code,
            message: err.message,
          },
          extraHeaders
        );
        return;
      }
      const message = err instanceof Error ? err.message : 'Internal server error';
      sendJson(res, 500, {
        error: 'INTERNAL_SERVER_ERROR',
        message,
      });
    }
  });
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  const port = Number.parseInt(process.env.PORT ?? '8080', 10);
  const host = process.env.HOST ?? '0.0.0.0';
  const vaultStore = new MemoryVaultStore();
  const wagSecret = process.env.LEGAL_GUARD_WAG_SECRET?.trim();
  const server = createLegalGuardServer({
    vaultStore,
    ...(wagSecret ? { workloadAuth: { signingSecret: wagSecret, requireAuth: true } } : {}),
  });

  server.listen(port, host, () => {
    process.stdout.write(
      JSON.stringify({
        event: 'server_started',
        host,
        port,
        service: 'nesthing-legal-guard',
      }) + '\n'
    );
  });

  const shutdown = () => {
    server.close(() => {
      vaultStore.destroy();
      process.exit(0);
    });
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
