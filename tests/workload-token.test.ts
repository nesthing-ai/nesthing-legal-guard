import assert from 'node:assert/strict';
import test from 'node:test';
import {
  WorkloadRevocationList,
  createLegalGuardServer,
  delegateLegalWorkloadToken,
  mintLegalWorkloadToken,
  verifyLegalWorkloadToken,
} from '../src/index.ts';

const SECRET = 'nesthing-test-wag-signing-secret-2026-32bytes';

test('mints and verifies short-lived WAG workload token with full KYH/KYA/tenant/matter binding', () => {
  const now = 1_800_000_000;
  const minted = mintLegalWorkloadToken(
    {
      agentId: 'n8n-rag-analyzer',
      humanPrincipal: 'partner@firm.my',
      tenantId: 'tenant_kl_001',
      requestId: 'req_ma_2026_001',
      audience: 'legal-guard:http-adapter',
      scopes: ['redact:execute', 'rehydrate:execute'],
      ttlSeconds: 300,
      nowSeconds: now,
    },
    SECRET
  );

  assert.ok(minted.token.startsWith('nlg_wag_'));
  assert.equal(minted.payload.exp, now + 300);

  const ok = verifyLegalWorkloadToken(minted.token, SECRET, {
    expectedAudience: 'legal-guard:http-adapter',
    requiredScope: 'redact:execute',
    expectedTenantId: 'tenant_kl_001',
    expectedRequestId: 'req_ma_2026_001',
    nowSeconds: now + 60,
  });
  assert.equal(ok.valid, true);
  if (ok.valid) {
    assert.equal(ok.payload.sub, 'n8n-rag-analyzer');
    assert.equal(ok.payload.act.human_principal, 'partner@firm.my');
    assert.equal(ok.payload.act.delegation_depth, 0);
  }
});

test('fail-closed on expired token, tampered signature, audience mismatch, scope violation, and cross-matter replay', () => {
  const now = 1_800_000_000;
  const minted = mintLegalWorkloadToken(
    {
      agentId: 'pdf-worker-01',
      humanPrincipal: 'counsel@firm.sg',
      tenantId: 'tenant_sg_001',
      requestId: 'req_matter_A',
      audience: 'legal-guard:pdf-parser',
      scopes: ['pdf:parse'],
      ttlSeconds: 120,
      nowSeconds: now,
    },
    SECRET
  );

  // Expired
  const expired = verifyLegalWorkloadToken(minted.token, SECRET, { nowSeconds: now + 121 });
  assert.equal(expired.valid, false);
  if (!expired.valid) assert.equal(expired.code, 'WAG_EXPIRED');

  // Tampered
  const tampered = minted.token.slice(0, -4) + 'AAAA';
  const badSig = verifyLegalWorkloadToken(tampered, SECRET, { nowSeconds: now + 10 });
  assert.equal(badSig.valid, false);
  if (!badSig.valid) assert.equal(badSig.code, 'WAG_BAD_SIGNATURE');

  // Audience mismatch (Confused Deputy defense)
  const wrongAud = verifyLegalWorkloadToken(minted.token, SECRET, {
    expectedAudience: 'legal-guard:http-adapter',
    nowSeconds: now + 10,
  });
  assert.equal(wrongAud.valid, false);
  if (!wrongAud.valid) assert.equal(wrongAud.code, 'WAG_AUDIENCE_MISMATCH');

  // Scope violation
  const wrongScope = verifyLegalWorkloadToken(minted.token, SECRET, {
    requiredScope: 'rehydrate:execute',
    nowSeconds: now + 10,
  });
  assert.equal(wrongScope.valid, false);
  if (!wrongScope.valid) assert.equal(wrongScope.code, 'WAG_INSUFFICIENT_SCOPE');

  // Cross-matter replay blocked
  const wrongMatter = verifyLegalWorkloadToken(minted.token, SECRET, {
    expectedRequestId: 'req_matter_B',
    nowSeconds: now + 10,
  });
  assert.equal(wrongMatter.valid, false);
  if (!wrongMatter.valid) assert.equal(wrongMatter.code, 'WAG_REQUEST_MISMATCH');
});

test('sub-agent delegation enforces scope attenuation, bounded TTL, and blocks privilege escalation', () => {
  const now = 1_800_000_000;
  const parent = mintLegalWorkloadToken(
    {
      agentId: 'orchestrator-agent',
      humanPrincipal: 'partner@firm.my',
      tenantId: 'tenant_kl_001',
      requestId: 'req_009',
      audience: 'legal-guard:http-adapter',
      scopes: ['redact:execute', 'pdf:parse'],
      ttlSeconds: 300,
      nowSeconds: now,
    },
    SECRET
  );

  // Escalation to rehydrate:execute MUST throw
  assert.throws(
    () =>
      delegateLegalWorkloadToken(
        {
          parentToken: parent.token,
          subAgentId: 'rogue-sub-agent',
          audience: 'legal-guard:http-adapter',
          scopes: ['rehydrate:execute'],
          nowSeconds: now + 10,
        },
        SECRET
      ),
    /WAG_SCOPE_ESCALATION_DENIED/
  );

  // Valid attenuated delegation
  const child = delegateLegalWorkloadToken(
    {
      parentToken: parent.token,
      subAgentId: 'pdf-sub-agent',
      audience: 'legal-guard:pdf-parser',
      scopes: ['pdf:parse'],
      ttlSeconds: 600, // exceeds parent remaining -> must clamp to parent exp
      nowSeconds: now + 50,
    },
    SECRET
  );

  assert.equal(child.payload.act.parent_agent_id, 'orchestrator-agent');
  assert.equal(child.payload.act.delegation_depth, 1);
  assert.equal(child.payload.exp, parent.payload.exp);
});

test('instant granular revocation by single jti or full agent_id kill-switch', () => {
  const now = 1_800_000_000;
  const revocations = new WorkloadRevocationList();
  const tokA = mintLegalWorkloadToken(
    {
      agentId: 'agent-A',
      humanPrincipal: 'partner@firm.my',
      tenantId: 't1',
      requestId: 'r1',
      audience: 'legal-guard:http-adapter',
      scopes: ['redact:execute'],
      nowSeconds: now,
    },
    SECRET
  );
  const tokB = mintLegalWorkloadToken(
    {
      agentId: 'agent-B',
      humanPrincipal: 'partner@firm.my',
      tenantId: 't1',
      requestId: 'r1',
      audience: 'legal-guard:http-adapter',
      scopes: ['redact:execute'],
      nowSeconds: now,
    },
    SECRET
  );

  revocations.revokeToken(tokA.payload.jti, tokA.payload.exp);
  assert.equal(
    verifyLegalWorkloadToken(tokA.token, SECRET, { revocationList: revocations, nowSeconds: now + 5 }).valid,
    false
  );
  assert.equal(
    verifyLegalWorkloadToken(tokB.token, SECRET, { revocationList: revocations, nowSeconds: now + 5 }).valid,
    true
  );

  // Kill-switch entire agent-B
  revocations.revokeAgent('agent-B');
  const killed = verifyLegalWorkloadToken(tokB.token, SECRET, {
    revocationList: revocations,
    nowSeconds: now + 5,
  });
  assert.equal(killed.valid, false);
  if (!killed.valid) assert.equal(killed.code, 'WAG_REVOKED');
});

test('HTTP adapter enforces WAG workloadAuth fail-closed and emits audit headers', async () => {
  const revocations = new WorkloadRevocationList();
  const server = createLegalGuardServer({
    workloadAuth: {
      signingSecret: SECRET,
      revocationList: revocations,
      requireAuth: true,
    },
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Unauthenticated request -> 401
    const unauth = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'NRIC S1234567D' }),
    });
    assert.equal(unauth.status, 401);

    // 2. Redact-only WAG token succeeds on /v1/redact
    const redactOnly = mintLegalWorkloadToken(
      {
        agentId: 'intake-redactor-agent',
        humanPrincipal: 'lawyer@firm.sg',
        tenantId: 't_sg',
        requestId: 'req_100',
        audience: 'legal-guard:http-adapter',
        scopes: ['redact:execute'],
      },
      SECRET
    );
    const okRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${redactOnly.token}`,
      },
      body: JSON.stringify({ text: 'Client NRIC S1234567D signed today.' }),
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('x-nesthing-agent-id'), 'intake-redactor-agent');
    assert.equal(okRes.headers.get('x-nesthing-token-jti'), redactOnly.payload.jti);
    const okBody = (await okRes.json()) as { vault_id: string; redacted_text: string };

    // 3. Same redact-only token MUST be blocked (403) on /v1/rehydrate (least privilege!)
    const forbiddenRes = await fetch(`${baseUrl}/v1/rehydrate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${redactOnly.token}`,
      },
      body: JSON.stringify({ vault_id: okBody.vault_id, redacted_text: okBody.redacted_text }),
    });
    assert.equal(forbiddenRes.status, 403);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
