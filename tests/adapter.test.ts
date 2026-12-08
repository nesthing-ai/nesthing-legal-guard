import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import {
  MemoryVaultStore,
  RedisVaultStore,
  createLegalGuardServer,
} from '../src/index.ts';
import type { HttpAdapterOptions, VaultStoreAdapter } from '../src/index.ts';

async function withServer(
  options: HttpAdapterOptions,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const server = createLegalGuardServer(options);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
  }
}

test('MemoryVaultStore supports set/get/delete and TTL expiration cleanup', async () => {
  let now = 1_000_000;
  const store = new MemoryVaultStore({ defaultTtlMs: 5_000, now: () => now });

  await store.set('v1', { '[EMAIL_1]': 'alice@example.com' });
  await store.set('v2', { '[PARTY_1]': 'Acme Corp' }, 1_000);

  assert.deepEqual(await store.get('v1'), { '[EMAIL_1]': 'alice@example.com' });
  assert.deepEqual(await store.get('v2'), { '[PARTY_1]': 'Acme Corp' });
  assert.equal(store.size, 2);

  // Advance clock past v2 TTL (1_000ms) but before v1 TTL (5_000ms)
  now += 1_500;
  assert.equal(await store.get('v2'), null);
  assert.deepEqual(await store.get('v1'), { '[EMAIL_1]': 'alice@example.com' });

  // Advance clock past v1 TTL and verify explicit purgeExpired
  now += 4_000;
  assert.equal(store.purgeExpired(), 1);
  assert.equal(await store.get('v1'), null);

  await store.set('v3', { '[SG_NRIC_1]': 'S1234567D' });
  assert.equal(await store.delete('v3'), true);
  assert.equal(await store.delete('v3'), false);
  store.destroy();
});

test('RedisVaultStore stub fails closed when unconfigured and delegates when client is wired', async () => {
  const unconfigured = new RedisVaultStore();
  await assert.rejects(
    () => unconfigured.set('v1', { '[EMAIL_1]': 'a@b.com' }),
    /RedisVaultStore is a stub/
  );
  await assert.rejects(() => unconfigured.get('v1'), /RedisVaultStore is a stub/);
  await assert.rejects(() => unconfigured.delete('v1'), /RedisVaultStore is a stub/);

  const backing = new Map<string, string>();
  const wired = new RedisVaultStore({
    client: {
      async get(key) {
        return backing.get(key) ?? null;
      },
      async set(key, value) {
        backing.set(key, value);
        return 'OK';
      },
      async del(key) {
        return backing.delete(key) ? 1 : 0;
      },
      async ping() {
        return 'PONG';
      },
    },
  });

  await wired.set('v1', { '[EMAIL_1]': 'counsel@firm.sg' }, 5_000);
  assert.deepEqual(await wired.get('v1'), { '[EMAIL_1]': 'counsel@firm.sg' });
  assert.equal(await wired.healthCheck(), true);
  assert.equal(await wired.delete('v1'), true);
});

test('HTTP Adapter: /health, /v1/redact, and /v1/rehydrate closed loop', async () => {
  const vaultStore = new MemoryVaultStore();
  await withServer({ vaultStore }, async (baseUrl) => {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { status: string };
    assert.equal(healthJson.status, 'ok');

    const originalText =
      'Please send the agreement from Acme Holdings Ltd to counsel@acme.sg (NRIC S1234567D).';

    const redactRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: originalText,
        options: {
          customParties: ['Acme Holdings Ltd'],
          jurisdictions: ['sg-my'],
        },
      }),
    });
    assert.equal(redactRes.status, 200);
    const redactJson = (await redactRes.json()) as {
      vault_id: string;
      redacted_text: string;
      total_redactions: number;
      local_vault?: unknown;
    };

    assert.ok(redactJson.vault_id);
    assert.equal(redactJson.local_vault, undefined);
    assert.equal(redactJson.redacted_text.includes('Acme Holdings Ltd'), false);
    assert.equal(redactJson.redacted_text.includes('counsel@acme.sg'), false);
    assert.equal(redactJson.redacted_text.includes('S1234567D'), false);
    assert.ok(redactJson.total_redactions >= 3);

    const rehydrateRes = await fetch(`${baseUrl}/v1/rehydrate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vault_id: redactJson.vault_id,
        redacted_text: redactJson.redacted_text,
        delete_after_rehydrate: true,
      }),
    });
    assert.equal(rehydrateRes.status, 200);
    const rehydrateJson = (await rehydrateRes.json()) as { text: string };
    assert.equal(rehydrateJson.text, originalText);

    // Deleted vault must fail closed on subsequent rehydration
    const secondRes = await fetch(`${baseUrl}/v1/rehydrate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vault_id: redactJson.vault_id,
        redacted_text: redactJson.redacted_text,
      }),
    });
    assert.equal(secondRes.status, 404);
  });
  vaultStore.destroy();
});

test('HTTP Adapter: EPAM AI DIAL Interceptor request redaction & response rehydration', async () => {
  const vaultStore = new MemoryVaultStore();
  await withServer({ vaultStore }, async (baseUrl) => {
    const dialReqRes = await fetch(`${baseUrl}/v1/dial/intercept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-4o',
        messages: [
          { role: 'user', content: 'Contact alice@firm.sg for review.' },
          {
            role: 'user',
            content: [{ type: 'text', text: 'CC bob@firm.sg on the memo.' }],
          },
        ],
      }),
    });
    assert.equal(dialReqRes.status, 200);
    const vaultId = dialReqRes.headers.get('x-vault-id');
    assert.ok(vaultId);

    const dialReqJson = (await dialReqRes.json()) as {
      messages: Array<{ content: string | Array<{ type: string; text: string }> }>;
      custom_fields: { legal_guard: { vault_id: string; total_redactions: number } };
    };
    assert.equal(dialReqJson.custom_fields.legal_guard.vault_id, vaultId);
    assert.equal(dialReqJson.custom_fields.legal_guard.total_redactions, 2);

    const msg0 = dialReqJson.messages[0].content as string;
    const msg1 = (dialReqJson.messages[1].content as Array<{ type: string; text: string }>)[0].text;
    assert.equal(msg0.includes('alice@firm.sg'), false);
    assert.equal(msg1.includes('bob@firm.sg'), false);
    assert.notEqual(msg0, msg1);

    // Simulated LLM response referencing both redacted tokens
    const dialRespRes = await fetch(`${baseUrl}/v1/dial/intercept`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Vault-Id': vaultId,
      },
      body: JSON.stringify({
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: `Sent summary to ${msg0.match(/\[EMAIL_\d+\]/)?.[0]} and ${msg1.match(/\[EMAIL_\d+\]/)?.[0]}.`,
            },
          },
        ],
      }),
    });
    assert.equal(dialRespRes.status, 200);
    const dialRespJson = (await dialRespRes.json()) as {
      choices: Array<{ message: { content: string } }>;
    };
    assert.equal(
      dialRespJson.choices[0].message.content,
      'Sent summary to alice@firm.sg and bob@firm.sg.'
    );

    // Streaming mode must fail closed in Phase 1
    const streamRes = await fetch(`${baseUrl}/v1/dial/intercept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stream: true,
        messages: [{ role: 'user', content: 'alice@firm.sg' }],
      }),
    });
    assert.equal(streamRes.status, 400);
  });
  vaultStore.destroy();
});

test('HTTP Adapter: Fail-Closed blocks malformed JSON, oversized payloads, and engine/vault errors', async () => {
  await withServer({ maxBodyBytes: 128 }, async (baseUrl) => {
    // 1. Malformed JSON -> 400
    const badJsonRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"text": "unterminated',
    });
    assert.equal(badJsonRes.status, 400);

    // 2. Non-object JSON -> 400
    const arrayJsonRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '["alice@firm.sg"]',
    });
    assert.equal(arrayJsonRes.status, 400);

    // 3. Oversized payload -> 400 (never leaks plaintext)
    const secret = 'TOP_SECRET_PLAINTEXT_S1234567D_';
    const largeBody = JSON.stringify({ text: secret.repeat(10) });
    const oversizedRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: largeBody,
    });
    assert.equal(oversizedRes.status, 400);
    const oversizedText = await oversizedRes.text();
    assert.equal(oversizedText.includes('TOP_SECRET_PLAINTEXT'), false);
  });

  // 4. Internal engine exception -> 500 (never leaks plaintext)
  await withServer(
    {
      redactFn: () => {
        throw new Error('Synthetic engine crash');
      },
    },
    async (baseUrl) => {
      const errRes = await fetch(`${baseUrl}/v1/redact`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: 'Sensitive S1234567D' }),
      });
      assert.equal(errRes.status, 500);
      const bodyText = await errRes.text();
      assert.equal(bodyText.includes('S1234567D'), false);
    }
  );

  // 5. Vault unavailable -> 503
  const brokenVault: VaultStoreAdapter = {
    async set() {
      throw new Error('Vault connection refused');
    },
    async get() {
      throw new Error('Vault connection refused');
    },
    async delete() {
      return false;
    },
    purgeExpired() {
      return 0;
    },
    async healthCheck() {
      return false;
    },
  };
  await withServer({ vaultStore: brokenVault }, async (baseUrl) => {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 503);

    const redactRes = await fetch(`${baseUrl}/v1/redact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'Sensitive S1234567D' }),
    });
    assert.equal(redactRes.status, 503);
    const bodyText = await redactRes.text();
    assert.equal(bodyText.includes('S1234567D'), false);
  });
});
