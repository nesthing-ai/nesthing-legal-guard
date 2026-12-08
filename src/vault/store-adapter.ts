export interface VaultRecord {
  readonly vault: Record<string, string>;
  readonly createdAt: number;
  readonly expiresAt: number | null;
}

export interface VaultStoreAdapter {
  /**
   * Persist a token-to-plaintext vault under `key` with an optional TTL in milliseconds.
   */
  set(key: string, vault: Record<string, string>, ttlMs?: number): Promise<void>;

  /**
   * Retrieve a non-expired vault by `key`, or `null` if missing or expired.
   */
  get(key: string): Promise<Record<string, string> | null>;

  /**
   * Delete a vault entry by `key`. Returns `true` if an entry existed.
   */
  delete(key: string): Promise<boolean>;

  /**
   * Remove expired entries and return the number of purged records.
   */
  purgeExpired(nowMs?: number): Promise<number> | number;

  /**
   * Optional readiness check for Fail-Closed health probes.
   */
  healthCheck?(): Promise<boolean>;
}

// ============================================================================
// [PHASE 2 / TASK 2.1 STREAMING BUFFER PLACEHOLDER]
// Reserved for SSE Streaming sliding-window state machine to buffer partial
// `[CATEGORY_N]` placeholders across chunks before incremental rehydration:
//
// export interface StreamingBufferSlot {
//   readonly vaultId: string;
//   pendingTail: string;
//   flush(chunk: string, store: VaultStoreAdapter): Promise<string>;
//   finalize(store: VaultStoreAdapter): Promise<string>;
// }
// ============================================================================

export interface MemoryVaultStoreOptions {
  /** Default TTL in milliseconds for entries when `ttlMs` is omitted. Set <= 0 for no expiry. */
  readonly defaultTtlMs?: number;
  /** Optional background sweep interval in milliseconds. Disabled by default to avoid dangling timers. */
  readonly cleanupIntervalMs?: number;
  /** Optional clock override for deterministic testing. */
  readonly now?: () => number;
}

const DEFAULT_MEMORY_TTL_MS = 15 * 60 * 1000;

function cloneSafeVault(vault: Record<string, string>): Record<string, string> {
  const safeCopy: Record<string, string> = Object.create(null);
  for (const [token, value] of Object.entries(vault)) {
    safeCopy[token] = value;
  }
  return { ...safeCopy };
}

function validateVaultKey(key: string): string {
  if (typeof key !== 'string' || key.trim().length === 0) {
    throw new Error('Vault key must be a non-empty string');
  }
  return key;
}

/**
 * In-memory zero-dependency VaultStoreAdapter with lazy and explicit TTL expiration cleanup.
 */
export class MemoryVaultStore implements VaultStoreAdapter {
  private readonly entries = new Map<string, VaultRecord>();
  private readonly defaultTtlMs: number;
  private readonly now: () => number;
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: MemoryVaultStoreOptions = {}) {
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_MEMORY_TTL_MS;
    this.now = options.now ?? (() => Date.now());

    if (options.cleanupIntervalMs && options.cleanupIntervalMs > 0) {
      this.cleanupTimer = setInterval(() => {
        this.purgeExpired();
      }, options.cleanupIntervalMs);
      this.cleanupTimer.unref();
    }
  }

  async set(key: string, vault: Record<string, string>, ttlMs?: number): Promise<void> {
    const validKey = validateVaultKey(key);
    if (!vault || typeof vault !== 'object') {
      throw new Error('Vault payload must be an object');
    }

    const currentTime = this.now();
    this.purgeExpired(currentTime);

    const effectiveTtl = ttlMs ?? this.defaultTtlMs;
    const expiresAt = effectiveTtl > 0 ? currentTime + effectiveTtl : null;

    this.entries.set(validKey, {
      vault: cloneSafeVault(vault),
      createdAt: currentTime,
      expiresAt,
    });
  }

  async get(key: string): Promise<Record<string, string> | null> {
    const validKey = validateVaultKey(key);
    const record = this.entries.get(validKey);
    if (!record) {
      return null;
    }

    const currentTime = this.now();
    if (record.expiresAt !== null && currentTime >= record.expiresAt) {
      this.entries.delete(validKey);
      return null;
    }

    return cloneSafeVault(record.vault);
  }

  async delete(key: string): Promise<boolean> {
    const validKey = validateVaultKey(key);
    return this.entries.delete(validKey);
  }

  purgeExpired(nowMs: number = this.now()): number {
    let purged = 0;
    for (const [key, record] of this.entries.entries()) {
      if (record.expiresAt !== null && nowMs >= record.expiresAt) {
        this.entries.delete(key);
        purged += 1;
      }
    }
    return purged;
  }

  async healthCheck(): Promise<boolean> {
    return true;
  }

  get size(): number {
    this.purgeExpired();
    return this.entries.size;
  }

  destroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.entries.clear();
  }
}

export interface RedisClientStub {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, options?: { PX?: number }): Promise<unknown>;
  del(key: string): Promise<number>;
  ping?(): Promise<string>;
}

export interface RedisVaultStoreOptions {
  readonly keyPrefix?: string;
  readonly defaultTtlMs?: number;
  readonly client?: RedisClientStub;
}

/**
 * RedisVaultStore stub for distributed deployments.
 * Fails closed until a Redis client implementation is wired.
 */
export class RedisVaultStore implements VaultStoreAdapter {
  readonly keyPrefix: string;
  readonly defaultTtlMs: number;
  private readonly client?: RedisClientStub;

  constructor(options: RedisVaultStoreOptions = {}) {
    this.keyPrefix = options.keyPrefix ?? 'nlg:vault:';
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_MEMORY_TTL_MS;
    this.client = options.client;
  }

  private requireClient(): RedisClientStub {
    if (!this.client) {
      throw new Error('RedisVaultStore is a stub: no Redis client configured (fail-closed)');
    }
    return this.client;
  }

  async set(key: string, vault: Record<string, string>, ttlMs?: number): Promise<void> {
    const validKey = validateVaultKey(key);
    const client = this.requireClient();
    const effectiveTtl = ttlMs ?? this.defaultTtlMs;
    const payload = JSON.stringify(vault);
    await client.set(
      `${this.keyPrefix}${validKey}`,
      payload,
      effectiveTtl > 0 ? { PX: effectiveTtl } : undefined
    );
  }

  async get(key: string): Promise<Record<string, string> | null> {
    const validKey = validateVaultKey(key);
    const client = this.requireClient();
    const raw = await client.get(`${this.keyPrefix}${validKey}`);
    if (raw === null) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Corrupted Redis vault payload');
    }
    return cloneSafeVault(parsed as Record<string, string>);
  }

  async delete(key: string): Promise<boolean> {
    const validKey = validateVaultKey(key);
    const client = this.requireClient();
    const deleted = await client.del(`${this.keyPrefix}${validKey}`);
    return deleted > 0;
  }

  purgeExpired(): number {
    // Redis handles key expiration natively via PX TTL.
    return 0;
  }

  async healthCheck(): Promise<boolean> {
    const client = this.requireClient();
    if (!client.ping) {
      return true;
    }
    const pong = await client.ping();
    return pong.toUpperCase() === 'PONG';
  }
}
