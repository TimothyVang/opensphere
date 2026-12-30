/**
 * Async storage adapter abstracting SQLite (single-node/edge) and PostgreSQL (HA multi-node control plane),
 * plus durable DB-backed key-value storage replacing ephemeral process-local Maps/WeakMaps.
 */
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";

export type DbDialect = "sqlite" | "postgres";

export interface DbRunResult {
  changes: number;
  lastInsertRowid?: number;
}

export interface DbAdapter {
  readonly dialect: DbDialect;
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined>;
  run(sql: string, params?: unknown[]): Promise<DbRunResult>;
  exec(sql: string): Promise<void>;
  transaction<T>(fn: (tx: DbAdapter) => Promise<T>): Promise<T>;
  backupToFile(destPath: string): Promise<{ path: string; bytes: number; dialect: DbDialect }>;
  close(): Promise<void>;
}

/** Translate `?` SQLite positional placeholders and basic DDL idioms into PostgreSQL `$1, $2, ...`. */
export function translateSqliteToPostgres(sql: string): string {
  let idx = 0;
  let inSingle = false;
  let out = "";
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!;
    if (ch === "'") {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (!inSingle && ch === "?") {
      out += `$${++idx}`;
      continue;
    }
    out += ch;
  }
  return out
    .replace(/INTEGER PRIMARY KEY AUTOINCREMENT/gi, "BIGSERIAL PRIMARY KEY")
    .replace(/INSERT OR IGNORE INTO/gi, "INSERT INTO")
    .replace(/PRAGMA\s+[^;]+;?/gi, "");
}

export class SqliteDbAdapter implements DbAdapter {
  readonly dialect: DbDialect = "sqlite";

  constructor(private readonly db: DatabaseSync, private readonly dbPath = ":memory:") {}

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    return this.db.prepare(sql).all(...(params as never[])) as T[];
  }

  async get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    return this.db.prepare(sql).get(...(params as never[])) as T | undefined;
  }

  async run(sql: string, params: unknown[] = []): Promise<DbRunResult> {
    const res = this.db.prepare(sql).run(...(params as never[]));
    return { changes: Number(res.changes ?? 0), lastInsertRowid: res.lastInsertRowid !== undefined ? Number(res.lastInsertRowid) : undefined };
  }

  async exec(sql: string): Promise<void> {
    this.db.exec(sql);
  }

  async transaction<T>(fn: (tx: DbAdapter) => Promise<T>): Promise<T> {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = await fn(this);
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  async backupToFile(destPath: string): Promise<{ path: string; bytes: number; dialect: DbDialect }> {
    const resolved = path.resolve(destPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    if (this.dbPath !== ":memory:" && fs.existsSync(this.dbPath)) {
      this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
      fs.copyFileSync(this.dbPath, resolved);
    } else {
      const dump = {
        exported_at: new Date().toISOString(),
        dialect: "sqlite-memory",
        tables: (this.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all() as Array<{ name: string }>).map((t) => ({
          name: t.name,
          rows: this.db.prepare(`SELECT * FROM "${t.name}"`).all(),
        })),
      };
      fs.writeFileSync(resolved, JSON.stringify(dump, null, 2), "utf-8");
    }
    return { path: resolved, bytes: fs.statSync(resolved).size, dialect: "sqlite" };
  }

  async close(): Promise<void> {
    if (this.db.isOpen) this.db.close();
  }
}

export interface PostgresPoolLike {
  query(text: string, values?: unknown[]): Promise<{ rows: Array<Record<string, unknown>>; rowCount: number | null }>;
  connect(): Promise<{
    query(text: string, values?: unknown[]): Promise<{ rows: Array<Record<string, unknown>>; rowCount: number | null }>;
    release(): void;
  }>;
  end(): Promise<void>;
}

export class PostgresDbAdapter implements DbAdapter {
  readonly dialect: DbDialect = "postgres";

  constructor(private readonly pool: PostgresPoolLike, private readonly connectionUrl = "") {}

  static async connect(connectionUrl: string): Promise<PostgresDbAdapter> {
    if (!/^postgres(?:ql)?:\/\//i.test(connectionUrl)) {
      throw new Error("OPENSPHERE_DATABASE_URL must start with postgres:// or postgresql://");
    }
    const modName = "pg";
    const pg = (await import(modName).catch(() => {
      throw new Error("PostgreSQL HA backend requires installing the optional 'pg' driver package (npm install pg)");
    })) as { Pool: new (opts: { connectionString: string; max?: number }) => PostgresPoolLike };
    const pool = new pg.Pool({ connectionString: connectionUrl, max: 20 });
    await pool.query("SELECT 1");
    return new PostgresDbAdapter(pool, connectionUrl);
  }

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    const res = await this.pool.query(translateSqliteToPostgres(sql), params);
    return res.rows as T[];
  }

  async get<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    const rows = await this.query<T>(sql, params);
    return rows[0];
  }

  async run(sql: string, params: unknown[] = []): Promise<DbRunResult> {
    const res = await this.pool.query(translateSqliteToPostgres(sql), params);
    return { changes: Number(res.rowCount ?? 0) };
  }

  async exec(sql: string): Promise<void> {
    await this.pool.query(translateSqliteToPostgres(sql));
  }

  async transaction<T>(fn: (tx: DbAdapter) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    const txAdapter: DbAdapter = {
      dialect: "postgres",
      query: async <R>(q: string, p: unknown[] = []) => (await client.query(translateSqliteToPostgres(q), p)).rows as R[],
      get: async <R>(q: string, p: unknown[] = []) => ((await client.query(translateSqliteToPostgres(q), p)).rows as R[])[0],
      run: async (q: string, p: unknown[] = []) => ({ changes: Number((await client.query(translateSqliteToPostgres(q), p)).rowCount ?? 0) }),
      exec: async (q: string) => { await client.query(translateSqliteToPostgres(q)); },
      transaction: async <R>(inner: (t: DbAdapter) => Promise<R>) => inner(txAdapter),
      backupToFile: (dest: string) => this.backupToFile(dest),
      close: async () => undefined,
    };
    await client.query("BEGIN");
    try {
      const result = await fn(txAdapter);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async backupToFile(destPath: string): Promise<{ path: string; bytes: number; dialect: DbDialect }> {
    const resolved = path.resolve(destPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const tables = await this.query<{ tablename: string }>("SELECT tablename FROM pg_tables WHERE schemaname = 'public'");
    const snapshot: Record<string, unknown[]> = {};
    for (const t of tables) {
      snapshot[t.tablename] = await this.query(`SELECT * FROM "${t.tablename}"`);
    }
    fs.writeFileSync(resolved, JSON.stringify({ exported_at: new Date().toISOString(), dialect: "postgres", url_redacted: this.connectionUrl.replace(/:\/\/[^@]+@/, "://<redacted>@"), tables: snapshot }, null, 2), "utf-8");
    return { path: resolved, bytes: fs.statSync(resolved).size, dialect: "postgres" };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

/** Durable DB-backed key-value store replacing process-local Maps/WeakMaps for delete plans, task results, and caches. */
export class DurableKvStore {
  constructor(private readonly db: DatabaseSync) {}

  set<T>(namespace: string, key: string, value: T, ttlMs?: number): void {
    const now = Date.now();
    const expiresAt = ttlMs ? new Date(now + ttlMs).toISOString() : null;
    this.db
      .prepare(
        `INSERT INTO durable_kv (namespace, key, value_json, expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(namespace, key) DO UPDATE SET value_json = excluded.value_json, expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
      )
      .run(namespace, key, JSON.stringify(value), expiresAt, new Date(now).toISOString());
  }

  get<T>(namespace: string, key: string): T | null {
    const row = this.db.prepare("SELECT value_json, expires_at FROM durable_kv WHERE namespace = ? AND key = ?").get(namespace, key) as
      | { value_json: string; expires_at: string | null }
      | undefined;
    if (!row) return null;
    if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) {
      this.delete(namespace, key);
      return null;
    }
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return null;
    }
  }

  delete(namespace: string, key: string): boolean {
    return Number(this.db.prepare("DELETE FROM durable_kv WHERE namespace = ? AND key = ?").run(namespace, key).changes ?? 0) > 0;
  }

  sweep(namespace?: string): number {
    const nowIso = new Date().toISOString();
    const res = namespace
      ? this.db.prepare("DELETE FROM durable_kv WHERE namespace = ? AND expires_at IS NOT NULL AND expires_at <= ?").run(namespace, nowIso)
      : this.db.prepare("DELETE FROM durable_kv WHERE expires_at IS NOT NULL AND expires_at <= ?").run(nowIso);
    return Number(res.changes ?? 0);
  }
}
