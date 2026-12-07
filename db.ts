import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import mysql from 'mysql2/promise';
import { env } from './env.ts';

export type SqlParam = string | number | boolean | null;

export interface RunResult {
  insertId: number;
  changes: number;
}

class DatabaseAdapter {
  private sqliteDb: DatabaseSync | null = null;
  private mysqlPool: mysql.Pool | null = null;
  private initialized = false;
  public readonly activeEngine: 'mysql' | 'sqlite';

  constructor() {
    this.activeEngine = env.dbClient;
  }

  private async ensureInitialized(): Promise<void> {
    if (this.initialized) return;

    if (this.activeEngine === 'mysql') {
      this.mysqlPool = mysql.createPool({
        host: env.mysql.host,
        port: env.mysql.port,
        user: env.mysql.user,
        password: env.mysql.password,
        database: env.mysql.database,
        waitForConnections: true,
        connectionLimit: 10,
        queueLimit: 0,
        connectTimeout: 10000,
      });
      this.initialized = true;
      return;
    }

    const resolvedSqlitePath = path.resolve(process.cwd(), env.sqlitePath);
    const parentDir = path.dirname(resolvedSqlitePath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    this.sqliteDb = new DatabaseSync(resolvedSqlitePath);
    this.sqliteDb.exec('PRAGMA foreign_keys = ON;');
    this.sqliteDb.exec('PRAGMA journal_mode = WAL;');
    this.sqliteDb.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

      CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE,
        scanned_url TEXT NOT NULL,
        domain TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        classification TEXT NOT NULL CHECK(classification IN ('Safe', 'Suspicious', 'Phishing')),
        confidence INTEGER NOT NULL DEFAULT 80,
        detection_reasons TEXT NOT NULL,
        analyzed_features TEXT NULL,
        recommendations TEXT NULL,
        scan_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE INDEX IF NOT EXISTS idx_scan_user_date ON scan_history(user_id, scan_date);
      CREATE INDEX IF NOT EXISTS idx_scan_classification ON scan_history(classification);
      CREATE INDEX IF NOT EXISTS idx_scan_domain ON scan_history(domain);
      CREATE INDEX IF NOT EXISTS idx_scan_date ON scan_history(scan_date);

      CREATE TABLE IF NOT EXISTS threat_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reported_url TEXT NOT NULL,
        domain TEXT NOT NULL,
        threat_type TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'verified', 'dismissed')),
        reported_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE INDEX IF NOT EXISTS idx_threat_reports_status ON threat_reports(status);
      CREATE INDEX IF NOT EXISTS idx_threat_reports_domain ON threat_reports(domain);

      CREATE TABLE IF NOT EXISTS api_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        api_name TEXT NOT NULL,
        response_status TEXT NOT NULL,
        latency_ms INTEGER NULL,
        details TEXT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE INDEX IF NOT EXISTS idx_api_logs_name_date ON api_logs(api_name, created_at);

      CREATE TABLE IF NOT EXISTS user_settings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE,
        notification_enabled INTEGER NOT NULL DEFAULT 1,
        high_risk_alerts INTEGER NOT NULL DEFAULT 1,
        auto_report_phishing INTEGER NOT NULL DEFAULT 0,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS password_resets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE,
        token_hash TEXT NOT NULL,
        expires_at DATETIME NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
      CREATE INDEX IF NOT EXISTS idx_password_resets_token ON password_resets(token_hash);
    `);

    this.initialized = true;
  }

  private normalizeParams(params: SqlParam[]): Array<string | number | null> {
    return params.map((p) => {
      if (typeof p === 'boolean') return p ? 1 : 0;
      return p;
    });
  }

  public async all<T = Record<string, unknown>>(sql: string, params: SqlParam[] = []): Promise<T[]> {
    await this.ensureInitialized();
    const safeParams = this.normalizeParams(params);

    if (this.activeEngine === 'mysql' && this.mysqlPool) {
      const [rows] = await this.mysqlPool.execute(sql, safeParams);
      return rows as T[];
    }

    if (!this.sqliteDb) {
      throw new Error('Database is not initialized.');
    }

    const stmt = this.sqliteDb.prepare(sql);
    return stmt.all(...safeParams) as T[];
  }

  public async get<T = Record<string, unknown>>(sql: string, params: SqlParam[] = []): Promise<T | null> {
    const rows = await this.all<T>(sql, params);
    return rows.length > 0 ? rows[0] : null;
  }

  public async run(sql: string, params: SqlParam[] = []): Promise<RunResult> {
    await this.ensureInitialized();
    const safeParams = this.normalizeParams(params);

    if (this.activeEngine === 'mysql' && this.mysqlPool) {
      const [result] = await this.mysqlPool.execute<mysql.ResultSetHeader>(sql, safeParams);
      return {
        insertId: Number(result.insertId || 0),
        changes: Number(result.affectedRows || 0),
      };
    }

    if (!this.sqliteDb) {
      throw new Error('Database is not initialized.');
    }

    const stmt = this.sqliteDb.prepare(sql);
    const info = stmt.run(...safeParams);
    return {
      insertId: Number(info.lastInsertRowid || 0),
      changes: Number(info.changes || 0),
    };
  }
}

export const db = new DatabaseAdapter();
