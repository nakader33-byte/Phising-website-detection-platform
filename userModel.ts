import { db } from '../config/db.ts';

export interface UserRecord {
  id: number;
  name: string;
  email: string;
  password: string;
  role: 'user' | 'admin';
  created_at: string;
}

export interface PublicUser {
  id: number;
  name: string;
  email: string;
  role: 'user' | 'admin';
  created_at: string;
}

export interface UserSettingsRecord {
  id: number;
  user_id: number;
  notification_enabled: number;
  high_risk_alerts: number;
  auto_report_phishing: number;
  updated_at: string;
}

export const userModel = {
  async findByEmail(email: string): Promise<UserRecord | null> {
    return db.get<UserRecord>(
      'SELECT id, name, email, password, role, created_at FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1',
      [email.trim()]
    );
  },

  async findById(id: number): Promise<PublicUser | null> {
    return db.get<PublicUser>(
      'SELECT id, name, email, role, created_at FROM users WHERE id = ? LIMIT 1',
      [id]
    );
  },

  async findByIdWithPassword(id: number): Promise<UserRecord | null> {
    return db.get<UserRecord>(
      'SELECT id, name, email, password, role, created_at FROM users WHERE id = ? LIMIT 1',
      [id]
    );
  },

  async countAdmins(): Promise<number> {
    const row = await db.get<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'"
    );
    return Number(row?.cnt || 0);
  },

  async createUser(
    name: string,
    email: string,
    passwordHash: string,
    role: 'user' | 'admin' = 'user'
  ): Promise<PublicUser> {
    const res = await db.run(
      'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)',
      [name.trim(), email.trim().toLowerCase(), passwordHash, role]
    );
    await db.run(
      'INSERT INTO user_settings (user_id, notification_enabled, high_risk_alerts, auto_report_phishing) VALUES (?, 1, 1, 0)',
      [res.insertId]
    );
    const created = await this.findById(res.insertId);
    if (!created) throw new Error('Failed to retrieve created user.');
    return created;
  },

  async updateProfile(id: number, name: string, email: string): Promise<PublicUser | null> {
    await db.run(
      'UPDATE users SET name = ?, email = ? WHERE id = ?',
      [name.trim(), email.trim().toLowerCase(), id]
    );
    return this.findById(id);
  },

  async updatePassword(id: number, passwordHash: string): Promise<void> {
    await db.run('UPDATE users SET password = ? WHERE id = ?', [passwordHash, id]);
  },

  async getSettings(userId: number): Promise<UserSettingsRecord> {
    let row = await db.get<UserSettingsRecord>(
      'SELECT id, user_id, notification_enabled, high_risk_alerts, auto_report_phishing, updated_at FROM user_settings WHERE user_id = ? LIMIT 1',
      [userId]
    );
    if (!row) {
      await db.run(
        'INSERT INTO user_settings (user_id, notification_enabled, high_risk_alerts, auto_report_phishing) VALUES (?, 1, 1, 0)',
        [userId]
      );
      row = await db.get<UserSettingsRecord>(
        'SELECT id, user_id, notification_enabled, high_risk_alerts, auto_report_phishing, updated_at FROM user_settings WHERE user_id = ? LIMIT 1',
        [userId]
      );
    }
    return row!;
  },

  async updateSettings(
    userId: number,
    settings: {
      notification_enabled: boolean;
      high_risk_alerts: boolean;
      auto_report_phishing: boolean;
    }
  ): Promise<UserSettingsRecord> {
    const existing = await db.get<{ id: number }>(
      'SELECT id FROM user_settings WHERE user_id = ? LIMIT 1',
      [userId]
    );
    if (existing) {
      await db.run(
        `UPDATE user_settings
         SET notification_enabled = ?, high_risk_alerts = ?, auto_report_phishing = ?, updated_at = CURRENT_TIMESTAMP
         WHERE user_id = ?`,
        [
          settings.notification_enabled ? 1 : 0,
          settings.high_risk_alerts ? 1 : 0,
          settings.auto_report_phishing ? 1 : 0,
          userId,
        ]
      );
    } else {
      await db.run(
        `INSERT INTO user_settings (user_id, notification_enabled, high_risk_alerts, auto_report_phishing)
         VALUES (?, ?, ?, ?)`,
        [
          userId,
          settings.notification_enabled ? 1 : 0,
          settings.high_risk_alerts ? 1 : 0,
          settings.auto_report_phishing ? 1 : 0,
        ]
      );
    }
    return this.getSettings(userId);
  },

  async listAllUsers(): Promise<Array<PublicUser & { scan_count: number }>> {
    return db.all<PublicUser & { scan_count: number }>(
      `SELECT u.id, u.name, u.email, u.role, u.created_at, COUNT(s.id) AS scan_count
       FROM users u
       LEFT JOIN scan_history s ON s.user_id = u.id
       GROUP BY u.id
       ORDER BY u.created_at DESC`
    );
  },

  async updateUserRole(id: number, role: 'user' | 'admin'): Promise<void> {
    await db.run('UPDATE users SET role = ? WHERE id = ?', [role, id]);
  },

  async deleteUser(id: number): Promise<void> {
    await db.run('DELETE FROM users WHERE id = ?', [id]);
  },

  async createPasswordReset(userId: number, tokenHash: string, expiresAtIso: string): Promise<void> {
    await db.run(
      'INSERT INTO password_resets (user_id, token_hash, expires_at, used) VALUES (?, ?, ?, 0)',
      [userId, tokenHash, expiresAtIso]
    );
  },

  async findValidResetToken(tokenHash: string): Promise<{ id: number; user_id: number; expires_at: string } | null> {
    return db.get<{ id: number; user_id: number; expires_at: string }>(
      'SELECT id, user_id, expires_at FROM password_resets WHERE token_hash = ? AND used = 0 LIMIT 1',
      [tokenHash]
    );
  },

  async markResetUsed(id: number): Promise<void> {
    await db.run('UPDATE password_resets SET used = 1 WHERE id = ?', [id]);
  },
};
