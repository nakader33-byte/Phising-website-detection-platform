import { db } from '../config/db.ts';

export interface ThreatReportRecord {
  id: number;
  reported_url: string;
  domain: string;
  threat_type: string;
  description: string;
  status: 'pending' | 'verified' | 'dismissed';
  reported_by: number | null;
  reporter_email?: string | null;
  created_at: string;
}

export interface ApiLogRecord {
  id: number;
  api_name: string;
  response_status: string;
  latency_ms: number | null;
  details: string | null;
  created_at: string;
}

export const threatModel = {
  async createReport(data: {
    reportedUrl: string;
    domain: string;
    threatType: string;
    description: string;
    reportedBy: number | null;
    status?: 'pending' | 'verified' | 'dismissed';
  }): Promise<number> {
    const res = await db.run(
      `INSERT INTO threat_reports (reported_url, domain, threat_type, description, status, reported_by)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        data.reportedUrl,
        data.domain,
        data.threatType,
        data.description,
        data.status || 'pending',
        data.reportedBy,
      ]
    );
    return res.insertId;
  },

  async listReports(statusFilter?: string, limit = 50): Promise<ThreatReportRecord[]> {
    if (statusFilter && ['pending', 'verified', 'dismissed'].includes(statusFilter)) {
      return db.all<ThreatReportRecord>(
        `SELECT t.id, t.reported_url, t.domain, t.threat_type, t.description, t.status,
                t.reported_by, u.email AS reporter_email, t.created_at
         FROM threat_reports t
         LEFT JOIN users u ON u.id = t.reported_by
         WHERE t.status = ?
         ORDER BY t.created_at DESC
         LIMIT ?`,
        [statusFilter, limit]
      );
    }

    return db.all<ThreatReportRecord>(
      `SELECT t.id, t.reported_url, t.domain, t.threat_type, t.description, t.status,
              t.reported_by, u.email AS reporter_email, t.created_at
       FROM threat_reports t
       LEFT JOIN users u ON u.id = t.reported_by
       ORDER BY t.created_at DESC
       LIMIT ?`,
      [limit]
    );
  },

  async updateStatus(id: number, status: 'pending' | 'verified' | 'dismissed'): Promise<void> {
    await db.run('UPDATE threat_reports SET status = ? WHERE id = ?', [status, id]);
  },

  async deleteReport(id: number): Promise<void> {
    await db.run('DELETE FROM threat_reports WHERE id = ?', [id]);
  },

  async getCategoryBreakdown(): Promise<Array<{ threat_type: string; count: number }>> {
    const rows = await db.all<{ threat_type: string; cnt: number }>(
      `SELECT threat_type, COUNT(*) AS cnt
       FROM threat_reports
       WHERE status != 'dismissed'
       GROUP BY threat_type
       ORDER BY cnt DESC`
    );
    return rows.map((r) => ({ threat_type: r.threat_type, count: Number(r.cnt || 0) }));
  },

  async getRecentApiLogs(limit = 20): Promise<ApiLogRecord[]> {
    return db.all<ApiLogRecord>(
      'SELECT id, api_name, response_status, latency_ms, details, created_at FROM api_logs ORDER BY created_at DESC LIMIT ?',
      [limit]
    );
  },
};
