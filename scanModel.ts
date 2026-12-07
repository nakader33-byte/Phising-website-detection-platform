import { db } from '../config/db.ts';
import { PhishingAnalysisResult, RiskClassification } from '../services/phishingEngine.ts';

export interface ScanRecord {
  id: number;
  user_id: number | null;
  scanned_url: string;
  domain: string;
  risk_score: number;
  classification: RiskClassification;
  confidence: number;
  detection_reasons: string;
  analyzed_features: string | null;
  recommendations: string | null;
  scan_date: string;
}

export const scanModel = {
  async createScan(userId: number | null, analysis: PhishingAnalysisResult): Promise<number> {
    const res = await db.run(
      `INSERT INTO scan_history
       (user_id, scanned_url, domain, risk_score, classification, confidence, detection_reasons, analyzed_features, recommendations)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        analysis.normalizedUrl,
        analysis.domain,
        analysis.riskScore,
        analysis.classification,
        analysis.confidence,
        JSON.stringify(analysis.detectionReasons),
        JSON.stringify(analysis.analyzedFeatures),
        JSON.stringify(analysis.recommendations),
      ]
    );
    return res.insertId;
  },

  async getScanById(id: number): Promise<ScanRecord | null> {
    return db.get<ScanRecord>(
      `SELECT id, user_id, scanned_url, domain, risk_score, classification, confidence,
              detection_reasons, analyzed_features, recommendations, scan_date
       FROM scan_history WHERE id = ? LIMIT 1`,
      [id]
    );
  },

  async getScansByUser(
    userId: number,
    options: { search?: string; classification?: string; limit?: number; offset?: number }
  ): Promise<{ items: ScanRecord[]; total: number }> {
    const conditions: string[] = ['user_id = ?'];
    const params: Array<string | number> = [userId];

    if (options.search && options.search.trim()) {
      const term = `%${options.search.trim().toLowerCase()}%`;
      conditions.push('(LOWER(scanned_url) LIKE ? OR LOWER(domain) LIKE ?)');
      params.push(term, term);
    }

    if (
      options.classification &&
      ['Safe', 'Suspicious', 'Phishing'].includes(options.classification)
    ) {
      conditions.push('classification = ?');
      params.push(options.classification);
    }

    const whereClause = conditions.join(' AND ');
    const countRow = await db.get<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM scan_history WHERE ${whereClause}`,
      params
    );

    const limit = Math.min(100, Math.max(1, options.limit || 25));
    const offset = Math.max(0, options.offset || 0);

    const items = await db.all<ScanRecord>(
      `SELECT id, user_id, scanned_url, domain, risk_score, classification, confidence,
              detection_reasons, analyzed_features, recommendations, scan_date
       FROM scan_history
       WHERE ${whereClause}
       ORDER BY scan_date DESC, id DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    return { items, total: Number(countRow?.cnt || 0) };
  },

  async deleteScan(id: number): Promise<void> {
    await db.run('DELETE FROM scan_history WHERE id = ?', [id]);
  },

  async getUserStats(userId: number): Promise<{
    totalScans: number;
    safeCount: number;
    suspiciousCount: number;
    phishingCount: number;
    averageRiskScore: number;
    dailyTrend: Array<{ date: string; safe: number; suspicious: number; phishing: number }>;
    recentScans: ScanRecord[];
  }> {
    const totals = await db.get<{
      totalScans: number;
      safeCount: number;
      suspiciousCount: number;
      phishingCount: number;
      avgScore: number;
    }>(
      `SELECT
        COUNT(*) AS totalScans,
        SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safeCount,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspiciousCount,
        SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS phishingCount,
        COALESCE(AVG(risk_score), 0) AS avgScore
       FROM scan_history
       WHERE user_id = ?`,
      [userId]
    );

    const trendRows = await db.all<{
      day: string;
      safe: number;
      suspicious: number;
      phishing: number;
    }>(
      `SELECT
        SUBSTR(CAST(scan_date AS CHAR), 1, 10) AS day,
        SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safe,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious,
        SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS phishing
       FROM scan_history
       WHERE user_id = ?
       GROUP BY SUBSTR(CAST(scan_date AS CHAR), 1, 10)
       ORDER BY day DESC
       LIMIT 14`,
      [userId]
    );

    const recentScans = await db.all<ScanRecord>(
      `SELECT id, user_id, scanned_url, domain, risk_score, classification, confidence,
              detection_reasons, analyzed_features, recommendations, scan_date
       FROM scan_history
       WHERE user_id = ?
       ORDER BY scan_date DESC, id DESC
       LIMIT 6`,
      [userId]
    );

    return {
      totalScans: Number(totals?.totalScans || 0),
      safeCount: Number(totals?.safeCount || 0),
      suspiciousCount: Number(totals?.suspiciousCount || 0),
      phishingCount: Number(totals?.phishingCount || 0),
      averageRiskScore: Math.round(Number(totals?.avgScore || 0)),
      dailyTrend: trendRows
        .map((r) => ({
          date: r.day,
          safe: Number(r.safe || 0),
          suspicious: Number(r.suspicious || 0),
          phishing: Number(r.phishing || 0),
        }))
        .reverse(),
      recentScans,
    };
  },

  async getPublicStats(): Promise<{
    totalScans: number;
    threatsDetected: number;
    safeWebsites: number;
    suspiciousWebsites: number;
    verifiedReports: number;
  }> {
    const scanTotals = await db.get<{
      totalScans: number;
      threatsDetected: number;
      safeWebsites: number;
      suspiciousWebsites: number;
    }>(
      `SELECT
        COUNT(*) AS totalScans,
        SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS threatsDetected,
        SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safeWebsites,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspiciousWebsites
       FROM scan_history`
    );

    const reportTotals = await db.get<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM threat_reports WHERE status = 'verified'"
    );

    return {
      totalScans: Number(scanTotals?.totalScans || 0),
      threatsDetected: Number(scanTotals?.threatsDetected || 0),
      safeWebsites: Number(scanTotals?.safeWebsites || 0),
      suspiciousWebsites: Number(scanTotals?.suspiciousWebsites || 0),
      verifiedReports: Number(reportTotals?.cnt || 0),
    };
  },

  async listAllScansAdmin(limit = 50, offset = 0): Promise<{
    items: Array<ScanRecord & { user_email: string | null; user_name: string | null }>;
    total: number;
  }> {
    const countRow = await db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM scan_history');
    const items = await db.all<ScanRecord & { user_email: string | null; user_name: string | null }>(
      `SELECT s.id, s.user_id, s.scanned_url, s.domain, s.risk_score, s.classification,
              s.confidence, s.detection_reasons, s.analyzed_features, s.recommendations,
              s.scan_date, u.email AS user_email, u.name AS user_name
       FROM scan_history s
       LEFT JOIN users u ON u.id = s.user_id
       ORDER BY s.scan_date DESC, s.id DESC
       LIMIT ? OFFSET ?`,
      [limit, offset]
    );
    return { items, total: Number(countRow?.cnt || 0) };
  },

  async getRecentPhishingDetections(limit = 15): Promise<ScanRecord[]> {
    return db.all<ScanRecord>(
      `SELECT id, user_id, scanned_url, domain, risk_score, classification, confidence,
              detection_reasons, analyzed_features, recommendations, scan_date
       FROM scan_history
       WHERE classification IN ('Phishing', 'Suspicious')
       ORDER BY scan_date DESC, id DESC
       LIMIT ?`,
      [limit]
    );
  },

  async getAdminAnalytics(): Promise<{
    totalUsers: number;
    totalScans: number;
    phishingDetections: number;
    suspiciousDetections: number;
    safeDetections: number;
    dailyVolume: Array<{ date: string; safe: number; suspicious: number; phishing: number }>;
  }> {
    const usersRow = await db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM users');
    const scanTotals = await db.get<{
      totalScans: number;
      phishingDetections: number;
      suspiciousDetections: number;
      safeDetections: number;
    }>(
      `SELECT
        COUNT(*) AS totalScans,
        SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS phishingDetections,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspiciousDetections,
        SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safeDetections
       FROM scan_history`
    );

    const trendRows = await db.all<{
      day: string;
      safe: number;
      suspicious: number;
      phishing: number;
    }>(
      `SELECT
        SUBSTR(CAST(scan_date AS CHAR), 1, 10) AS day,
        SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safe,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious,
        SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS phishing
       FROM scan_history
       GROUP BY SUBSTR(CAST(scan_date AS CHAR), 1, 10)
       ORDER BY day DESC
       LIMIT 14`
    );

    return {
      totalUsers: Number(usersRow?.cnt || 0),
      totalScans: Number(scanTotals?.totalScans || 0),
      phishingDetections: Number(scanTotals?.phishingDetections || 0),
      suspiciousDetections: Number(scanTotals?.suspiciousDetections || 0),
      safeDetections: Number(scanTotals?.safeDetections || 0),
      dailyVolume: trendRows
        .map((r) => ({
          date: r.day,
          safe: Number(r.safe || 0),
          suspicious: Number(r.suspicious || 0),
          phishing: Number(r.phishing || 0),
        }))
        .reverse(),
    };
  },
};
