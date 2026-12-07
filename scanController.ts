import { Request, Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth.ts';
import { scanModel, ScanRecord } from '../models/scanModel.ts';
import { threatModel } from '../models/threatModel.ts';
import { userModel } from '../models/userModel.ts';
import { analyzeUrl } from '../services/phishingEngine.ts';

function parseJsonField<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function formatScanRecord(row: ScanRecord) {
  return {
    id: row.id,
    userId: row.user_id,
    scannedUrl: row.scanned_url,
    domain: row.domain,
    riskScore: row.risk_score,
    classification: row.classification,
    confidence: row.confidence,
    detectionReasons: parseJsonField(row.detection_reasons, []),
    analyzedFeatures: parseJsonField(row.analyzed_features, null),
    recommendations: parseJsonField(row.recommendations, []),
    scanDate: row.scan_date,
  };
}

export const scanController = {
  async scanUrl(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const { url } = req.body || {};
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'Please provide a valid URL string.' });
        return;
      }

      const analysis = await analyzeUrl(url);
      const userId = req.user ? req.user.id : null;
      const scanId = await scanModel.createScan(userId, analysis);

      if (userId && analysis.classification === 'Phishing') {
        const settings = await userModel.getSettings(userId);
        if (settings.auto_report_phishing) {
          await threatModel.createReport({
            reportedUrl: analysis.normalizedUrl,
            domain: analysis.domain,
            threatType: 'Automated Phishing Detection',
            description: `Automatically reported from scan #${scanId} (Risk Score ${analysis.riskScore}/100).`,
            reportedBy: userId,
            status: 'pending',
          });
        }
      }

      res.status(201).json({
        scanId,
        scanDate: new Date().toISOString(),
        ...analysis,
      });
    } catch (err) {
      const status = (err as Error & { statusCode?: number }).statusCode || 500;
      const message =
        status >= 400 && status < 500
          ? (err as Error).message
          : 'Failed to analyze URL. Please verify the address and try again.';
      if (status >= 500) {
        console.error('URL scan error:', err);
      }
      res.status(status).json({ error: message });
    }
  },

  async getHistory(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    try {
      const search = typeof req.query.search === 'string' ? req.query.search : undefined;
      const classification =
        typeof req.query.classification === 'string' ? req.query.classification : undefined;
      const limit = Number(req.query.limit || 25);
      const offset = Number(req.query.offset || 0);

      const { items, total } = await scanModel.getScansByUser(req.user.id, {
        search,
        classification,
        limit,
        offset,
      });

      res.json({
        items: items.map(formatScanRecord),
        total,
      });
    } catch (err) {
      console.error('Get scan history error:', err);
      res.status(500).json({ error: 'Failed to retrieve scan history.' });
    }
  },

  async getScanDetail(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    try {
      const scanId = Number(req.params.id);
      if (!Number.isInteger(scanId) || scanId <= 0) {
        res.status(400).json({ error: 'Invalid scan ID.' });
        return;
      }

      const record = await scanModel.getScanById(scanId);
      if (!record) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }

      if (record.user_id !== req.user.id && req.user.role !== 'admin') {
        res.status(403).json({ error: 'You do not have permission to view this scan record.' });
        return;
      }

      res.json(formatScanRecord(record));
    } catch (err) {
      console.error('Get scan detail error:', err);
      res.status(500).json({ error: 'Failed to load scan report.' });
    }
  },

  async deleteScan(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    try {
      const scanId = Number(req.params.id);
      if (!Number.isInteger(scanId) || scanId <= 0) {
        res.status(400).json({ error: 'Invalid scan ID.' });
        return;
      }

      const record = await scanModel.getScanById(scanId);
      if (!record) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }

      if (record.user_id !== req.user.id && req.user.role !== 'admin') {
        res.status(403).json({ error: 'You do not have permission to delete this scan record.' });
        return;
      }

      await scanModel.deleteScan(scanId);
      res.json({ message: 'Scan record deleted.' });
    } catch (err) {
      console.error('Delete scan error:', err);
      res.status(500).json({ error: 'Failed to delete scan record.' });
    }
  },

  async getDashboardStats(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    try {
      const stats = await scanModel.getUserStats(req.user.id);
      res.json({
        totalScans: stats.totalScans,
        safeCount: stats.safeCount,
        suspiciousCount: stats.suspiciousCount,
        phishingCount: stats.phishingCount,
        averageRiskScore: stats.averageRiskScore,
        dailyTrend: stats.dailyTrend,
        recentScans: stats.recentScans.map(formatScanRecord),
      });
    } catch (err) {
      console.error('Dashboard stats error:', err);
      res.status(500).json({ error: 'Failed to load dashboard statistics.' });
    }
  },

  async getPublicStats(_req: Request, res: Response): Promise<void> {
    try {
      const stats = await scanModel.getPublicStats();
      res.json(stats);
    } catch (err) {
      console.error('Public stats error:', err);
      res.status(500).json({ error: 'Failed to load platform statistics.' });
    }
  },
};
