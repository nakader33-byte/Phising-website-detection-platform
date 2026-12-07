import { Request, Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth.ts';
import { scanModel } from '../models/scanModel.ts';
import { threatModel } from '../models/threatModel.ts';
import { getOpenPhishSample, refreshOpenPhishFeed } from '../services/threatIntelService.ts';
import { parseAndValidateUrlSyntax } from '../utils/ssrfGuard.ts';

const ALLOWED_THREAT_TYPES = [
  'Credential Harvesting',
  'Brand Impersonation',
  'Financial / Banking Phishing',
  'Malware Delivery',
  'Tech Support Scam',
  'Crypto / Wallet Drain',
  'Other',
];

export const threatController = {
  async getIntelligence(_req: Request, res: Response): Promise<void> {
    try {
      const [feedStatus, verifiedReports, recentScans, categories, apiLogs, publicStats] =
        await Promise.all([
          refreshOpenPhishFeed(false),
          threatModel.listReports('verified', 30),
          scanModel.getRecentPhishingDetections(15),
          threatModel.getCategoryBreakdown(),
          threatModel.getRecentApiLogs(10),
          scanModel.getPublicStats(),
        ]);

      const openPhishEntries = getOpenPhishSample(20);

      res.json({
        stats: publicStats,
        feedStatus: {
          openPhishAvailable: feedStatus.available,
          openPhishCount: feedStatus.count,
          openPhishError: feedStatus.error || null,
        },
        openPhishEntries,
        verifiedReports,
        recentFlaggedScans: recentScans.map((s) => ({
          id: s.id,
          scannedUrl: s.scanned_url,
          domain: s.domain,
          riskScore: s.risk_score,
          classification: s.classification,
          scanDate: s.scan_date,
        })),
        categories,
        apiLogs,
      });
    } catch (err) {
      console.error('Threat intelligence fetch error:', err);
      res.status(500).json({ error: 'Failed to load threat intelligence data.' });
    }
  },

  async submitReport(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Please sign in to submit a threat report.' });
      return;
    }

    try {
      const { url, threatType, description } = req.body || {};
      const syntax = parseAndValidateUrlSyntax(url);
      if (!syntax.ok || !syntax.parsed || !syntax.normalizedUrl) {
        res.status(400).json({ error: syntax.error || 'Invalid URL provided.' });
        return;
      }

      const cleanType =
        typeof threatType === 'string' && ALLOWED_THREAT_TYPES.includes(threatType)
          ? threatType
          : 'Other';

      const cleanDesc =
        typeof description === 'string' && description.trim().length >= 8
          ? description.trim().slice(0, 1000)
          : 'User-submitted suspicious URL report.';

      const reportId = await threatModel.createReport({
        reportedUrl: syntax.normalizedUrl,
        domain: syntax.parsed.hostname.toLowerCase(),
        threatType: cleanType,
        description: cleanDesc,
        reportedBy: req.user.id,
        status: 'pending',
      });

      res.status(201).json({
        id: reportId,
        message: 'Threat report submitted for security review.',
      });
    } catch (err) {
      console.error('Submit threat report error:', err);
      res.status(500).json({ error: 'Failed to submit threat report.' });
    }
  },
};
