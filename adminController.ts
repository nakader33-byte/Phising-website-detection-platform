import { Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth.ts';
import { scanModel } from '../models/scanModel.ts';
import { threatModel } from '../models/threatModel.ts';
import { userModel } from '../models/userModel.ts';

export const adminController = {
  async getAnalytics(_req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const [analytics, reports, apiLogs] = await Promise.all([
        scanModel.getAdminAnalytics(),
        threatModel.listReports(undefined, 100),
        threatModel.getRecentApiLogs(20),
      ]);

      const pendingReports = reports.filter((r) => r.status === 'pending').length;
      const verifiedReports = reports.filter((r) => r.status === 'verified').length;

      res.json({
        ...analytics,
        pendingReports,
        verifiedReports,
        apiLogs,
      });
    } catch (err) {
      console.error('Admin analytics error:', err);
      res.status(500).json({ error: 'Failed to load platform analytics.' });
    }
  },

  async listUsers(_req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const users = await userModel.listAllUsers();
      res.json({ users });
    } catch (err) {
      console.error('Admin list users error:', err);
      res.status(500).json({ error: 'Failed to load users.' });
    }
  },

  async updateUserRole(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const targetId = Number(req.params.id);
      const { role } = req.body || {};

      if (!Number.isInteger(targetId) || targetId <= 0) {
        res.status(400).json({ error: 'Invalid user ID.' });
        return;
      }
      if (role !== 'user' && role !== 'admin') {
        res.status(400).json({ error: 'Role must be "user" or "admin".' });
        return;
      }
      if (req.user && req.user.id === targetId && role !== 'admin') {
        res.status(400).json({ error: 'You cannot demote your own administrator account.' });
        return;
      }

      const existing = await userModel.findById(targetId);
      if (!existing) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      await userModel.updateUserRole(targetId, role);
      res.json({ message: 'User role updated.' });
    } catch (err) {
      console.error('Update user role error:', err);
      res.status(500).json({ error: 'Failed to update user role.' });
    }
  },

  async deleteUser(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const targetId = Number(req.params.id);
      if (!Number.isInteger(targetId) || targetId <= 0) {
        res.status(400).json({ error: 'Invalid user ID.' });
        return;
      }
      if (req.user && req.user.id === targetId) {
        res.status(400).json({ error: 'You cannot delete your own active account.' });
        return;
      }

      await userModel.deleteUser(targetId);
      res.json({ message: 'User deleted.' });
    } catch (err) {
      console.error('Admin delete user error:', err);
      res.status(500).json({ error: 'Failed to delete user.' });
    }
  },

  async listScans(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const limit = Math.min(100, Math.max(1, Number(req.query.limit || 50)));
      const offset = Math.max(0, Number(req.query.offset || 0));
      const result = await scanModel.listAllScansAdmin(limit, offset);
      res.json(result);
    } catch (err) {
      console.error('Admin list scans error:', err);
      res.status(500).json({ error: 'Failed to load scan records.' });
    }
  },

  async deleteScan(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const scanId = Number(req.params.id);
      if (!Number.isInteger(scanId) || scanId <= 0) {
        res.status(400).json({ error: 'Invalid scan ID.' });
        return;
      }
      await scanModel.deleteScan(scanId);
      res.json({ message: 'Scan record removed.' });
    } catch (err) {
      console.error('Admin delete scan error:', err);
      res.status(500).json({ error: 'Failed to delete scan record.' });
    }
  },

  async listReports(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;
      const reports = await threatModel.listReports(status, 100);
      res.json({ reports });
    } catch (err) {
      console.error('Admin list reports error:', err);
      res.status(500).json({ error: 'Failed to load threat reports.' });
    }
  },

  async updateReportStatus(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const reportId = Number(req.params.id);
      const { status } = req.body || {};

      if (!Number.isInteger(reportId) || reportId <= 0) {
        res.status(400).json({ error: 'Invalid report ID.' });
        return;
      }
      if (!['pending', 'verified', 'dismissed'].includes(status)) {
        res.status(400).json({ error: 'Status must be pending, verified, or dismissed.' });
        return;
      }

      await threatModel.updateStatus(reportId, status);
      res.json({ message: 'Threat report status updated.' });
    } catch (err) {
      console.error('Admin update report error:', err);
      res.status(500).json({ error: 'Failed to update threat report.' });
    }
  },

  async deleteReport(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const reportId = Number(req.params.id);
      if (!Number.isInteger(reportId) || reportId <= 0) {
        res.status(400).json({ error: 'Invalid report ID.' });
        return;
      }
      await threatModel.deleteReport(reportId);
      res.json({ message: 'Threat report deleted.' });
    } catch (err) {
      console.error('Admin delete report error:', err);
      res.status(500).json({ error: 'Failed to delete threat report.' });
    }
  },
};
