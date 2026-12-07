import bcrypt from 'bcryptjs';
import { Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth.ts';
import { userModel } from '../models/userModel.ts';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const profileController = {
  async getProfile(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    try {
      const user = await userModel.findById(req.user.id);
      if (!user) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const settings = await userModel.getSettings(user.id);
      res.json({
        user,
        settings: {
          notification_enabled: Boolean(settings.notification_enabled),
          high_risk_alerts: Boolean(settings.high_risk_alerts),
          auto_report_phishing: Boolean(settings.auto_report_phishing),
          updated_at: settings.updated_at,
        },
      });
    } catch (err) {
      console.error('Get profile error:', err);
      res.status(500).json({ error: 'Failed to load profile.' });
    }
  },

  async updateProfile(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    try {
      const { name, email } = req.body || {};
      if (!name || typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) {
        res.status(400).json({ error: 'Name must be between 2 and 100 characters.' });
        return;
      }
      if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'Please provide a valid email address.' });
        return;
      }

      const existing = await userModel.findByEmail(email);
      if (existing && existing.id !== req.user.id) {
        res.status(409).json({ error: 'Another account already uses this email address.' });
        return;
      }

      const updated = await userModel.updateProfile(req.user.id, name, email);
      res.json({ user: updated, message: 'Profile updated successfully.' });
    } catch (err) {
      console.error('Update profile error:', err);
      res.status(500).json({ error: 'Failed to update profile.' });
    }
  },

  async changePassword(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    try {
      const { currentPassword, newPassword } = req.body || {};
      if (!currentPassword || typeof currentPassword !== 'string') {
        res.status(400).json({ error: 'Current password is required.' });
        return;
      }
      if (
        !newPassword ||
        typeof newPassword !== 'string' ||
        newPassword.length < 8 ||
        !/[A-Za-z]/.test(newPassword) ||
        !/\d/.test(newPassword)
      ) {
        res.status(400).json({
          error: 'New password must be at least 8 characters and include a letter and a number.',
        });
        return;
      }

      const userRecord = await userModel.findByIdWithPassword(req.user.id);
      if (!userRecord) {
        res.status(404).json({ error: 'Account not found.' });
        return;
      }

      const matches = await bcrypt.compare(currentPassword, userRecord.password);
      if (!matches) {
        res.status(401).json({ error: 'Current password is incorrect.' });
        return;
      }

      const newHash = await bcrypt.hash(newPassword, 12);
      await userModel.updatePassword(req.user.id, newHash);
      res.json({ message: 'Password updated successfully.' });
    } catch (err) {
      console.error('Change password error:', err);
      res.status(500).json({ error: 'Failed to update password.' });
    }
  },

  async updateSettings(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    try {
      const { notification_enabled, high_risk_alerts, auto_report_phishing } = req.body || {};
      const updated = await userModel.updateSettings(req.user.id, {
        notification_enabled: Boolean(notification_enabled),
        high_risk_alerts: Boolean(high_risk_alerts),
        auto_report_phishing: Boolean(auto_report_phishing),
      });
      res.json({
        settings: {
          notification_enabled: Boolean(updated.notification_enabled),
          high_risk_alerts: Boolean(updated.high_risk_alerts),
          auto_report_phishing: Boolean(updated.auto_report_phishing),
          updated_at: updated.updated_at,
        },
        message: 'Account settings saved.',
      });
    } catch (err) {
      console.error('Update settings error:', err);
      res.status(500).json({ error: 'Failed to update settings.' });
    }
  },
};
