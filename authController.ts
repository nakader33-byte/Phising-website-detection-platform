import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import { Request, Response } from 'express';
import { env } from '../config/env.ts';
import {
  AuthenticatedRequest,
  clearSessionCookie,
  issueSessionCookie,
  signAuthToken,
} from '../middleware/auth.ts';
import { userModel } from '../models/userModel.ts';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validatePasswordStrength(password: string): string | null {
  if (typeof password !== 'string' || password.length < 8) {
    return 'Password must be at least 8 characters long.';
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return 'Password must contain at least one letter and one number.';
  }
  return null;
}

export const authController = {
  async register(req: Request, res: Response): Promise<void> {
    try {
      const { name, email, password } = req.body || {};
      if (!name || typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) {
        res.status(400).json({ error: 'Name must be between 2 and 100 characters.' });
        return;
      }
      if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'Please provide a valid email address.' });
        return;
      }
      const pwError = validatePasswordStrength(password);
      if (pwError) {
        res.status(400).json({ error: pwError });
        return;
      }

      const existing = await userModel.findByEmail(email);
      if (existing) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const user = await userModel.createUser(name, email, passwordHash, 'user');
      const token = signAuthToken({ userId: user.id, email: user.email, role: user.role });

      issueSessionCookie(req, res, token);
      res.status(201).json({ token, user });
    } catch (err) {
      console.error('Register error:', err);
      res.status(500).json({ error: 'Registration failed. Please try again.' });
    }
  },

  async login(req: Request, res: Response): Promise<void> {
    try {
      const { email, password } = req.body || {};
      if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'Please enter a valid email address.' });
        return;
      }
      if (!password || typeof password !== 'string') {
        res.status(400).json({ error: 'Please enter your password.' });
        return;
      }

      const userRecord = await userModel.findByEmail(email);
      if (!userRecord) {
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      const matches = await bcrypt.compare(password, userRecord.password);
      if (!matches) {
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      const publicUser = {
        id: userRecord.id,
        name: userRecord.name,
        email: userRecord.email,
        role: userRecord.role,
        created_at: userRecord.created_at,
      };
      const token = signAuthToken({
        userId: publicUser.id,
        email: publicUser.email,
        role: publicUser.role,
      });

      issueSessionCookie(req, res, token);
      res.json({ token, user: publicUser });
    } catch (err) {
      console.error('Login error:', err);
      res.status(500).json({ error: 'Sign-in failed. Please try again.' });
    }
  },

  async logout(req: Request, res: Response): Promise<void> {
    clearSessionCookie(req, res);
    res.json({ message: 'Signed out successfully.' });
  },

  async me(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (!req.user) {
      res.status(401).json({ error: 'Not authenticated.' });
      return;
    }
    try {
      const user = await userModel.findById(req.user.id);
      if (!user) {
        res.status(401).json({ error: 'User not found.' });
        return;
      }
      const settings = await userModel.getSettings(user.id);
      res.json({
        user,
        settings: {
          notification_enabled: Boolean(settings.notification_enabled),
          high_risk_alerts: Boolean(settings.high_risk_alerts),
          auto_report_phishing: Boolean(settings.auto_report_phishing),
        },
      });
    } catch (err) {
      console.error('Session lookup error:', err);
      res.status(500).json({ error: 'Failed to load account session.' });
    }
  },

  async adminStatus(_req: Request, res: Response): Promise<void> {
    try {
      const adminCount = await userModel.countAdmins();
      res.json({
        hasAdmin: adminCount > 0,
        passcodeConfigured: Boolean(env.adminPasscode),
      });
    } catch (err) {
      console.error('Admin status check error:', err);
      res.status(500).json({ error: 'Unable to check administrator setup status.' });
    }
  },

  async claimInitialAdmin(req: Request, res: Response): Promise<void> {
    try {
      const { name, email, password, passcode } = req.body || {};
      const adminCount = await userModel.countAdmins();

      // If ADMIN_PASSCODE is configured, verify it via timing-safe comparison;
      // otherwise lock once an initial admin has been claimed.
      if (env.adminPasscode) {
        if (!passcode || typeof passcode !== 'string') {
          res.status(403).json({ error: 'Administrator passcode is required.' });
          return;
        }
        const expectedBuf = Buffer.from(env.adminPasscode, 'utf8');
        const providedBuf = Buffer.from(passcode.trim(), 'utf8');
        if (
          expectedBuf.length !== providedBuf.length ||
          !crypto.timingSafeEqual(expectedBuf, providedBuf)
        ) {
          res.status(403).json({ error: 'Invalid administrator passcode.' });
          return;
        }
      } else if (adminCount > 0) {
        res.status(403).json({
          error: 'Initial administrator setup is already claimed. Sign in as an administrator to manage roles.',
        });
        return;
      }

      if (!name || typeof name !== 'string' || name.trim().length < 2) {
        res.status(400).json({ error: 'Administrator name must be at least 2 characters.' });
        return;
      }
      if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'Please provide a valid administrator email address.' });
        return;
      }
      const pwError = validatePasswordStrength(password);
      if (pwError) {
        res.status(400).json({ error: pwError });
        return;
      }

      const existing = await userModel.findByEmail(email);
      if (existing) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const adminUser = await userModel.createUser(name, email, passwordHash, 'admin');
      const token = signAuthToken({
        userId: adminUser.id,
        email: adminUser.email,
        role: adminUser.role,
      });

      issueSessionCookie(req, res, token);
      res.status(201).json({ token, user: adminUser });
    } catch (err) {
      console.error('Admin setup error:', err);
      res.status(500).json({ error: 'Failed to configure administrator account.' });
    }
  },

  async forgotPassword(req: Request, res: Response): Promise<void> {
    try {
      const { email } = req.body || {};
      if (!email || typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'Please enter a valid email address.' });
        return;
      }

      const user = await userModel.findByEmail(email);
      if (user) {
        const rawToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
        const expiresAt = new Date(Date.now() + 30 * 60 * 1000)
          .toISOString()
          .slice(0, 19)
          .replace('T', ' ');
        await userModel.createPasswordReset(user.id, tokenHash, expiresAt);
      }

      // Always return consistent response to prevent email enumeration
      res.json({
        message:
          'If an account exists for that email, a password reset request has been recorded. Configure an outbound SMTP provider in production to dispatch reset emails automatically.',
      });
    } catch (err) {
      console.error('Forgot password error:', err);
      res.status(500).json({ error: 'Unable to process password reset request.' });
    }
  },

  async resetPassword(req: Request, res: Response): Promise<void> {
    try {
      const { token, newPassword } = req.body || {};
      if (!token || typeof token !== 'string') {
        res.status(400).json({ error: 'Reset token is required.' });
        return;
      }
      const pwError = validatePasswordStrength(newPassword);
      if (pwError) {
        res.status(400).json({ error: pwError });
        return;
      }

      const tokenHash = crypto.createHash('sha256').update(token.trim()).digest('hex');
      const record = await userModel.findValidResetToken(tokenHash);
      if (!record) {
        res.status(400).json({ error: 'Invalid or expired password reset token.' });
        return;
      }

      if (Date.parse(record.expires_at.replace(' ', 'T') + 'Z') < Date.now()) {
        res.status(400).json({ error: 'Password reset token has expired.' });
        return;
      }

      const passwordHash = await bcrypt.hash(newPassword, 12);
      await userModel.updatePassword(record.user_id, passwordHash);
      await userModel.markResetUsed(record.id);

      res.json({ message: 'Password has been updated. You may now sign in.' });
    } catch (err) {
      console.error('Reset password error:', err);
      res.status(500).json({ error: 'Failed to reset password.' });
    }
  },
};
