import crypto from 'node:crypto';
import dotenv from 'dotenv';

dotenv.config();

// Ephemeral in-memory fallback for dev/preview when JWT_SECRET is not set
const ephemeralJwtSecret = crypto.randomBytes(32).toString('hex');

export const env = {
  port: Number(process.env.PORT || 3000),
  nodeEnv: process.env.NODE_ENV || 'development',
  dbClient: ((process.env.DB_CLIENT || 'sqlite').toLowerCase() === 'mysql'
    ? 'mysql'
    : 'sqlite') as 'mysql' | 'sqlite',
  sqlitePath: process.env.SQLITE_PATH || './database/phishguard.sqlite',
  mysql: {
    host: process.env.DB_HOST || 'localhost',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'phishguard_db',
  },
  jwtSecret: process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 16
    ? process.env.JWT_SECRET.trim()
    : ephemeralJwtSecret,
  adminPasscode: (process.env.ADMIN_PASSCODE || '').trim(),
  googleSafeBrowsingKey: (process.env.GOOGLE_SAFE_BROWSING_API_KEY || '').trim(),
  phishTankKey: (process.env.PHISHTANK_API_KEY || '').trim(),
  openPhishFeedUrl: (process.env.OPENPHISH_FEED_URL || 'https://openphish.com/feed.txt').trim(),
  frontendOrigin: (process.env.FRONTEND_ORIGIN || '').trim(),
  appUrl: (process.env.APP_URL || '').trim(),
};
