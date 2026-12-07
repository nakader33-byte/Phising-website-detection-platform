import cors from 'cors';
import express, { NextFunction, Request, Response } from 'express';
import { env } from './config/env.ts';
import { apiLimiter } from './middleware/rateLimit.ts';
import adminRoutes from './routes/adminRoutes.ts';
import authRoutes from './routes/authRoutes.ts';
import profileRoutes from './routes/profileRoutes.ts';
import scanRoutes from './routes/scanRoutes.ts';
import threatRoutes from './routes/threatRoutes.ts';

export function createBackendApp() {
  const app = express();

  // Required behind Cloud Run / reverse proxies for rate limiting and req.secure
  app.set('trust proxy', 1);

  const allowedOrigins = new Set<string>();
  if (env.frontendOrigin) {
    for (const o of env.frontendOrigin.split(',')) {
      const trimmed = o.trim();
      if (trimmed) allowedOrigins.add(trimmed);
    }
  }
  if (env.appUrl) {
    allowedOrigins.add(env.appUrl);
  }
  allowedOrigins.add('http://localhost:3000');
  allowedOrigins.add('http://127.0.0.1:3000');

  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (allowedOrigins.has(origin) || origin.endsWith('.run.app')) {
          return callback(null, true);
        }
        return callback(new Error('Origin not permitted by CORS policy'));
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    })
  );

  // Security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-XSS-Protection', '0');
    next();
  });

  app.use(express.json({ limit: '100kb' }));
  app.use('/api', apiLimiter);

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', databaseEngine: env.dbClient });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/scans', scanRoutes);
  app.use('/api/profile', profileRoutes);
  app.use('/api/threats', threatRoutes);
  app.use('/api/admin', adminRoutes);

  // 404 for unknown API routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Global error handler
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Unhandled API error:', err.message);
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  return app;
}
