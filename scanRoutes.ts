import { Router } from 'express';
import { scanController } from '../controllers/scanController.ts';
import { optionalAuth, requireAuth } from '../middleware/auth.ts';
import { scanLimiter } from '../middleware/rateLimit.ts';

const router = Router();

router.get('/public-stats', scanController.getPublicStats);
router.post('/analyze', scanLimiter, optionalAuth, scanController.scanUrl);
router.get('/dashboard-stats', requireAuth, scanController.getDashboardStats);
router.get('/history', requireAuth, scanController.getHistory);
router.get('/history/:id', requireAuth, scanController.getScanDetail);
router.delete('/history/:id', requireAuth, scanController.deleteScan);

export default router;
