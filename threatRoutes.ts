import { Router } from 'express';
import { threatController } from '../controllers/threatController.ts';
import { requireAuth } from '../middleware/auth.ts';
import { apiLimiter } from '../middleware/rateLimit.ts';

const router = Router();

router.get('/', apiLimiter, threatController.getIntelligence);
router.post('/reports', requireAuth, apiLimiter, threatController.submitReport);

export default router;
