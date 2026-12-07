import { Router } from 'express';
import { profileController } from '../controllers/profileController.ts';
import { requireAuth } from '../middleware/auth.ts';

const router = Router();

router.use(requireAuth);
router.get('/', profileController.getProfile);
router.put('/', profileController.updateProfile);
router.put('/password', profileController.changePassword);
router.put('/settings', profileController.updateSettings);

export default router;
