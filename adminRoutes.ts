import { Router } from 'express';
import { adminController } from '../controllers/adminController.ts';
import { requireAdmin, requireAuth } from '../middleware/auth.ts';

const router = Router();

router.use(requireAuth, requireAdmin);

router.get('/analytics', adminController.getAnalytics);
router.get('/users', adminController.listUsers);
router.patch('/users/:id/role', adminController.updateUserRole);
router.delete('/users/:id', adminController.deleteUser);
router.get('/scans', adminController.listScans);
router.delete('/scans/:id', adminController.deleteScan);
router.get('/reports', adminController.listReports);
router.patch('/reports/:id', adminController.updateReportStatus);
router.delete('/reports/:id', adminController.deleteReport);

export default router;
