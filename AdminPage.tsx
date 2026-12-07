import { CheckCircle, ShieldAlert, Trash2, Users, XCircle } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { StatusIndicator } from '../components/StatusIndicator';
import { useAuth } from '../hooks/useAuth';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { api, extractApiError } from '../services/api';
import {
  AdminAnalytics,
  ScanAnalysisResponse,
  ThreatReport,
  User,
} from '../types/phishguard';

type AdminTab = 'reports' | 'users' | 'scans';

interface AdminUserRow extends User {
  scan_count: number;
}

interface AdminScanRow extends ScanAnalysisResponse {
  user_email: string | null;
  user_name: string | null;
}

export default function AdminPage() {
  const { user: currentUser } = useAuth();
  const [tab, setTab] = useState<AdminTab>('reports');
  const [analytics, setAnalytics] = useState<AdminAnalytics | null>(null);
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [scans, setScans] = useState<AdminScanRow[]>([]);
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [analyticsRes, usersRes, scansRes, reportsRes] = await Promise.all([
        api.get<AdminAnalytics>('/admin/analytics'),
        api.get<{ users: AdminUserRow[] }>('/admin/users'),
        api.get<{ items: AdminScanRow[]; total: number }>('/admin/scans'),
        api.get<{ reports: ThreatReport[] }>('/admin/reports'),
      ]);
      setAnalytics(analyticsRes.data);
      setUsers(usersRes.data.users);
      setScans(scansRes.data.items);
      setReports(reportsRes.data.reports);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load administrator data.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleReportStatus = async (id: number, status: 'verified' | 'dismissed') => {
    setNotice(null);
    try {
      await api.patch(`/admin/reports/${id}`, { status });
      setNotice(`Report #${id} marked as ${status}.`);
      loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Failed to update report status.'));
    }
  };

  const handleDeleteReport = async (id: number) => {
    try {
      await api.delete(`/admin/reports/${id}`);
      loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete report.'));
    }
  };

  const handleRoleChange = async (userId: number, role: 'user' | 'admin') => {
    setNotice(null);
    try {
      await api.patch(`/admin/users/${userId}/role`, { role });
      setNotice(`Updated user #${userId} role to ${role}.`);
      loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Failed to update user role.'));
    }
  };

  const handleDeleteUser = async (userId: number) => {
    try {
      await api.delete(`/admin/users/${userId}`);
      setNotice(`User #${userId} deleted.`);
      loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete user.'));
    }
  };

  const handleDeleteScan = async (scanId: number) => {
    try {
      await api.delete(`/admin/scans/${scanId}`);
      loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Failed to remove scan record.'));
    }
  };

  return (
    <DashboardLayout
      title="Admin Console"
      subtitle="Platform analytics, user access control, scan moderation, and threat report triage"
    >
      <div className="space-y-6">
        {error && (
          <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-sm text-red-300">
            {error}
          </div>
        )}
        {notice && (
          <div className="p-4 rounded-xl bg-blue-500/10 border border-blue-500/30 text-sm text-blue-200">
            {notice}
          </div>
        )}

        {/* Platform KPIs */}
        <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Registered Users</span>
              <Users className="w-4 h-4 text-blue-400" aria-hidden="true" />
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
              {loading ? '—' : (analytics?.totalUsers ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Total Platform Scans</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
              {loading ? '—' : (analytics?.totalScans ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Phishing Detections</span>
              <ShieldAlert className="w-4 h-4 text-red-400" aria-hidden="true" />
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-red-400">
              {loading ? '—' : (analytics?.phishingDetections ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Safe Websites</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
              {loading ? '—' : (analytics?.safeDetections ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Pending Threat Reports</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-amber-400">
              {loading ? '—' : (analytics?.pendingReports ?? 0).toLocaleString()}
            </div>
          </div>
        </section>

        {/* Platform Analytics Chart */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
          <h2 className="text-base font-semibold text-slate-100">
            Platform Scan Volume & Verdict Trends
          </h2>
          <p className="text-xs text-slate-400 mb-4">
            Aggregate daily scans across all registered and guest sessions
          </p>
          <div className="h-64 w-full">
            {analytics && analytics.dailyVolume.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={analytics.dailyVolume}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="date" stroke="#64748B" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#64748B" tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0A0F1D',
                      borderColor: '#1E293B',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: '#F1F5F9',
                    }}
                  />
                  <Bar dataKey="safe" stackId="a" fill="#22C55E" name="Safe" />
                  <Bar dataKey="suspicious" stackId="a" fill="#F59E0B" name="Suspicious" />
                  <Bar dataKey="phishing" stackId="a" fill="#EF4444" name="Phishing" />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No scan activity recorded yet.
              </div>
            )}
          </div>
        </section>

        {/* Management Console Tabs */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-1 p-1 bg-[#080D1A] border border-slate-800/80 rounded-lg">
              <button
                type="button"
                onClick={() => setTab('reports')}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  tab === 'reports' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Threat Reports ({reports.length})
              </button>
              <button
                type="button"
                onClick={() => setTab('users')}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  tab === 'users' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Users ({users.length})
              </button>
              <button
                type="button"
                onClick={() => setTab('scans')}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  tab === 'scans' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Scan Records ({scans.length})
              </button>
            </div>
          </div>

          {tab === 'reports' && (
            <div className="overflow-x-auto">
              {reports.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  No suspicious domain reports submitted yet.
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                      <th className="py-3 px-6 font-medium">Reported Domain / URL</th>
                      <th className="py-3 px-4 font-medium">Category</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium">Reporter</th>
                      <th className="py-3 px-6 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {reports.map((rep) => (
                      <tr key={rep.id} className="hover:bg-slate-800/30">
                        <td className="py-3 px-6 max-w-xs">
                          <div className="font-mono text-slate-200 truncate">{rep.reported_url}</div>
                          <div className="text-slate-500 truncate">{rep.description}</div>
                        </td>
                        <td className="py-3 px-4 text-slate-300">{rep.threat_type}</td>
                        <td className="py-3 px-4 font-medium">
                          <span
                            className={
                              rep.status === 'verified'
                                ? 'text-emerald-400'
                                : rep.status === 'dismissed'
                                  ? 'text-slate-500'
                                  : 'text-amber-400'
                            }
                          >
                            {rep.status}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400">
                          {rep.reporter_email || 'System'}
                        </td>
                        <td className="py-3 px-6 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            {rep.status !== 'verified' && (
                              <button
                                type="button"
                                onClick={() => handleReportStatus(rep.id, 'verified')}
                                className="inline-flex items-center gap-1 px-2.5 py-1 bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 rounded cursor-pointer"
                              >
                                <CheckCircle className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Verify</span>
                              </button>
                            )}
                            {rep.status !== 'dismissed' && (
                              <button
                                type="button"
                                onClick={() => handleReportStatus(rep.id, 'dismissed')}
                                className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded cursor-pointer"
                              >
                                <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Dismiss</span>
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleDeleteReport(rep.id)}
                              className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                              aria-label="Delete report"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {tab === 'users' && (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                    <th className="py-3 px-6 font-medium">Name</th>
                    <th className="py-3 px-4 font-medium">Email</th>
                    <th className="py-3 px-4 font-medium">Role</th>
                    <th className="py-3 px-4 font-medium text-right">Scans</th>
                    <th className="py-3 px-6 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-6 font-medium text-slate-200">{u.name}</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{u.email}</td>
                      <td className="py-3 px-4">
                        <span className={u.role === 'admin' ? 'text-blue-400 font-medium' : 'text-slate-300'}>
                          {u.role}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                        {u.scan_count}
                      </td>
                      <td className="py-3 px-6 text-right whitespace-nowrap">
                        {currentUser?.id !== u.id ? (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() =>
                                handleRoleChange(u.id, u.role === 'admin' ? 'user' : 'admin')
                              }
                              className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded cursor-pointer"
                            >
                              {u.role === 'admin' ? 'Demote to User' : 'Promote to Admin'}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDeleteUser(u.id)}
                              className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                              aria-label="Delete user"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ) : (
                          <span className="text-slate-500">Current session</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'scans' && (
            <div className="overflow-x-auto">
              {scans.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  No scans recorded yet.
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                      <th className="py-3 px-6 font-medium">Scanned URL</th>
                      <th className="py-3 px-4 font-medium">User</th>
                      <th className="py-3 px-4 font-medium">Result</th>
                      <th className="py-3 px-4 font-medium text-right">Score</th>
                      <th className="py-3 px-6 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {scans.map((s) => (
                      <tr key={s.id} className="hover:bg-slate-800/30">
                        <td className="py-3 px-6 max-w-xs font-mono text-slate-200 truncate">
                          {s.scannedUrl}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400">
                          {s.user_email || 'Guest'}
                        </td>
                        <td className="py-3 px-4">
                          <StatusIndicator classification={s.classification} size="sm" />
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                          {s.riskScore}
                        </td>
                        <td className="py-3 px-6 text-right">
                          <button
                            type="button"
                            onClick={() => s.id && handleDeleteScan(s.id)}
                            className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                            aria-label="Delete scan record"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </section>
      </div>
    </DashboardLayout>
  );
}
