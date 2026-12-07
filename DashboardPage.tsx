import { ArrowRight, Search, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { StatusIndicator } from '../components/StatusIndicator';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { api, extractApiError } from '../services/api';
import { DashboardStats, ScanAnalysisResponse } from '../types/phishguard';

export default function DashboardPage() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [quickUrl, setQuickUrl] = useState('');
  const [quickScanning, setQuickScanning] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);

  const fetchStats = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<DashboardStats>('/scans/dashboard-stats');
      setStats(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load dashboard telemetry.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickUrl.trim();
    if (!trimmed) {
      setQuickError('Enter a URL to inspect.');
      return;
    }
    setQuickScanning(true);
    setQuickError(null);
    try {
      const res = await api.post<ScanAnalysisResponse>('/scans/analyze', { url: trimmed });
      navigate('/scanner', { state: { initialReport: res.data } });
    } catch (err) {
      setQuickError(extractApiError(err, 'Scan failed.'));
    } finally {
      setQuickScanning(false);
    }
  };

  const breakdownData = stats
    ? [
        { name: 'Safe', value: stats.safeCount, color: '#22C55E' },
        { name: 'Suspicious', value: stats.suspiciousCount, color: '#F59E0B' },
        { name: 'Phishing', value: stats.phishingCount, color: '#EF4444' },
      ]
    : [];

  return (
    <DashboardLayout
      title="Security Dashboard"
      subtitle="Personal URL scan analytics and recent threat verdicts"
    >
      <div className="space-y-6">
        {/* Quick URL Scanner */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Quick URL Inspection</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Analyze a domain or link immediately and save the full report to your history.
              </p>
            </div>
            <form onSubmit={handleQuickScan} className="flex flex-col sm:flex-row gap-3 lg:w-[540px]">
              <div className="relative flex-1">
                <Search
                  className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={quickUrl}
                  onChange={(e) => setQuickUrl(e.target.value)}
                  placeholder="https://suspicious-domain.example/login"
                  aria-label="Quick scan URL"
                  className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={quickScanning}
                className="h-10 px-5 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {quickScanning ? 'Scanning...' : 'Scan URL'}
              </button>
            </form>
          </div>
          {quickError && (
            <p className="mt-2 text-xs text-red-400" role="alert">
              {quickError}
            </p>
          )}
        </section>

        {error && (
          <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-sm text-red-300 flex items-center justify-between">
            <span>{error}</span>
            <button
              type="button"
              onClick={fetchStats}
              className="text-xs font-medium underline cursor-pointer"
            >
              Retry
            </button>
          </div>
        )}

        {/* KPI Grid */}
        <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Total URLs Scanned</div>
            <div className="mt-2 text-3xl font-semibold font-mono tabular-nums text-slate-100">
              {loading ? '—' : (stats?.totalScans ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              Avg Risk Score: {loading ? '—' : `${stats?.averageRiskScore ?? 0}/100`}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">Safe Websites</span>
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="mt-2 text-3xl font-semibold font-mono tabular-nums text-emerald-400">
              {loading ? '—' : (stats?.safeCount ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Risk score 0–29</div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">Suspicious Websites</span>
              <AlertTriangle className="w-4 h-4 text-amber-400" aria-hidden="true" />
            </div>
            <div className="mt-2 text-3xl font-semibold font-mono tabular-nums text-amber-400">
              {loading ? '—' : (stats?.suspiciousCount ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Risk score 30–64</div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">Phishing Detected</span>
              <ShieldAlert className="w-4 h-4 text-red-400" aria-hidden="true" />
            </div>
            <div className="mt-2 text-3xl font-semibold font-mono tabular-nums text-red-400">
              {loading ? '—' : (stats?.phishingCount ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Risk score 65–100</div>
          </div>
        </section>

        {/* Charts Row */}
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-base font-semibold text-slate-100">
                  Detection Activity (Last 14 Active Days)
                </h3>
                <p className="text-xs text-slate-400">
                  Daily breakdown of Safe, Suspicious, and Phishing verdicts
                </p>
              </div>
            </div>
            <div className="h-64 w-full">
              {stats && stats.dailyTrend.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={stats.dailyTrend}>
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
                    <Area
                      type="monotone"
                      dataKey="safe"
                      stackId="1"
                      stroke="#22C55E"
                      fill="#22C55E"
                      fillOpacity={0.25}
                      name="Safe"
                    />
                    <Area
                      type="monotone"
                      dataKey="suspicious"
                      stackId="1"
                      stroke="#F59E0B"
                      fill="#F59E0B"
                      fillOpacity={0.25}
                      name="Suspicious"
                    />
                    <Area
                      type="monotone"
                      dataKey="phishing"
                      stackId="1"
                      stroke="#EF4444"
                      fill="#EF4444"
                      fillOpacity={0.3}
                      name="Phishing"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex flex-col items-center justify-center text-center text-xs text-slate-500">
                  <p>No scan timeline data recorded yet.</p>
                  <Link to="/scanner" className="mt-2 text-blue-400 hover:underline">
                    Run your first URL scan
                  </Link>
                </div>
              )}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <h3 className="text-base font-semibold text-slate-100">Classification Breakdown</h3>
            <p className="text-xs text-slate-400 mb-4">Cumulative distribution of your scans</p>
            <div className="h-64 w-full">
              {stats && stats.totalScans > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={breakdownData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#64748B" tick={{ fontSize: 12 }} />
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
                    <Bar dataKey="value" radius={[6, 6, 0, 0]} name="Scans">
                      {breakdownData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  Scan URLs to populate breakdown metrics.
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Recent Scan History */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h3 className="text-base font-semibold text-slate-100">Recent Scan History</h3>
            <Link
              to="/history"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-400 hover:text-blue-300"
            >
              <span>View All History</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          </div>

          {stats && stats.recentScans.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                    <th className="py-3 px-6 font-medium">Scanned URL</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium text-right">Risk Score</th>
                    <th className="py-3 px-6 font-medium text-right">Scanned At</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-sm">
                  {stats.recentScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-6 max-w-md">
                        <Link
                          to="/history"
                          state={{ selectedScanId: scan.id }}
                          className="font-mono text-xs text-slate-200 hover:text-blue-400 block truncate"
                        >
                          {scan.scannedUrl}
                        </Link>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <StatusIndicator classification={scan.classification} size="sm" />
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-200">
                        {scan.riskScore} / 100
                      </td>
                      <td className="py-3 px-6 text-right font-mono tabular-nums text-xs text-slate-400 whitespace-nowrap">
                        {new Date(scan.scanDate).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-8 text-center">
              <p className="text-sm text-slate-400">You have not scanned any websites yet.</p>
              <Link
                to="/scanner"
                className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
              >
                <span>Scan Your First Website</span>
              </Link>
            </div>
          )}
        </section>
      </div>
    </DashboardLayout>
  );
}
