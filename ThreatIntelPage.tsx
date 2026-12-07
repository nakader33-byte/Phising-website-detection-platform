import { AlertTriangle, ExternalLink, Globe, PlusCircle, Radar, ShieldAlert } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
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
import { ThreatIntelPayload } from '../types/phishguard';

const THREAT_CATEGORIES = [
  'Credential Harvesting',
  'Brand Impersonation',
  'Financial / Banking Phishing',
  'Malware Delivery',
  'Tech Support Scam',
  'Crypto / Wallet Drain',
  'Other',
];

export default function ThreatIntelPage() {
  const { user } = useAuth();
  const [data, setData] = useState<ThreatIntelPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [reportUrl, setReportUrl] = useState('');
  const [threatType, setThreatType] = useState(THREAT_CATEGORIES[0]);
  const [description, setDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitNotice, setSubmitNotice] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadIntel = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<ThreatIntelPayload>('/threats');
      setData(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load threat intelligence.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIntel();
  }, []);

  const handleSubmitReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmitError(null);
    setSubmitNotice(null);
    try {
      const res = await api.post<{ message: string }>('/threats/reports', {
        url: reportUrl.trim(),
        threatType,
        description: description.trim(),
      });
      setSubmitNotice(res.data.message);
      setReportUrl('');
      setDescription('');
      loadIntel();
    } catch (err) {
      setSubmitError(extractApiError(err, 'Failed to submit report.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DashboardLayout
      title="Threat Intelligence"
      subtitle="Active phishing feeds, flagged domains, community reports, and API feed status"
    >
      <div className="space-y-6">
        {error && (
          <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-sm text-red-300">
            {error}
          </div>
        )}

        {/* Top KPI Row */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">OpenPhish Active Feed</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
              {loading
                ? '—'
                : data?.feedStatus.openPhishAvailable
                  ? data.feedStatus.openPhishCount.toLocaleString()
                  : 'Offline'}
            </div>
            <div className="mt-1 text-xs text-slate-500">
              {data?.feedStatus.openPhishAvailable
                ? 'Live phishing URLs indexed'
                : data?.feedStatus.openPhishError || 'Feed unreachable'}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Verified Threat Reports</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-red-400">
              {loading ? '—' : (data?.stats.verifiedReports ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Confirmed by administrators</div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Platform Phishing Detections</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-amber-400">
              {loading ? '—' : (data?.stats.threatsDetected ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Across all analyzed URLs</div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400">Suspicious Warnings</div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-blue-400">
              {loading ? '—' : (data?.stats.suspiciousWebsites ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">Moderate-risk indicators</div>
          </div>
        </section>

        {/* Category Chart + Submit Threat Report */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-6 bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <h2 className="text-base font-semibold text-slate-100">
              Reported Threat Categories
            </h2>
            <p className="text-xs text-slate-400 mb-4">
              Distribution of submitted threat classifications in database
            </p>
            <div className="h-64 w-full">
              {data && data.categories.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.categories} layout="vertical" margin={{ left: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis type="number" stroke="#64748B" tick={{ fontSize: 11 }} allowDecimals={false} />
                    <YAxis
                      type="category"
                      dataKey="threat_type"
                      stroke="#94A3B8"
                      width={150}
                      tick={{ fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0A0F1D',
                        borderColor: '#1E293B',
                        borderRadius: '8px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Bar dataKey="count" fill="#3B82F6" radius={[0, 6, 6, 0]} name="Reports" />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  No threat reports submitted yet. Use the form to report a suspicious domain.
                </div>
              )}
            </div>
          </div>

          <div className="lg:col-span-6 bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center gap-2 mb-1">
              <PlusCircle className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">Report Suspicious URL</h2>
            </div>
            <p className="text-xs text-slate-400 mb-4">
              Submit suspected phishing links for verification. Verified threats protect all users.
            </p>

            {user ? (
              <form onSubmit={handleSubmitReport} className="space-y-3.5">
                {submitError && (
                  <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300">
                    {submitError}
                  </div>
                )}
                {submitNotice && (
                  <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
                    {submitNotice}
                  </div>
                )}
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Suspicious URL
                  </label>
                  <input
                    type="text"
                    required
                    value={reportUrl}
                    onChange={(e) => setReportUrl(e.target.value)}
                    placeholder="https://fake-login-portal.example/auth"
                    className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-600"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Threat Category
                  </label>
                  <select
                    value={threatType}
                    onChange={(e) => setThreatType(e.target.value)}
                    className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100"
                  >
                    {THREAT_CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Observations
                  </label>
                  <textarea
                    rows={2}
                    required
                    minLength={8}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Describe where the link appeared or what brand it impersonates..."
                    className="w-full p-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                  />
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="px-5 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-xs font-medium rounded-lg transition-colors cursor-pointer"
                >
                  {submitting ? 'Submitting...' : 'Submit Threat Report'}
                </button>
              </form>
            ) : (
              <div className="p-6 rounded-lg bg-[#080D1A] border border-slate-800/80 text-center space-y-3">
                <p className="text-xs text-slate-400">
                  Sign in to submit suspicious URLs to the threat intelligence database.
                </p>
                <Link
                  to="/auth"
                  className="inline-flex items-center px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
                >
                  Sign In to Report
                </Link>
              </div>
            )}
          </div>
        </section>

        {/* Live OpenPhish Feed + Recent Flagged Scans */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Radar className="w-4 h-4 text-red-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-100">
                  Live OpenPhish Feed Sample
                </h2>
              </div>
              <span className="text-xs text-slate-500 font-mono">
                {data?.openPhishEntries.length || 0} shown
              </span>
            </div>
            <div className="divide-y divide-slate-800/70 max-h-96 overflow-y-auto">
              {data && data.openPhishEntries.length > 0 ? (
                data.openPhishEntries.map((entry, idx) => (
                  <div key={idx} className="px-6 py-3 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="font-mono text-xs text-slate-200 truncate">{entry.domain}</div>
                      <div className="font-mono text-[11px] text-slate-500 truncate">
                        {entry.url}
                      </div>
                    </div>
                    <span className="text-xs text-red-400 font-medium shrink-0 inline-flex items-center gap-1">
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                      Active Feed
                    </span>
                  </div>
                ))
              ) : (
                <div className="p-6 text-xs text-slate-500">
                  OpenPhish live feed is currently unavailable or empty in this environment.
                </div>
              )}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-100">
                  Recent Flagged Domains
                </h2>
              </div>
              <span className="text-xs text-slate-500">From PhishGuard scans</span>
            </div>
            <div className="divide-y divide-slate-800/70 max-h-96 overflow-y-auto">
              {data && data.recentFlaggedScans.length > 0 ? (
                data.recentFlaggedScans.map((scan) => (
                  <div key={scan.id} className="px-6 py-3 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="font-mono text-xs text-slate-200 truncate">{scan.domain}</div>
                      <div className="text-[11px] text-slate-500 font-mono truncate">
                        Score {scan.riskScore}/100 · {new Date(scan.scanDate).toLocaleDateString()}
                      </div>
                    </div>
                    <StatusIndicator classification={scan.classification} size="sm" />
                  </div>
                ))
              ) : (
                <div className="p-6 text-xs text-slate-500">
                  No suspicious or phishing domains have been flagged in scan history yet.
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Verified Community Reports & API Feed Logs */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800/80 flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Verified Community Reports
              </h2>
            </div>
            <div className="divide-y divide-slate-800/70">
              {data && data.verifiedReports.length > 0 ? (
                data.verifiedReports.map((rep) => (
                  <div key={rep.id} className="px-6 py-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-red-300 truncate">
                        {rep.domain}
                      </span>
                      <span className="text-xs text-slate-400 shrink-0">{rep.threat_type}</span>
                    </div>
                    <p className="text-xs text-slate-400">{rep.description}</p>
                  </div>
                ))
              ) : (
                <div className="p-6 text-xs text-slate-500">
                  No verified community reports yet.
                </div>
              )}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800/80 flex items-center gap-2">
              <ExternalLink className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                External Threat Feed Logs
              </h2>
            </div>
            <div className="divide-y divide-slate-800/70">
              {data && data.apiLogs.length > 0 ? (
                data.apiLogs.map((log) => (
                  <div key={log.id} className="px-6 py-3 flex items-center justify-between gap-4 text-xs">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-200">{log.api_name}</div>
                      <div className="text-slate-500 truncate">{log.details}</div>
                    </div>
                    <div className="text-right font-mono tabular-nums shrink-0">
                      <div className={log.response_status === 'OK' ? 'text-emerald-400' : 'text-amber-400'}>
                        {log.response_status}
                      </div>
                      {log.latency_ms !== null && (
                        <div className="text-slate-500">{log.latency_ms} ms</div>
                      )}
                    </div>
                  </div>
                ))
              ) : (
                <div className="p-6 text-xs text-slate-500">
                  API feed logs will appear once threat intelligence queries run.
                </div>
              )}
            </div>
          </div>
        </section>
      </div>
    </DashboardLayout>
  );
}
