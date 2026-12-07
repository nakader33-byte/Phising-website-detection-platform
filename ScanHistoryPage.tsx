import { Eye, Search, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ScanReportView } from '../components/ScanReportView';
import { StatusIndicator } from '../components/StatusIndicator';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { api, extractApiError } from '../services/api';
import { ScanAnalysisResponse } from '../types/phishguard';

export default function ScanHistoryPage() {
  const location = useLocation();
  const initialSelectedId = (location.state as { selectedScanId?: number } | null)?.selectedScanId;

  const [items, setItems] = useState<ScanAnalysisResponse[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<'All' | 'Safe' | 'Suspicious' | 'Phishing'>('All');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedReport, setSelectedReport] = useState<ScanAnalysisResponse | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params: Record<string, string | number> = { limit: 50 };
      if (search.trim()) params.search = search.trim();
      if (filter !== 'All') params.classification = filter;

      const res = await api.get<{ items: ScanAnalysisResponse[]; total: number }>('/scans/history', {
        params,
      });
      setItems(res.data.items);
      setTotal(res.data.total);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load scan history.'));
    } finally {
      setLoading(false);
    }
  }, [search, filter]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    if (initialSelectedId) {
      api
        .get<ScanAnalysisResponse>(`/scans/history/${initialSelectedId}`)
        .then((res) => setSelectedReport(res.data))
        .catch(() => undefined);
    }
  }, [initialSelectedId]);

  const handleViewDetail = async (scan: ScanAnalysisResponse) => {
    if (scan.analyzedFeatures) {
      setSelectedReport(scan);
      return;
    }
    try {
      const res = await api.get<ScanAnalysisResponse>(`/scans/history/${scan.id}`);
      setSelectedReport(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Could not load detailed report.'));
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await api.delete(`/scans/history/${id}`);
      setConfirmDeleteId(null);
      if (selectedReport?.id === id) setSelectedReport(null);
      loadHistory();
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete scan record.'));
    }
  };

  return (
    <DashboardLayout
      title="Scan History"
      subtitle="Search, filter, inspect, or remove past URL security reports"
    >
      <div className="space-y-6">
        {/* Search & Segmented Filter Toolbar */}
        <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="relative flex-1 max-w-md">
            <Search
              className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by URL or domain..."
              aria-label="Search scan history"
              className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div
              className="flex items-center gap-1 p-1 bg-[#080D1A] border border-slate-800/80 rounded-lg"
              role="group"
              aria-label="Filter by classification"
            >
              {(['All', 'Safe', 'Suspicious', 'Phishing'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    filter === tab
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {total} record{total === 1 ? '' : 's'}
            </span>
          </div>
        </div>

        {error && (
          <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-sm text-red-300">
            {error}
          </div>
        )}

        {/* History Table */}
        <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden">
          {loading ? (
            <div className="p-8 text-center text-sm text-slate-400">Loading scan history...</div>
          ) : items.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm text-slate-400">
                No scan records match your current search or filter.
              </p>
              <Link
                to="/scanner"
                className="mt-4 inline-flex items-center px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
              >
                Scan a URL
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                    <th className="py-3.5 px-6 font-medium">Date & Time</th>
                    <th className="py-3.5 px-4 font-medium">Scanned URL</th>
                    <th className="py-3.5 px-4 font-medium">Result</th>
                    <th className="py-3.5 px-4 font-medium text-right">Risk Score</th>
                    <th className="py-3.5 px-6 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-sm">
                  {items.map((row) => (
                    <tr key={row.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3.5 px-6 font-mono tabular-nums text-xs text-slate-400 whitespace-nowrap">
                        {new Date(row.scanDate).toLocaleString()}
                      </td>
                      <td className="py-3.5 px-4 max-w-sm">
                        <div className="font-mono text-xs text-slate-100 truncate">
                          {row.scannedUrl}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono truncate">
                          {row.domain}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <StatusIndicator classification={row.classification} size="sm" />
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs text-slate-200 whitespace-nowrap">
                        {row.riskScore} / 100
                      </td>
                      <td className="py-3.5 px-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleViewDetail(row)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md transition-colors cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Report</span>
                          </button>

                          {confirmDeleteId === row.id ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => row.id && handleDelete(row.id)}
                                className="px-2.5 py-1.5 text-xs font-medium bg-red-600 hover:bg-red-500 text-white rounded-md cursor-pointer"
                              >
                                Confirm
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="px-2 py-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => row.id && setConfirmDeleteId(row.id)}
                              className="p-1.5 text-slate-400 hover:text-red-400 rounded-md transition-colors cursor-pointer"
                              aria-label="Delete scan record"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Detailed Report Modal */}
        {selectedReport && (
          <div className="fixed inset-0 z-50 bg-black/75 flex items-start justify-center p-4 sm:p-6 overflow-y-auto">
            <div className="bg-[#070B14] border border-slate-800 rounded-xl max-w-5xl w-full p-6 my-8 space-y-5">
              <div className="flex items-center justify-between pb-4 border-b border-slate-800">
                <h2 className="text-lg font-semibold text-slate-100">
                  Detailed Scan Report
                </h2>
                <button
                  type="button"
                  onClick={() => setSelectedReport(null)}
                  className="p-2 text-slate-400 hover:text-slate-100 rounded-lg cursor-pointer"
                  aria-label="Close report"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
              <ScanReportView report={selectedReport} />
            </div>
          </div>
        )}
      </div>
    </DashboardLayout>
  );
}
