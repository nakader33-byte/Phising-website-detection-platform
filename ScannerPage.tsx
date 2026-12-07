import { Check, Loader2, Search, Shield } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { ScanReportView } from '../components/ScanReportView';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { api, extractApiError } from '../services/api';
import { ScanAnalysisResponse } from '../types/phishguard';

const SCAN_STAGES = [
  'Validating URL syntax and SSRF boundaries',
  'Resolving public DNS and inspecting TLS certificate',
  'Tracing HTTP redirects and RDAP registration age',
  'Correlating threat intelligence feeds and scoring risk',
];

export default function ScannerPage() {
  const location = useLocation();
  const initialReport = (location.state as { initialReport?: ScanAnalysisResponse } | null)
    ?.initialReport;

  const [urlInput, setUrlInput] = useState(
    initialReport?.normalizedUrl || initialReport?.scannedUrl || ''
  );
  const [scanning, setScanning] = useState(false);
  const [stageIndex, setStageIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanAnalysisResponse | null>(initialReport || null);
  const [reportMessage, setReportMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!scanning) {
      setStageIndex(0);
      return;
    }
    const timer = setInterval(() => {
      setStageIndex((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 650);
    return () => clearInterval(timer);
  }, [scanning]);

  const validateClientUrl = (value: string): string | null => {
    const trimmed = value.trim();
    if (!trimmed) return 'Please enter a website URL to analyze.';
    const lower = trimmed.toLowerCase();
    if (
      lower.startsWith('javascript:') ||
      lower.startsWith('data:') ||
      lower.startsWith('file:') ||
      lower.startsWith('ftp:')
    ) {
      return 'Only HTTP and HTTPS website URLs are permitted.';
    }
    if (!trimmed.includes('.')) {
      return 'Please enter a full domain or URL (e.g., https://example.com).';
    }
    return null;
  };

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setReportMessage(null);
    const clientErr = validateClientUrl(urlInput);
    if (clientErr) {
      setError(clientErr);
      return;
    }

    setScanning(true);
    setError(null);
    try {
      const res = await api.post<ScanAnalysisResponse>('/scans/analyze', {
        url: urlInput.trim(),
      });
      setReport(res.data);
    } catch (err) {
      setError(extractApiError(err, 'URL scan failed.'));
    } finally {
      setScanning(false);
    }
  };

  const handleReportThreat = async (urlToReport: string) => {
    try {
      const res = await api.post<{ message: string }>('/threats/reports', {
        url: urlToReport,
        threatType: 'Credential Harvesting',
        description: `Flagged during URL scanner inspection (Risk Score ${report?.riskScore ?? 'N/A'}/100).`,
      });
      setReportMessage(res.data.message);
    } catch (err) {
      setReportMessage(extractApiError(err, 'Unable to submit threat report.'));
    }
  };

  return (
    <DashboardLayout
      title="URL Phishing Scanner"
      subtitle="Deep lexical, TLS, RDAP, redirect, and threat-intelligence analysis"
    >
      <div className="space-y-6">
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6 sm:p-8">
          <div className="max-w-3xl">
            <h2 className="text-lg font-semibold text-slate-100">Analyze a Website URL</h2>
            <p className="text-xs sm:text-sm text-slate-400 mt-1">
              Paste any suspicious HTTP/HTTPS link. PhishGuard inspects the URL safely on the
              server without opening it in your browser.
            </p>
          </div>

          <form onSubmit={handleScan} className="mt-5 space-y-4">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <Search
                  className="w-5 h-5 text-slate-500 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/account/login"
                  aria-label="Target URL"
                  className="w-full h-13 pl-11 pr-4 bg-[#080D1A] border border-slate-700/90 focus:border-blue-500 focus:outline-none rounded-lg text-sm sm:text-base font-mono text-slate-100 placeholder:text-slate-500"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="h-13 px-7 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {scanning ? 'Inspecting URL...' : 'Scan Website'}
              </button>
            </div>

            {error && (
              <div
                className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300"
                role="alert"
              >
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
              <span>Test presets:</span>
              <button
                type="button"
                onClick={() => setUrlInput('https://www.wikipedia.org')}
                className="text-slate-300 hover:text-blue-400 underline underline-offset-4 cursor-pointer"
              >
                Legitimate site (wikipedia.org)
              </button>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={() =>
                  setUrlInput('http://login.verify.paypal-security-check.xyz/webscr/update')
                }
                className="text-slate-300 hover:text-blue-400 underline underline-offset-4 cursor-pointer"
              >
                Simulated phishing URL
              </button>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={() => setUrlInput('http://203.0.113.45/auth/signin')}
                className="text-slate-300 hover:text-blue-400 underline underline-offset-4 cursor-pointer"
              >
                Public IP login lure
              </button>
            </div>
          </form>

          {/* Detection Progress Indicator */}
          {scanning && (
            <div className="mt-6 pt-6 border-t border-slate-800/80 space-y-3">
              <div className="flex items-center gap-2 text-xs font-medium text-blue-400">
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>Inspection pipeline running...</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                {SCAN_STAGES.map((label, idx) => {
                  const done = idx < stageIndex;
                  const active = idx === stageIndex;
                  return (
                    <div
                      key={label}
                      className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                        done
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                          : active
                            ? 'bg-blue-500/10 border-blue-500/30 text-blue-200'
                            : 'bg-[#080D1A] border-slate-800/80 text-slate-500'
                      }`}
                    >
                      {done ? (
                        <Check className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
                      ) : (
                        <Shield className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
                      )}
                      <span>{label}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </section>

        {reportMessage && (
          <div className="p-4 rounded-xl bg-blue-500/10 border border-blue-500/30 text-sm text-blue-200">
            {reportMessage}
          </div>
        )}

        {report && !scanning && (
          <ScanReportView report={report} onReportThreat={handleReportThreat} />
        )}
      </div>
    </DashboardLayout>
  );
}
