import {
  ArrowRight,
  BookOpen,
  Globe,
  Lock,
  Radar,
  Search,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ScanReportView } from '../components/ScanReportView';
import { useAuth } from '../hooks/useAuth';
import { api, extractApiError } from '../services/api';
import { PublicStats, ScanAnalysisResponse } from '../types/phishguard';

export default function LandingPage() {
  const { user } = useAuth();
  const [urlInput, setUrlInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanAnalysisResponse | null>(null);
  const [stats, setStats] = useState<PublicStats | null>(null);
  const [heroImgFailed, setHeroImgFailed] = useState(false);

  const loadStats = async () => {
    try {
      const res = await api.get<PublicStats>('/scans/public-stats');
      setStats(res.data);
    } catch {
      // keep null if unavailable
    }
  };

  useEffect(() => {
    loadStats();
  }, []);

  const handleHeroScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setScanError('Enter a website URL (for example, https://example.com) to begin analysis.');
      return;
    }

    setScanning(true);
    setScanError(null);
    try {
      const res = await api.post<ScanAnalysisResponse>('/scans/analyze', { url: trimmed });
      setScanResult(res.data);
      loadStats();
    } catch (err) {
      setScanError(extractApiError(err, 'Unable to inspect that URL.'));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex flex-col">
      {/* Strict 3-Zone Top Bar */}
      <header className="border-b border-slate-800/80 bg-[#070B14]/90 backdrop-blur-sm sticky top-0 z-40">
        <div className="max-w-[1280px] mx-auto h-16 px-4 sm:px-8 flex items-center justify-between gap-8">
          <Link
            to="/"
            className="flex items-center gap-2.5 text-slate-100 font-semibold tracking-tight whitespace-nowrap shrink-0"
          >
            <Shield className="w-5 h-5 text-blue-500" aria-hidden="true" />
            <span className="font-display text-lg">PhishGuard</span>
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
            <Link
              to="/scanner"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              URL Scanner
            </Link>
            <Link
              to="/threat-intel"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Threat Intel
            </Link>
            <Link
              to="/awareness"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Awareness
            </Link>
            <a
              href="#how-it-works"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              How It Works
            </a>
          </nav>

          <div className="shrink-0">
            <Link
              to={user ? '/dashboard' : '/auth'}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs sm:text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <span>{user ? 'Dashboard' : 'Sign In'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Split */}
        <section className="max-w-[1280px] mx-auto px-4 sm:px-8 pt-12 pb-12 lg:pt-16 lg:pb-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
            <div className="lg:col-span-7 flex flex-col justify-center">
              <p className="text-xs font-medium text-blue-400 tracking-wide mb-3">
                Explainable URL Threat Inspection
              </p>
              <h1
                className="font-display font-bold text-slate-50 tracking-tight leading-[1.12] max-w-2xl"
                style={{ fontSize: 'clamp(2.1rem, 4vw, 3.35rem)', textWrap: 'balance' }}
              >
                Stay One Step Ahead of Phishing Attacks
              </h1>
              <p className="mt-4 text-base text-slate-300 leading-relaxed max-w-xl">
                Inspect suspicious links in seconds before opening them. PhishGuard evaluates
                domain authenticity, TLS certificates, RDAP registration age, redirect chains, and
                live threat intelligence feeds with transparent, explainable risk scoring.
              </p>

              {/* Hero URL Scanner Form */}
              <form onSubmit={handleHeroScan} className="mt-8 max-w-2xl">
                <div className="flex flex-col sm:flex-row gap-3">
                  <div className="relative flex-1">
                    <Search
                      className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                      aria-hidden="true"
                    />
                    <input
                      type="text"
                      value={urlInput}
                      onChange={(e) => setUrlInput(e.target.value)}
                      placeholder="Enter website URL (e.g. https://example.com)"
                      aria-label="Website URL to scan"
                      className="w-full h-12 pl-10 pr-4 bg-[#0D1322] border border-slate-700/90 focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-500"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={scanning}
                    className="h-12 px-6 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {scanning ? 'Scanning...' : 'Scan Website'}
                  </button>
                </div>
                {scanError && (
                  <p className="mt-2.5 text-xs text-red-400" role="alert">
                    {scanError}
                  </p>
                )}
                <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <span>Try sample:</span>
                  <button
                    type="button"
                    onClick={() => setUrlInput('https://example.com')}
                    className="text-slate-300 hover:text-blue-400 underline underline-offset-4 cursor-pointer"
                  >
                    example.com
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => setUrlInput('http://paypal-secure-verify.xyz/login/account')}
                    className="text-slate-300 hover:text-blue-400 underline underline-offset-4 cursor-pointer"
                  >
                    Suspicious phishing pattern
                  </button>
                </div>
              </form>
            </div>

            <div className="lg:col-span-5 flex">
              <div className="w-full rounded-xl overflow-hidden border border-slate-800/80 bg-[#0D1322] flex items-center justify-center min-h-[260px]">
                {!heroImgFailed ? (
                  <img
                    src="/src/assets/images/hero_security_mesh_1796570291992.jpg"
                    alt="PhishGuard cybersecurity threat inspection shield"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="p-8 text-center space-y-3">
                    <ShieldCheck className="w-12 h-12 text-blue-500 mx-auto" aria-hidden="true" />
                    <div className="text-sm font-medium text-slate-200">
                      Multi-Layer URL Inspection
                    </div>
                    <p className="text-xs text-slate-400 max-w-xs mx-auto">
                      Lexical pattern checks, TLS certificate verification, RDAP age lookup, and
                      SSRF-safe redirect tracing.
                    </p>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Inline Live Scan Report */}
          {scanResult && (
            <div className="mt-10 pt-8 border-t border-slate-800/80">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-lg font-semibold text-slate-100">Live Inspection Result</h2>
                <button
                  type="button"
                  onClick={() => setScanResult(null)}
                  className="text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  Dismiss Report
                </button>
              </div>
              <ScanReportView report={scanResult} />
            </div>
          )}

          {/* Full-Width 4-Column Database Statistics Strip */}
          <div className="mt-12 grid grid-cols-2 lg:grid-cols-4 border border-slate-800/80 bg-[#0D1322] rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-800/80">
            <div className="p-6">
              <div className="text-xs text-slate-400">Websites Scanned</div>
              <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
                {stats ? stats.totalScans.toLocaleString() : '—'}
              </div>
              <div className="mt-1 text-xs text-slate-500">Recorded in database</div>
            </div>
            <div className="p-6">
              <div className="text-xs text-slate-400">Phishing Threats Detected</div>
              <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-red-400">
                {stats ? stats.threatsDetected.toLocaleString() : '—'}
              </div>
              <div className="mt-1 text-xs text-slate-500">High-risk URLs flagged</div>
            </div>
            <div className="p-6">
              <div className="text-xs text-slate-400">Safe Websites Verified</div>
              <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
                {stats ? stats.safeWebsites.toLocaleString() : '—'}
              </div>
              <div className="mt-1 text-xs text-slate-500">Low-risk verdicts</div>
            </div>
            <div className="p-6">
              <div className="text-xs text-slate-400">Verified Threat Reports</div>
              <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-blue-400">
                {stats ? stats.verifiedReports.toLocaleString() : '—'}
              </div>
              <div className="mt-1 text-xs text-slate-500">Reviewed submissions</div>
            </div>
          </div>
        </section>

        {/* Core Capabilities */}
        <section className="border-t border-slate-800/70 bg-[#090E1A]">
          <div className="max-w-[1280px] mx-auto px-4 sm:px-8 py-16">
            <div className="max-w-2xl mb-10">
              <h2 className="text-2xl sm:text-3xl font-semibold text-slate-100 tracking-tight">
                Transparent Multi-Layer Detection
              </h2>
              <p className="mt-2 text-sm sm:text-base text-slate-400">
                Every verdict combines deterministic structural analysis, live network signals,
                and external threat feeds without opaque black-box guesswork.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
                <div className="flex items-center gap-3 mb-3">
                  <Terminal className="w-5 h-5 text-blue-400" aria-hidden="true" />
                  <h3 className="text-base font-semibold text-slate-100">
                    01. Lexical & Homograph Inspection
                  </h3>
                </div>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Detects brand impersonation, Levenshtein typosquatting, Punycode IDN spoofing,
                  raw IP hostnames, embedded credential tricks, and high-risk top-level domains.
                </p>
              </div>

              <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
                <div className="flex items-center gap-3 mb-3">
                  <Lock className="w-5 h-5 text-blue-400" aria-hidden="true" />
                  <h3 className="text-base font-semibold text-slate-100">
                    02. Live TLS & RDAP Domain Verification
                  </h3>
                </div>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Performs live TLS certificate chain validation, issuer inspection, and public RDAP
                  registration age queries to spot newly spun-up disposable attack domains.
                </p>
              </div>

              <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
                <div className="flex items-center gap-3 mb-3">
                  <Globe className="w-5 h-5 text-blue-400" aria-hidden="true" />
                  <h3 className="text-base font-semibold text-slate-100">
                    03. SSRF-Hardened Redirect Tracing
                  </h3>
                </div>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Traces HTTP redirects hop-by-hop with strict private IP, loopback, and metadata
                  address blocking so hidden cross-domain redirects are exposed safely.
                </p>
              </div>

              <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
                <div className="flex items-center gap-3 mb-3">
                  <Radar className="w-5 h-5 text-blue-400" aria-hidden="true" />
                  <h3 className="text-base font-semibold text-slate-100">
                    04. Threat Intelligence Feed Correlation
                  </h3>
                </div>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Cross-references OpenPhish live feeds, PhishGuard verified community reports, and
                  optional Google Safe Browsing / PhishTank API lookups.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section id="how-it-works" className="border-t border-slate-800/70">
          <div className="max-w-[1280px] mx-auto px-4 sm:px-8 py-16">
            <div className="max-w-2xl mb-10">
              <h2 className="text-2xl sm:text-3xl font-semibold text-slate-100 tracking-tight">
                How URL Inspection Works
              </h2>
              <p className="mt-2 text-sm sm:text-base text-slate-400">
                Submitted links are never executed or rendered in your browser.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="border border-slate-800/80 bg-[#0D1322] rounded-xl p-6">
                <div className="text-xs font-mono text-blue-400 mb-2">Step 01</div>
                <h3 className="text-base font-semibold text-slate-100">
                  Submit & Sanitize URL
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  The engine parses scheme, host, and path syntax while rejecting dangerous protocols
                  and internal network ranges before any outbound connection occurs.
                </p>
              </div>
              <div className="border border-slate-800/80 bg-[#0D1322] rounded-xl p-6">
                <div className="text-xs font-mono text-blue-400 mb-2">Step 02</div>
                <h3 className="text-base font-semibold text-slate-100">
                  Inspect Signals & Threat Feeds
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Lexical indicators, DNS A/AAAA resolution, TLS certificate trust, RDAP age,
                  and configured threat feeds are evaluated in parallel.
                </p>
              </div>
              <div className="border border-slate-800/80 bg-[#0D1322] rounded-xl p-6">
                <div className="text-xs font-mono text-blue-400 mb-2">Step 03</div>
                <h3 className="text-base font-semibold text-slate-100">
                  Review Explainable Verdict
                </h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Receive a 0–100 risk score, Safe / Suspicious / Phishing classification, signal
                  weights, and concrete remediation steps.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Security Awareness Preview */}
        <section className="border-t border-slate-800/70 bg-[#090E1A]">
          <div className="max-w-[1280px] mx-auto px-4 sm:px-8 py-16 flex flex-col md:flex-row items-start md:items-center justify-between gap-8">
            <div className="max-w-2xl">
              <div className="flex items-center gap-2 text-xs font-medium text-blue-400 mb-2">
                <BookOpen className="w-4 h-4" aria-hidden="true" />
                <span>Security Awareness Center</span>
              </div>
              <h2 className="text-2xl font-semibold text-slate-100 tracking-tight">
                Train Your Team to Spot Deceptive Links
              </h2>
              <p className="mt-2 text-sm sm:text-base text-slate-400 leading-relaxed">
                Explore practical guides on spear phishing, clone phishing, homograph URL tricks,
                and everyday verification habits.
              </p>
            </div>
            <div className="flex flex-wrap gap-3 shrink-0">
              <Link
                to="/awareness"
                className="px-5 py-2.5 text-sm font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg transition-colors whitespace-nowrap"
              >
                Read Security Guide
              </Link>
              <Link
                to={user ? '/scanner' : '/auth'}
                className="px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap"
              >
                {user ? 'Open URL Scanner' : 'Create Free Account'}
              </Link>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-800/80 bg-[#070B14]">
        <div className="max-w-[1280px] mx-auto px-4 sm:px-8 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-slate-500">
          <div className="flex items-center gap-2 text-slate-300 font-medium">
            <Shield className="w-4 h-4 text-blue-500" aria-hidden="true" />
            <span>PhishGuard Threat Detection Platform</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <Link to="/scanner" className="hover:text-slate-300 transition-colors">
              URL Scanner
            </Link>
            <Link to="/threat-intel" className="hover:text-slate-300 transition-colors">
              Threat Intelligence
            </Link>
            <Link to="/awareness" className="hover:text-slate-300 transition-colors">
              Security Awareness
            </Link>
            <Link to="/auth" className="hover:text-slate-300 transition-colors">
              Sign In
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
