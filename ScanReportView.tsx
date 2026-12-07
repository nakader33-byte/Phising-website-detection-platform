import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Globe,
  Info,
  Link2,
  Lock,
  LockOpen,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScanAnalysisResponse } from '../types/phishguard';
import { getRiskBarColor, getRiskTextColor, StatusIndicator } from './StatusIndicator';

interface ScanReportViewProps {
  report: ScanAnalysisResponse;
  onReportThreat?: (url: string) => void;
}

export function ScanReportView({ report, onReportThreat }: ScanReportViewProps) {
  const urlDisplay = report.normalizedUrl || report.scannedUrl || report.submittedUrl || '';
  const features = report.analyzedFeatures;

  return (
    <div className="space-y-6">
      {/* Primary Verdict Header */}
      <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
              <span>Classification Report</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Confidence {report.confidence}%
              </span>
              {report.scanDate && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {new Date(report.scanDate).toLocaleString()}
                  </span>
                </>
              )}
            </div>

            <div className="flex items-center gap-3">
              <StatusIndicator classification={report.classification} size="lg" />
            </div>

            <p className="font-mono text-sm text-slate-200 break-all pt-1">
              {urlDisplay}
            </p>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
              <span>Host: <strong className="text-slate-200 font-mono">{report.domain}</strong></span>
              {report.registrableDomain && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Root Domain: <strong className="text-slate-200 font-mono">{report.registrableDomain}</strong></span>
                </>
              )}
            </div>
          </div>

          <div className="lg:w-72 shrink-0 bg-[#080D1A] border border-slate-800/80 rounded-lg p-5">
            <div className="flex items-baseline justify-between mb-2">
              <span className="text-xs font-medium text-slate-400">Risk Score</span>
              <span className={`text-3xl font-semibold font-mono tabular-nums ${getRiskTextColor(report.classification)}`}>
                {report.riskScore}
                <span className="text-sm text-slate-500 font-normal"> / 100</span>
              </span>
            </div>
            <div className="w-full h-2 bg-slate-800 rounded-sm overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${getRiskBarColor(report.classification)}`}
                style={{ width: `${Math.min(100, Math.max(2, report.riskScore))}%` }}
              />
            </div>
            <div className="flex justify-between text-[11px] text-slate-500 font-mono mt-2">
              <span>0 Safe</span>
              <span>30 Caution</span>
              <span>65+ Phishing</span>
            </div>
          </div>
        </div>

        {onReportThreat && report.classification !== 'Safe' && (
          <div className="mt-5 pt-4 border-t border-slate-800/70 flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-400">
              Believe this URL is actively targeting users? Submit it to the PhishGuard Threat Intelligence review queue.
            </p>
            <button
              type="button"
              onClick={() => onReportThreat(urlDisplay)}
              className="px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Report Threat URL
            </button>
          </div>
        )}
      </div>

      {/* Key Technical Telemetry Grid */}
      {features && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {/* SSL/HTTPS */}
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-slate-400">SSL / HTTPS Status</span>
              {features.ssl.httpsEnabled && features.ssl.valid ? (
                <Lock className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              ) : (
                <LockOpen className="w-4 h-4 text-amber-400" aria-hidden="true" />
              )}
            </div>
            <div className="text-sm font-semibold text-slate-100">
              {!features.ssl.httpsEnabled
                ? 'Unencrypted HTTP'
                : features.ssl.checked
                  ? features.ssl.valid
                    ? 'Valid TLS Certificate'
                    : 'Untrusted / Invalid TLS'
                  : 'TLS Check Unreachable'}
            </div>
            <div className="mt-2 space-y-1 text-xs text-slate-400">
              {features.ssl.issuer && <div className="truncate">Issuer: {features.ssl.issuer}</div>}
              {features.ssl.daysUntilExpiry !== null && (
                <div className="font-mono tabular-nums">
                  Expires in {features.ssl.daysUntilExpiry} days
                </div>
              )}
              {features.ssl.authorizationError && (
                <div className="text-amber-400/90">{features.ssl.authorizationError}</div>
              )}
            </div>
          </div>

          {/* Domain Age */}
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-slate-400">Domain Age (RDAP)</span>
              <Clock className="w-4 h-4 text-blue-400" aria-hidden="true" />
            </div>
            <div className="text-sm font-semibold text-slate-100 font-mono tabular-nums">
              {features.domainAge.ageDays !== null
                ? `${features.domainAge.ageDays.toLocaleString()} days`
                : 'Unavailable'}
            </div>
            <div className="mt-2 space-y-1 text-xs text-slate-400">
              {features.domainAge.registeredAt && (
                <div className="font-mono tabular-nums">
                  Registered: {new Date(features.domainAge.registeredAt).toLocaleDateString()}
                </div>
              )}
              {features.domainAge.registrar && (
                <div className="truncate">Registrar: {features.domainAge.registrar}</div>
              )}
              <div className="text-slate-500">{features.domainAge.statusNote}</div>
            </div>
          </div>

          {/* DNS & IP */}
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-slate-400">DNS & IP Analysis</span>
              <Network className="w-4 h-4 text-blue-400" aria-hidden="true" />
            </div>
            <div className="text-sm font-semibold text-slate-100">
              {features.lexical.usesIpAddress
                ? 'Raw IP Host Detected'
                : features.dns.resolved
                  ? 'Public DNS Resolved'
                  : 'DNS Unresolved'}
            </div>
            <div className="mt-2 space-y-1 text-xs text-slate-400 font-mono tabular-nums">
              {features.dns.publicIps.length > 0 ? (
                <div className="truncate">IP: {features.dns.publicIps.slice(0, 2).join(', ')}</div>
              ) : (
                <div className="text-slate-500 font-sans">{features.dns.error || 'No A/AAAA record'}</div>
              )}
              <div>
                Subdomains: {features.lexical.subdomainDepth} · Entropy: {features.lexical.domainEntropy}
              </div>
            </div>
          </div>

          {/* Redirect Analysis */}
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-slate-400">Redirect Trace</span>
              <Link2 className="w-4 h-4 text-blue-400" aria-hidden="true" />
            </div>
            <div className="text-sm font-semibold text-slate-100 font-mono tabular-nums">
              {features.redirects.reachable
                ? `${features.redirects.hopCount} hop${features.redirects.hopCount === 1 ? '' : 's'}`
                : 'Not Reachable'}
            </div>
            <div className="mt-2 space-y-1 text-xs text-slate-400">
              <div>
                {features.redirects.crossDomainRedirect ? (
                  <span className="text-amber-400 font-medium">Cross-domain redirect detected</span>
                ) : (
                  <span>No cross-domain redirect</span>
                )}
              </div>
              {features.redirects.error && (
                <div className="text-slate-500">{features.redirects.error}</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Detection Reasons & Recommendations Split */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Detection Findings */}
        <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
          <h3 className="text-base font-semibold text-slate-100 mb-4">
            Detection Findings ({report.detectionReasons.length})
          </h3>
          <div className="divide-y divide-slate-800/70">
            {report.detectionReasons.map((reason, idx) => (
              <div key={`${reason.code}-${idx}`} className="py-3.5 first:pt-0 last:pb-0">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5">
                    {reason.weight === 0 ? (
                      <ShieldCheck className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" aria-hidden="true" />
                    ) : reason.severity === 'critical' || reason.severity === 'high' ? (
                      <ShieldAlert className="w-4 h-4 text-red-400 mt-0.5 shrink-0" aria-hidden="true" />
                    ) : (
                      <AlertCircle className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" aria-hidden="true" />
                    )}
                    <div>
                      <div className="text-sm font-medium text-slate-100">{reason.title}</div>
                      <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                        {reason.description}
                      </p>
                    </div>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
                    {reason.weight > 0 ? `+${reason.weight} pts` : '0 pts'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Security Recommendations */}
        <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
          <h3 className="text-base font-semibold text-slate-100 mb-4">
            Security Recommendations
          </h3>
          <ul className="space-y-3">
            {report.recommendations.map((rec, idx) => (
              <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-300 leading-relaxed">
                <CheckCircle2 className="w-4 h-4 text-blue-400 mt-1 shrink-0" aria-hidden="true" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>

          {features && (
            <div className="mt-6 pt-5 border-t border-slate-800/70">
              <h4 className="text-xs font-semibold text-slate-400 mb-3">
                URL Lexical Metrics
              </h4>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <span className="text-slate-500">URL Length</span>
                  <div className="font-mono tabular-nums text-slate-200 mt-0.5">
                    {features.lexical.urlLength} chars
                  </div>
                </div>
                <div>
                  <span className="text-slate-500">Hyphens / Dots</span>
                  <div className="font-mono tabular-nums text-slate-200 mt-0.5">
                    {features.lexical.hyphenCountInDomain} / {features.lexical.dotCountInHost}
                  </div>
                </div>
                <div>
                  <span className="text-slate-500">Punycode / @</span>
                  <div className="font-mono text-slate-200 mt-0.5">
                    {features.lexical.isPunycode ? 'Yes' : 'No'} / {features.lexical.hasAtSymbol ? 'Yes' : 'No'}
                  </div>
                </div>
                <div>
                  <span className="text-slate-500">Shortener</span>
                  <div className="font-mono text-slate-200 mt-0.5">
                    {features.lexical.isUrlShortener ? 'Detected' : 'No'}
                  </div>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-500">Suspicious Keywords</span>
                  <div className="font-mono text-slate-200 mt-0.5 truncate">
                    {features.lexical.suspiciousKeywords.length > 0
                      ? features.lexical.suspiciousKeywords.join(', ')
                      : 'None detected'}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Threat Feeds & Redirect Chain */}
      {features && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <h3 className="text-base font-semibold text-slate-100 mb-4 flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <span>Threat Intelligence Checks</span>
            </h3>
            <div className="divide-y divide-slate-800/70">
              {features.threatFeeds.map((feed) => (
                <div key={feed.source} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
                  <div>
                    <div className="text-sm font-medium text-slate-200">{feed.source}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{feed.details}</div>
                  </div>
                  <span
                    className={`text-xs font-medium shrink-0 ${
                      !feed.configured
                        ? 'text-slate-500'
                        : !feed.checked
                          ? 'text-amber-400'
                          : feed.match
                            ? 'text-red-400'
                            : 'text-emerald-400'
                    }`}
                  >
                    {!feed.configured
                      ? 'Not Configured'
                      : !feed.checked
                        ? 'Unavailable'
                        : feed.match
                          ? 'Flagged'
                          : 'Clean'}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <h3 className="text-base font-semibold text-slate-100 mb-4 flex items-center gap-2">
              <Info className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <span>Engine Transparency & Limitations</span>
            </h3>
            <p className="text-xs text-slate-400 mb-3">
              Scoring Engine: <span className="text-slate-200 font-medium">{features.scoringModel}</span>
            </p>
            {features.redirects.hops.length > 0 && (
              <div className="mb-4 space-y-1.5">
                <div className="text-xs font-medium text-slate-300">Observed HTTP Hops</div>
                {features.redirects.hops.map((hop, i) => (
                  <div key={i} className="text-xs font-mono text-slate-400 truncate">
                    {hop.statusCode} → {hop.url}
                  </div>
                ))}
              </div>
            )}
            {features.limitations.length > 0 ? (
              <ul className="space-y-1.5 text-xs text-slate-400">
                {features.limitations.map((lim, i) => (
                  <li key={i}>· {lim}</li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-emerald-400">
                All configured lexical, DNS, TLS, RDAP, and threat-intelligence layers completed.
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
