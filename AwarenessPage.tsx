import { AlertTriangle, CheckCircle2, Lock, MailWarning, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { DashboardLayout } from '../layouts/DashboardLayout';

const ATTACK_TYPES = [
  {
    title: 'Deceptive Email Phishing',
    description:
      'Mass-distributed emails impersonating banks, cloud storage, or delivery couriers to trick recipients into entering credentials on lookalike pages.',
  },
  {
    title: 'Spear Phishing & Whaling',
    description:
      'Targeted attacks tailored to specific employees or executives using public LinkedIn, vendor, or internal project details to establish false authority.',
  },
  {
    title: 'Clone Phishing',
    description:
      'Attackers duplicate a real notification or invoice previously received by the target and replace legitimate links or attachments with malicious payloads.',
  },
  {
    title: 'Smishing & Quishing (SMS / QR)',
    description:
      'Malicious links delivered via text messages or printed QR codes, bypassing desktop email gateways and taking advantage of smaller mobile address bars.',
  },
  {
    title: 'Adversary-in-the-Middle (AiTM)',
    description:
      'Reverse-proxy phishing kits intercept both login credentials and one-time MFA session cookies in real time when a user logs into a fake domain.',
  },
  {
    title: 'IDN Homograph Spoofing',
    description:
      'Domains constructed with visually identical Unicode characters (encoded as xn-- Punycode) to mimic trusted brands like financial or SaaS portals.',
  },
];

const WARNING_SIGNS = [
  'Urgent threats of account suspension, unauthorized wire transfers, or expiring passwords demanding immediate clicks.',
  'Mismatched sender email domains (e.g., support@billing-paypal-alerts.xyz instead of paypal.com).',
  'URLs placing trusted brand names in subdomains before an unrelated root domain (paypal.com.verify-login.top).',
  'Links pointing to raw IP addresses, URL shorteners, or unexpected cross-domain redirects.',
  'Requests for recovery codes, MFA tokens, gift cards, or sensitive credentials over unencrypted HTTP.',
];

const SAFETY_PRACTICES = [
  'Always inspect the registrable domain immediately before the first single "/" in the address bar.',
  'Use a password manager: autofill refuses to populate credentials on lookalike or misspelled domains.',
  'Enable phishing-resistant FIDO2/WebAuthn hardware keys or passkeys wherever supported.',
  'Navigate to banking, payroll, and cloud accounts via saved bookmarks rather than email or SMS links.',
  'Scan unfamiliar URLs with PhishGuard before opening them in a browser.',
];

export default function AwarenessPage() {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <DashboardLayout
      title="Security Awareness"
      subtitle="Practical guidance on recognizing phishing tactics and verifying website authenticity"
    >
      <div className="space-y-8">
        {/* What Is Phishing & Visual Anatomy */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          <div className="lg:col-span-7 bg-[#0D1322] border border-slate-800/80 rounded-xl p-6 sm:p-8 flex flex-col justify-between">
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-medium text-blue-400">
                <MailWarning className="w-4 h-4" aria-hidden="true" />
                <span>Fundamentals</span>
              </div>
              <h2 className="text-2xl font-semibold text-slate-100 tracking-tight">
                What Is Phishing?
              </h2>
              <p className="text-sm sm:text-base text-slate-300 leading-relaxed">
                Phishing is a social-engineering attack in which adversaries disguise fraudulent
                websites, emails, or messages as trusted institutions to steal login credentials,
                session tokens, financial details, or corporate access.
              </p>
              <p className="text-sm text-slate-400 leading-relaxed">
                Modern phishing sites frequently obtain valid HTTPS certificates (such as free
                automated TLS) so a padlock icon alone no longer guarantees legitimacy. Defenders
                must verify the exact domain name, registration age, and redirect behavior.
              </p>
            </div>

            <div className="mt-6 pt-5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
              <div className="text-xs text-slate-400">
                Have a suspicious link right now?
              </div>
              <Link
                to="/scanner"
                className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
              >
                Inspect URL in Scanner
              </Link>
            </div>
          </div>

          <div className="lg:col-span-5 bg-[#0D1322] border border-slate-800/80 rounded-xl overflow-hidden flex flex-col">
            <div className="flex-1 bg-[#080D1A] flex items-center justify-center min-h-[220px]">
              {!imgFailed ? (
                <img
                  src="/src/assets/images/awareness_phishing_guide_1796570292761.jpg"
                  alt="Technical diagram showing URL structure verification and padlock inspection"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="p-8 text-center space-y-2">
                  <Lock className="w-10 h-10 text-blue-400 mx-auto" aria-hidden="true" />
                  <div className="text-sm font-medium text-slate-200">
                    URL Anatomy Verification
                  </div>
                </div>
              )}
            </div>
            <div className="p-5 border-t border-slate-800/80 space-y-2">
              <div className="text-xs font-medium text-slate-300">How to Read a Deceptive URL</div>
              <div className="p-3 rounded-lg bg-[#080D1A] border border-slate-800 font-mono text-xs break-all">
                <span className="text-slate-500">https://</span>
                <span className="text-amber-400">accounts.google.com</span>
                <span className="text-slate-400">.</span>
                <span className="text-red-400 font-semibold">verify-session-login.xyz</span>
                <span className="text-slate-500">/auth</span>
              </div>
              <p className="text-xs text-slate-400">
                The real destination owner is always the domain immediately before the first{' '}
                <code className="text-slate-200">/</code> — here,{' '}
                <code className="text-red-400">verify-session-login.xyz</code>, not Google.
              </p>
            </div>
          </div>
        </section>

        {/* Types of Phishing Attacks */}
        <section className="space-y-4">
          <h2 className="text-xl font-semibold text-slate-100">Common Phishing Attack Types</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {ATTACK_TYPES.map((item) => (
              <div
                key={item.title}
                className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-5"
              >
                <h3 className="text-sm font-semibold text-slate-100">{item.title}</h3>
                <p className="mt-2 text-xs sm:text-sm text-slate-400 leading-relaxed">
                  {item.description}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* Warning Signs & Stay Safe */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center gap-2 mb-4">
              <AlertTriangle className="w-4 h-4 text-amber-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Phishing Warning Signs
              </h2>
            </div>
            <ul className="space-y-3">
              {WARNING_SIGNS.map((sign, i) => (
                <li key={i} className="flex items-start gap-2.5 text-sm text-slate-300 leading-relaxed">
                  <span className="font-mono text-xs text-amber-400 mt-1 shrink-0">0{i + 1}</span>
                  <span>{sign}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center gap-2 mb-4">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                How to Stay Safe Online
              </h2>
            </div>
            <ul className="space-y-3">
              {SAFETY_PRACTICES.map((tip, i) => (
                <li key={i} className="flex items-start gap-2.5 text-sm text-slate-300 leading-relaxed">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-1 shrink-0" aria-hidden="true" />
                  <span>{tip}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </DashboardLayout>
  );
}
