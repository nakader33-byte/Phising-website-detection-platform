import { ArrowLeft, KeyRound, Lock, Mail, Shield, ShieldAlert, User as UserIcon } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { api, extractApiError } from '../services/api';

type AuthMode = 'login' | 'register' | 'forgot' | 'reset' | 'admin-claim';

export default function AuthPage() {
  const { user, login, register, claimAdmin } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTarget = (location.state as { from?: string } | null)?.from || '/dashboard';

  const [mode, setMode] = useState<AuthMode>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [adminPasscode, setAdminPasscode] = useState('');
  const [adminStatus, setAdminStatus] = useState<{
    hasAdmin: boolean;
    passcodeConfigured: boolean;
  } | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (user) {
      navigate(redirectTarget, { replace: true });
    }
  }, [user, navigate, redirectTarget]);

  useEffect(() => {
    api
      .get<{ hasAdmin: boolean; passcodeConfigured: boolean }>('/auth/admin-status')
      .then((res) => setAdminStatus(res.data))
      .catch(() => undefined);
  }, []);

  const clearFeedback = () => {
    setError(null);
    setNotice(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setSubmitting(true);

    try {
      if (mode === 'login') {
        await login(email, password);
        navigate(redirectTarget, { replace: true });
      } else if (mode === 'register') {
        await register(name, email, password);
        navigate('/dashboard', { replace: true });
      } else if (mode === 'admin-claim') {
        await claimAdmin({
          name,
          email,
          password,
          passcode: adminStatus?.passcodeConfigured ? adminPasscode : undefined,
        });
        navigate('/admin', { replace: true });
      } else if (mode === 'forgot') {
        const res = await api.post<{ message: string }>('/auth/forgot-password', { email });
        setNotice(res.data.message);
      } else if (mode === 'reset') {
        const res = await api.post<{ message: string }>('/auth/reset-password', {
          token: resetToken,
          newPassword: password,
        });
        setNotice(res.data.message);
        setMode('login');
        setPassword('');
      }
    } catch (err) {
      setError(extractApiError(err, 'Authentication failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  const showAdminSetupTab = adminStatus && (!adminStatus.hasAdmin || adminStatus.passcodeConfigured);

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto space-y-6">
        <div className="flex items-center justify-between">
          <Link
            to="/"
            className="inline-flex items-center gap-2 text-xs text-slate-400 hover:text-slate-200 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to Home</span>
          </Link>
          <div className="flex items-center gap-2 text-slate-100 font-semibold">
            <Shield className="w-4 h-4 text-blue-500" aria-hidden="true" />
            <span className="font-display text-sm">PhishGuard</span>
          </div>
        </div>

        <div className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6 sm:p-8">
          <div className="mb-6">
            <h1 className="text-xl font-semibold text-slate-100">
              {mode === 'login' && 'Sign in to your account'}
              {mode === 'register' && 'Create a PhishGuard account'}
              {mode === 'forgot' && 'Reset your password'}
              {mode === 'reset' && 'Set a new password'}
              {mode === 'admin-claim' && 'Initial Administrator Setup'}
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              {mode === 'login' && 'Access your URL scan history, analytics, and threat reports.'}
              {mode === 'register' && 'Store scan history and monitor suspicious domains securely.'}
              {mode === 'forgot' && 'Request a secure password reset token for your account.'}
              {mode === 'reset' && 'Enter your reset token and choose a strong new password.'}
              {mode === 'admin-claim' &&
                'Claim the initial administrator role for this PhishGuard deployment.'}
            </p>
          </div>

          {/* Primary Mode Segmented Control */}
          {(mode === 'login' || mode === 'register' || mode === 'admin-claim') && (
            <div className="grid grid-cols-2 gap-1 p-1 bg-[#080D1A] border border-slate-800/80 rounded-lg mb-6">
              <button
                type="button"
                onClick={() => {
                  clearFeedback();
                  setMode('login');
                }}
                className={`py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  mode === 'login'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  clearFeedback();
                  setMode('register');
                }}
                className={`py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  mode === 'register'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>
          )}

          {error && (
            <div
              className="mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300"
              role="alert"
            >
              {error}
            </div>
          )}

          {notice && (
            <div className="mb-4 p-3 rounded-lg bg-blue-500/10 border border-blue-500/30 text-xs text-blue-200">
              {notice}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {(mode === 'register' || mode === 'admin-claim') && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name
                </label>
                <div className="relative">
                  <UserIcon
                    className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                  />
                </div>
              </div>
            )}

            {mode !== 'reset' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Email Address
                </label>
                <div className="relative">
                  <Mail
                    className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@company.com"
                    className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                  />
                </div>
              </div>
            )}

            {mode === 'reset' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Reset Token
                </label>
                <div className="relative">
                  <KeyRound
                    className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    required
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    placeholder="Paste reset token"
                    className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-600"
                  />
                </div>
              </div>
            )}

            {mode !== 'forgot' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  {mode === 'reset' ? 'New Password' : 'Password'}
                </label>
                <div className="relative">
                  <Lock
                    className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="password"
                    required
                    minLength={mode === 'login' ? 1 : 8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      mode === 'login' ? 'Enter password' : 'Min 8 chars, letter + number'
                    }
                    className="w-full h-10 pl-9 pr-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                  />
                </div>
              </div>
            )}

            {mode === 'admin-claim' && adminStatus?.passcodeConfigured && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Administrator Passcode
                </label>
                <input
                  type="password"
                  required
                  value={adminPasscode}
                  onChange={(e) => setAdminPasscode(e.target.value)}
                  placeholder="Configured server passcode"
                  className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full h-10 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors cursor-pointer"
            >
              {submitting
                ? 'Processing...'
                : mode === 'login'
                  ? 'Sign In'
                  : mode === 'register'
                    ? 'Create Account'
                    : mode === 'admin-claim'
                      ? 'Create Administrator Account'
                      : mode === 'forgot'
                        ? 'Request Reset'
                        : 'Update Password'}
            </button>
          </form>

          <div className="mt-5 pt-4 border-t border-slate-800/70 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            {mode === 'login' && (
              <>
                <button
                  type="button"
                  onClick={() => {
                    clearFeedback();
                    setMode('forgot');
                  }}
                  className="hover:text-blue-400 cursor-pointer"
                >
                  Forgot password?
                </button>
                <button
                  type="button"
                  onClick={() => {
                    clearFeedback();
                    setMode('reset');
                  }}
                  className="hover:text-blue-400 cursor-pointer"
                >
                  Have a reset token?
                </button>
              </>
            )}
            {(mode === 'forgot' || mode === 'reset' || mode === 'admin-claim') && (
              <button
                type="button"
                onClick={() => {
                  clearFeedback();
                  setMode('login');
                }}
                className="hover:text-blue-400 cursor-pointer"
              >
                Return to Sign In
              </button>
            )}
          </div>

          {showAdminSetupTab && mode !== 'admin-claim' && (
            <div className="mt-4 pt-4 border-t border-slate-800/70">
              <button
                type="button"
                onClick={() => {
                  clearFeedback();
                  setMode('admin-claim');
                }}
                className="w-full flex items-center justify-center gap-2 py-2 px-3 rounded-lg border border-slate-700/80 hover:border-blue-500/50 text-xs font-medium text-slate-300 hover:text-white transition-colors cursor-pointer"
              >
                <ShieldAlert className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                <span>First-Run: Claim Initial Administrator</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
