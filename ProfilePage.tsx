import { KeyRound, LogOut, Save, Settings, User as UserIcon } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { api, extractApiError } from '../services/api';
import { User, UserSettings } from '../types/phishguard';

export default function ProfilePage() {
  const { user, settings, setUser, setSettings, logout } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState(user?.name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileMsg, setProfileMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [pwSaving, setPwSaving] = useState(false);
  const [pwMsg, setPwMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [notifEnabled, setNotifEnabled] = useState(settings?.notification_enabled ?? true);
  const [highRiskAlerts, setHighRiskAlerts] = useState(settings?.high_risk_alerts ?? true);
  const [autoReport, setAutoReport] = useState(settings?.auto_report_phishing ?? false);
  const [settingsSaving, setSettingsSaving] = useState(false);
  const [settingsMsg, setSettingsMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (user) {
      setName(user.name);
      setEmail(user.email);
    }
    if (settings) {
      setNotifEnabled(settings.notification_enabled);
      setHighRiskAlerts(settings.high_risk_alerts);
      setAutoReport(settings.auto_report_phishing);
    }
  }, [user, settings]);

  const handleUpdateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileSaving(true);
    setProfileMsg(null);
    try {
      const res = await api.put<{ user: User; message: string }>('/profile', {
        name: name.trim(),
        email: email.trim(),
      });
      setUser(res.data.user);
      setProfileMsg({ type: 'ok', text: res.data.message });
    } catch (err) {
      setProfileMsg({ type: 'err', text: extractApiError(err, 'Failed to update profile.') });
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwSaving(true);
    setPwMsg(null);
    try {
      const res = await api.put<{ message: string }>('/profile/password', {
        currentPassword,
        newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setPwMsg({ type: 'ok', text: res.data.message });
    } catch (err) {
      setPwMsg({ type: 'err', text: extractApiError(err, 'Failed to update password.') });
    } finally {
      setPwSaving(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSettingsSaving(true);
    setSettingsMsg(null);
    try {
      const res = await api.put<{ settings: UserSettings; message: string }>('/profile/settings', {
        notification_enabled: notifEnabled,
        high_risk_alerts: highRiskAlerts,
        auto_report_phishing: autoReport,
      });
      setSettings(res.data.settings);
      setSettingsMsg({ type: 'ok', text: res.data.message });
    } catch (err) {
      setSettingsMsg({ type: 'err', text: extractApiError(err, 'Failed to save settings.') });
    } finally {
      setSettingsSaving(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/');
  };

  return (
    <DashboardLayout
      title="Account Profile"
      subtitle="Manage your personal information, password, and detection alert preferences"
    >
      <div className="max-w-4xl space-y-6">
        {/* Account Overview */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Account Role: {user?.role === 'admin' ? 'Administrator' : 'Security Analyst'}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Joined {user?.created_at ? new Date(user.created_at).toLocaleDateString() : '—'}
              </span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100">{user?.name}</h2>
            <p className="text-sm text-slate-400 font-mono">{user?.email}</p>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-red-600/20 hover:text-red-300 border border-slate-700 hover:border-red-500/40 text-slate-200 rounded-lg transition-colors self-start sm:self-auto cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </section>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Update Profile */}
          <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center gap-2 mb-4">
              <UserIcon className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h3 className="text-base font-semibold text-slate-100">Profile Details</h3>
            </div>

            {profileMsg && (
              <div
                className={`mb-4 p-3 rounded-lg border text-xs ${
                  profileMsg.type === 'ok'
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                    : 'bg-red-500/10 border-red-500/30 text-red-300'
                }`}
              >
                {profileMsg.text}
              </div>
            )}

            <form onSubmit={handleUpdateProfile} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name
                </label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={profileSaving}
                className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-xs font-medium rounded-lg transition-colors cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{profileSaving ? 'Saving...' : 'Save Profile'}</span>
              </button>
            </form>
          </section>

          {/* Change Password */}
          <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
            <div className="flex items-center gap-2 mb-4">
              <KeyRound className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <h3 className="text-base font-semibold text-slate-100">Change Password</h3>
            </div>

            {pwMsg && (
              <div
                className={`mb-4 p-3 rounded-lg border text-xs ${
                  pwMsg.type === 'ok'
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                    : 'bg-red-500/10 border-red-500/30 text-red-300'
                }`}
              >
                {pwMsg.text}
              </div>
            )}

            <form onSubmit={handleChangePassword} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Current Password
                </label>
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  New Password
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Min 8 chars, letter + number"
                  className="w-full h-10 px-3 bg-[#080D1A] border border-slate-700/80 focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={pwSaving}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-60 text-slate-100 text-xs font-medium rounded-lg transition-colors cursor-pointer"
              >
                {pwSaving ? 'Updating...' : 'Update Password'}
              </button>
            </form>
          </section>
        </div>

        {/* Account Settings */}
        <section className="bg-[#0D1322] border border-slate-800/80 rounded-xl p-6">
          <div className="flex items-center gap-2 mb-4">
            <Settings className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <h3 className="text-base font-semibold text-slate-100">Security & Alert Settings</h3>
          </div>

          {settingsMsg && (
            <div
              className={`mb-4 p-3 rounded-lg border text-xs ${
                settingsMsg.type === 'ok'
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-red-500/10 border-red-500/30 text-red-300'
              }`}
            >
              {settingsMsg.text}
            </div>
          )}

          <form onSubmit={handleSaveSettings} className="space-y-4">
            <label className="flex items-start justify-between gap-4 py-2 cursor-pointer">
              <div>
                <div className="text-sm font-medium text-slate-200">Security Notifications</div>
                <div className="text-xs text-slate-400">
                  Receive summaries when threat reports you submitted are reviewed.
                </div>
              </div>
              <input
                type="checkbox"
                checked={notifEnabled}
                onChange={(e) => setNotifEnabled(e.target.checked)}
                className="mt-1 h-4 w-4 accent-blue-600"
              />
            </label>

            <label className="flex items-start justify-between gap-4 py-2 border-t border-slate-800/70 cursor-pointer">
              <div>
                <div className="text-sm font-medium text-slate-200">High-Risk Phishing Alerts</div>
                <div className="text-xs text-slate-400">
                  Highlight high-severity detections (score 65+) across your dashboard views.
                </div>
              </div>
              <input
                type="checkbox"
                checked={highRiskAlerts}
                onChange={(e) => setHighRiskAlerts(e.target.checked)}
                className="mt-1 h-4 w-4 accent-blue-600"
              />
            </label>

            <label className="flex items-start justify-between gap-4 py-2 border-t border-slate-800/70 cursor-pointer">
              <div>
                <div className="text-sm font-medium text-slate-200">
                  Auto-Report Confirmed Phishing URLs
                </div>
                <div className="text-xs text-slate-400">
                  Automatically queue high-risk phishing scans (score 65+) into Threat Intelligence review.
                </div>
              </div>
              <input
                type="checkbox"
                checked={autoReport}
                onChange={(e) => setAutoReport(e.target.checked)}
                className="mt-1 h-4 w-4 accent-blue-600"
              />
            </label>

            <div className="pt-2">
              <button
                type="submit"
                disabled={settingsSaving}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-xs font-medium rounded-lg transition-colors cursor-pointer"
              >
                {settingsSaving ? 'Saving...' : 'Save Preferences'}
              </button>
            </div>
          </form>
        </section>
      </div>
    </DashboardLayout>
  );
}
