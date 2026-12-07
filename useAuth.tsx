import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, setAuthToken } from '../services/api';
import { User, UserSettings } from '../types/phishguard';

interface AuthContextValue {
  user: User | null;
  settings: UserSettings | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<User>;
  register: (name: string, email: string, password: string) => Promise<User>;
  claimAdmin: (payload: {
    name: string;
    email: string;
    password: string;
    passcode?: string;
  }) => Promise<User>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  setUser: React.Dispatch<React.SetStateAction<User | null>>;
  setSettings: React.Dispatch<React.SetStateAction<UserSettings | null>>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [settings, setSettings] = useState<UserSettings | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    try {
      const res = await api.get<{ user: User; settings: UserSettings }>('/auth/me');
      setUser(res.data.user);
      setSettings(res.data.settings);
    } catch {
      setUser(null);
      setSettings(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const login = async (email: string, password: string): Promise<User> => {
    const res = await api.post<{ token: string; user: User }>('/auth/login', { email, password });
    setAuthToken(res.data.token);
    setUser(res.data.user);
    await refreshSession();
    return res.data.user;
  };

  const register = async (name: string, email: string, password: string): Promise<User> => {
    const res = await api.post<{ token: string; user: User }>('/auth/register', {
      name,
      email,
      password,
    });
    setAuthToken(res.data.token);
    setUser(res.data.user);
    await refreshSession();
    return res.data.user;
  };

  const claimAdmin = async (payload: {
    name: string;
    email: string;
    password: string;
    passcode?: string;
  }): Promise<User> => {
    const res = await api.post<{ token: string; user: User }>('/auth/admin-claim', payload);
    setAuthToken(res.data.token);
    setUser(res.data.user);
    await refreshSession();
    return res.data.user;
  };

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      setAuthToken(null);
      setUser(null);
      setSettings(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        settings,
        loading,
        login,
        register,
        claimAdmin,
        logout,
        refreshSession,
        setUser,
        setSettings,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
