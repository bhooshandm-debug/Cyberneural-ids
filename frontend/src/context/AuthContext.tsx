import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest, setCsrfToken, User } from '../lib/api';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  unresolvedAlerts: number;
  criticalAlerts: number;
  refreshAlertBadge: () => Promise<void>;
  refreshUser: () => Promise<void>;
  login: (identifier: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [unresolvedAlerts, setUnresolvedAlerts] = useState(0);
  const [criticalAlerts, setCriticalAlerts] = useState(0);

  const refreshAlertBadge = useCallback(async () => {
    try {
      const data = await apiRequest<{ unresolved_count: number; critical_unresolved_count: number }>(
        '/api/alerts?per_page=1&resolved=false',
      );
      setUnresolvedAlerts(data.unresolved_count || 0);
      setCriticalAlerts(data.critical_unresolved_count || 0);
    } catch {
      // Ignore badge refresh errors if session expired
    }
  }, []);

  const refreshUser = useCallback(async () => {
    try {
      const data = await apiRequest<{ user: User; csrf_token: string }>('/api/auth/me');
      setUser(data.user);
      setCsrfToken(data.csrf_token);
      await refreshAlertBadge();
    } catch {
      setUser(null);
      setCsrfToken(null);
    } finally {
      setLoading(false);
    }
  }, [refreshAlertBadge]);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = async (identifier: string, password: string) => {
    const data = await apiRequest<{ user: User; csrf_token: string }>(
      '/api/auth/login',
      {
        method: 'POST',
        body: JSON.stringify({ email: identifier, password }),
      },
    );
    setCsrfToken(data.csrf_token);
    setUser(data.user);
    await refreshAlertBadge();
  };

  const logout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } finally {
      setCsrfToken(null);
      setUser(null);
      setUnresolvedAlerts(0);
      setCriticalAlerts(0);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        unresolvedAlerts,
        criticalAlerts,
        refreshAlertBadge,
        refreshUser,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
