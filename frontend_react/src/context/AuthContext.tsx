import React, { createContext, useContext, useState, useEffect, ReactNode } from 'react';

interface User {
  id: string;
  email: string;
  name: string;
}

interface AuthContextType {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

/** POST credentials. The server answers with an HttpOnly session cookie. */
async function submitCredentials(path: string, body: Record<string, string>): Promise<User> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error('Unable to reach the server. Please try again.');
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || !data?.user) {
    throw new Error(data?.message || `Server error: ${response.status} ${response.statusText}`);
  }
  return data.user;
}

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  // True only while checking for an existing session on first load.
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    // Left behind by earlier versions, which kept the token where scripts could read it.
    try {
      localStorage.removeItem('authToken');
      localStorage.removeItem('user');
    } catch {
      // Storage can be unavailable in private windows.
    }

    let cancelled = false;
    fetch('/api/auth/me')
      .then((response) => (response.ok ? response.json() : null))
      .catch(() => null)
      .then((data) => {
        if (cancelled) return;
        setUser(data?.user ?? null);
        setIsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const login = async (email: string, password: string) => {
    setUser(await submitCredentials('/api/auth/login', { email, password }));
  };

  const register = async (name: string, email: string, password: string) => {
    setUser(await submitCredentials('/api/auth/signup', { name, email, password }));
  };

  const logout = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  };

  return (
    <AuthContext.Provider value={{ user, isAuthenticated: !!user, isLoading, login, logout, register }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return context;
};
