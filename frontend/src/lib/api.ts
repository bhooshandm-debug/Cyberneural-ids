export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: 'admin' | 'user' | string;
  is_active: boolean;
  theme_preference: string;
  notify_critical: boolean;
  notify_email: boolean;
  created_at: string;
  last_login_at: string | null;
}

let csrfTokenCache: string | null = null;

export function setCsrfToken(token: string | null) {
  csrfTokenCache = token;
}

export async function ensureCsrfToken(): Promise<string> {
  if (csrfTokenCache) return csrfTokenCache;
  const res = await fetch('/api/auth/csrf-token', { credentials: 'include' });
  const data = await res.json();
  csrfTokenCache = data.csrf_token;
  return csrfTokenCache || '';
}

export async function apiRequest<T = any>(
  url: string,
  options: RequestInit = {},
  skipCsrf = false,
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  const isMutation = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);

  if (isMutation && !skipCsrf) {
    const token = await ensureCsrfToken();
    headers.set('X-CSRF-Token', token);
  }

  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...options,
    headers,
    credentials: 'include',
  });

  const contentType = res.headers.get('content-type') || '';
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      csrfTokenCache = null;
    }
    let msg = `Request failed (${res.status})`;
    if (contentType.includes('application/json')) {
      const errJson = await res.json().catch(() => ({}));
      msg = errJson.error || errJson.message || msg;
    }
    throw new Error(msg);
  }

  if (contentType.includes('application/json')) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}
