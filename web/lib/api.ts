export class ApiError extends Error {
  status: number;
  authRequired: boolean;
  productionMissingPassword: boolean;
  data: Record<string, unknown>;

  constructor(message: string, status: number, data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.authRequired = Boolean(data.authRequired);
    this.productionMissingPassword = Boolean(data.productionMissingPassword);
    this.data = data;
  }
}

// Rely strictly on the server-issued HttpOnly session cookie (never store JWT in Web Storage).
export async function apiRequest<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...options,
    headers,
    credentials: 'include',
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;

  if (!res.ok) {
    throw new ApiError(
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`,
      res.status,
      data
    );
  }

  return data as T;
}
