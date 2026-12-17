const ENV_API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "")
  .trim()
  .replace(/\/+$/, "");

function resolveApiBase(): string {
  if (ENV_API_BASE) {
    return ENV_API_BASE;
  }
  if (typeof window !== "undefined") {
    const host = window.location.hostname;
    if (host === "localhost" || host === "127.0.0.1") {
      return "http://127.0.0.1:8000";
    }
    throw new ApiError(
      "NEXT_PUBLIC_API_BASE_URL is not configured for production deployment.",
      500
    );
  }
  return "";
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export interface ApiRequestOptions extends RequestInit {
  timeoutMs?: number;
}

function defaultTimeoutForPath(path: string): number {
  if (
    path.includes("/api/detection/upload-csv") ||
    path.includes("/api/detection/analyze") ||
    path.includes("/api/monitoring/simulate-stream") ||
    path.includes("/api/monitoring/adaptive-update")
  ) {
    return 90_000;
  }
  return 25_000;
}

export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
  token?: string | null
): Promise<T> {
  const apiBase = resolveApiBase();
  const { timeoutMs, ...fetchOptions } = options;
  const headers = new Headers(fetchOptions.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(fetchOptions.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const controller = new AbortController();
  const effectiveTimeout = timeoutMs ?? defaultTimeoutForPath(path);
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);

  let res: Response;
  try {
    res = await fetch(`${apiBase}${path}`, {
      ...fetchOptions,
      headers,
      cache: "no-store",
      signal: fetchOptions.signal ?? controller.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError("Server request timed out. Please try again.", 408);
    }
    throw new ApiError(
      err instanceof Error ? err.message : "Unable to reach the backend server.",
      503
    );
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new ApiError(detail, res.status);
  }

  return res.json() as Promise<T>;
}
