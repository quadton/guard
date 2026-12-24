// Typed fetch client for the Guard API. All requests are same-origin through the
// Next.js rewrite proxy, authenticated by the httpOnly session cookie and
// protected on mutations by the CSRF double-submit token.

export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const parts = document.cookie.split("; ");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx) === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1));
      } catch {
        return part.slice(idx + 1);
      }
    }
  }
  return null;
}

type ApiInit = Omit<RequestInit, "body"> & { json?: unknown };

export async function api<T = unknown>(path: string, init: ApiInit = {}): Promise<T> {
  const { json, ...rest } = init;
  const method = (rest.method || (json !== undefined ? "POST" : "GET")).toUpperCase();
  const headers = new Headers(rest.headers);
  let body: BodyInit | null | undefined;
  if (json !== undefined) {
    body = JSON.stringify(json);
    headers.set("content-type", "application/json");
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = readCookie("guard_csrf");
    if (csrf) headers.set("x-csrf-token", csrf);
  }
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, { ...rest, method, headers, body, credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "network_error", "Guard could not be reached. Check your connection and try again.");
  }
  if (!res.ok) {
    let code = "request_failed";
    let message = res.statusText || "The request failed.";
    let details: unknown;
    try {
      const payload = await res.json();
      if (payload && typeof payload === "object" && payload.error) {
        code = String(payload.error.code ?? code);
        message = String(payload.error.message ?? message);
        details = payload.error.details;
      }
    } catch {
      // Non-JSON error body.
    }
    if (res.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new Event("guard:unauthorized"));
    }
    throw new ApiError(res.status, code, message, details);
  }
  if (res.status === 204) return undefined as T;
  const contentType = res.headers.get("content-type") || "";
  if (!contentType.includes("json")) return (await res.text()) as unknown as T;
  return (await res.json()) as T;
}

export const get = <T = unknown>(path: string) => api<T>(path);
export const post = <T = unknown>(path: string, json?: unknown) => api<T>(path, { method: "POST", json: json ?? {} });
export const put = <T = unknown>(path: string, json: unknown) => api<T>(path, { method: "PUT", json });
export const patch = <T = unknown>(path: string, json: unknown) => api<T>(path, { method: "PATCH", json });
export const del = <T = unknown>(path: string, json?: unknown) => api<T>(path, { method: "DELETE", json });

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === "plan_required") return `${err.message} requires a higher plan. See Settings → Plan.`;
    return err.message;
  }
  if (err instanceof Error) return err.message;
  return "Something went wrong.";
}

export function errorDetails(err: unknown): string[] {
  if (err instanceof ApiError && err.details && typeof err.details === "object") {
    const d = err.details as Record<string, unknown>;
    if (Array.isArray(d.errors)) return d.errors.map(String);
  }
  return [];
}

export async function downloadBlob(path: string): Promise<{ blob: Blob; filename: string | null }> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, { credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "network_error", "Guard could not be reached.");
  }
  if (!res.ok) {
    let message = res.statusText || "Export failed.";
    try {
      const payload = await res.json();
      message = payload?.error?.message ?? message;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, "export_failed", message);
  }
  const disposition = res.headers.get("content-disposition") || "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  return { blob: await res.blob(), filename: match ? match[1] : null };
}

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
