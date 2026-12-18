interface ValidationIssue {
  msg?: string;
}

function describeError(body: any, status: number): string {
  const detail = body?.detail ?? body?.message;
  if (Array.isArray(detail)) {
    return detail.map((issue: ValidationIssue) => issue.msg ?? "Invalid value").join("; ");
  }
  return typeof detail === "string" ? detail : `The server returned an error (${status})`;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, body: unknown) {
    super(describeError(body, status));
    this.name = "ApiError";
    this.status = status;
  }
}

/** Same-origin, so the session cookie is sent. */
export async function getJson<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, body);
  return body as T;
}

export function postJson<T>(path: string, body?: unknown): Promise<T> {
  return getJson<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
