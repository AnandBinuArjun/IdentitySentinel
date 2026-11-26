/**
 * Typed API client for IdentitySentinel (/api/v1) with memory-scoped OIDC Bearer token.
 * Per architecture.md: tokens are never persisted in browser localStorage.
 */

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export type PersonaRole =
  | "security_analyst"
  | "identity_engineer"
  | "access_owner"
  | "auditor"
  | "administrator";

let memoryToken: string | null = null;

export function setMemoryAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getMemoryAuthToken(): string | null {
  return memoryToken;
}

export async function switchPersonaToken(
  persona: PersonaRole,
  userId: string,
  tenantId = "00000000-0000-4000-8000-000000000001"
): Promise<{ access_token: string; persona: PersonaRole; user_id: string }> {
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/dev-token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: userId, tenant_id: tenantId, persona }),
  });
  if (!res.ok) {
    throw new Error(`Auth token issue failed (${res.status})`);
  }
  const data = await res.json();
  setMemoryAuthToken(data.access_token);
  return data;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (memoryToken) {
    headers["Authorization"] = `Bearer ${memoryToken}`;
  }
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(
      `HTTP ${res.status}: ${errBody.detail || JSON.stringify(errBody)}`
    );
  }
  return res.json() as Promise<T>;
}
