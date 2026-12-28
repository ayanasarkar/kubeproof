import { mockFindings, mockRegistry, mockReport, mockSamples } from "./mock";

export type Owner = { name: string; confidence: "low" | "medium" | "high"; evidence: string[]; contact?: string };

export type Proof = { issuer: string; jwks_uri: string; kid: string; alg: string; checked_at: string };

export type Finding = {
  id: number;
  type: "sa_token" | "kubeconfig" | "eks_token";
  fingerprint: string;
  issuer: string | null;
  server: string | null;
  cluster: { provider: string; project: string; location: string; name: string } | null;
  expires_at: string | null;
  signature: "verified" | "failed" | "not_checked";
  ca_match: "matched" | "no_match" | "not_checked";
  status: "possibly_live" | "expired" | "unknown";
  owners: Owner[];
  identity: { kind: "service_account" | "user"; name: string; namespace: string; groups: string[] } | null;
  risk: "low" | "medium" | "high" | "critical";
  risk_reasons: string[];
  limits: string[];
  proof: Proof | null;
  sources: string[];
  resolution: Resolution;
  times_seen: number;
  created_at: string;
  last_seen_at: string;
};

export type Resolution = "open" | "reported" | "rotated";

export type Sample = { id: string; title: string; shows: string; credential: string };

export type Challenge = { nonce: string; audience: string; expires_at: string };

export type Registration = {
  id: number;
  owner_name: string;
  contact: string;
  method: "token" | "certificate";
  issuer: string | null;
  ca_fingerprint: string | null;
  created_at: string;
};

export type RegisterBody = {
  owner_name: string;
  contact: string;
  method: Registration["method"];
  nonce: string;
  proof: string;
  ca_certificate?: string;
};

// Sample data only when asked for: a deployed site must never show invented results as real.
export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";
const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000/api";

// Sign-in (SSOJet, see auth.tsx) is an httpOnly cookie that the browser sends by itself,
// so no token is handled here. With VITE_AUTH=true, set VITE_API_URL=/api.
async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set("Content-Type", "application/json");
  let response: Response;
  try {
    response = await fetch(BASE + path, { ...init, headers });
  } catch {
    throw new Error("Cannot reach the backend. Start it with: python manage.py runserver");
  }
  if (response.status === 204) return undefined as T;
  const body = await response.json().catch(() => null);
  if (response.status === 401) throw new Error(body?.error ?? "Sign in first.");
  if (!response.ok || body === null) {
    throw new Error(body?.error ?? `The backend answered ${response.status}.`);
  }
  return body as T;
}

const post = <T>(path: string, body: unknown) => request<T>(path, { method: "POST", body: JSON.stringify(body) });

const wait = () => new Promise((done) => setTimeout(done, 300));

async function mockOne(id: string) {
  await wait();
  const found = mockFindings.find((f) => String(f.id) === id);
  if (!found) throw new Error("No finding with this number.");
  return found;
}

export const api = {
  list: async (): Promise<Finding[]> => {
    if (!USE_MOCK) return request("/findings/");
    await wait();
    return mockFindings;
  },
  get: async (id: string): Promise<Finding> =>
    USE_MOCK ? mockOne(id) : request(`/findings/${encodeURIComponent(id)}/`),
  setResolution: async (id: string, resolution: Resolution): Promise<Finding> => {
    if (!USE_MOCK) {
      return request(`/findings/${encodeURIComponent(id)}/`, { method: "PATCH", body: JSON.stringify({ resolution }) });
    }
    const found = await mockOne(id);
    found.resolution = resolution;
    return found;
  },
  report: async (id: string): Promise<{ text: string }> =>
    USE_MOCK ? { text: mockReport(await mockOne(id)) } : request(`/findings/${encodeURIComponent(id)}/report/`),
  analyze: (credential: string, source?: string, serverCert?: string): Promise<Finding> =>
    USE_MOCK
      ? mockOne(String(mockFindings[0].id))
      : post("/analyze/", {
          credential,
          ...(source ? { source } : {}),
          ...(serverCert?.trim() ? { server_cert: serverCert.trim() } : {}),
        }),
  samples: async (): Promise<Sample[]> => {
    if (!USE_MOCK) return request("/samples/");
    await wait();
    return mockSamples;
  },
  challenge: async (): Promise<Challenge> => {
    if (!USE_MOCK) return post("/registry/challenge/", {});
    await wait();
    return { nonce: "0000sample0000", audience: "kubeproof:0000sample0000", expires_at: new Date(Date.now() + 3600e3).toISOString() };
  },
  registrations: async (): Promise<Registration[]> => {
    if (!USE_MOCK) return request("/registry/");
    await wait();
    return mockRegistry;
  },
  register: async (body: RegisterBody): Promise<Registration> => {
    if (!USE_MOCK) return post("/registry/", body);
    await wait();
    throw new Error("Registration needs the backend. Sample data is on.");
  },
  unregister: async (id: number): Promise<void> => {
    if (!USE_MOCK) return request(`/registry/${id}/`, { method: "DELETE" });
    await wait();
  },
};
