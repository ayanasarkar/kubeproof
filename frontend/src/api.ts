import { mockFindings, mockReport } from "./mock";

export type Finding = {
  id: number;
  type: "sa_token" | "kubeconfig";
  fingerprint: string;
  issuer: string | null;
  server: string | null;
  cluster: { provider: string; project: string; location: string; name: string } | null;
  expires_at: string | null;
  signature: "verified" | "failed" | "not_checked";
  ca_match: "matched" | "no_match" | "not_checked";
  status: "possibly_live" | "expired" | "unknown";
  owners: { name: string; confidence: "low" | "medium" | "high"; evidence: string[] }[];
  identity: { kind: "service_account" | "user"; name: string; namespace: string; groups: string[] } | null;
  risk: "low" | "medium" | "high" | "critical";
  risk_reasons: string[];
  resolution: Resolution;
  times_seen: number;
  created_at: string;
  last_seen_at: string;
};

export type Resolution = "open" | "reported" | "rotated";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK !== "false";
const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(BASE + path, init);
  } catch {
    throw new Error("Cannot reach the backend. Start it with: python manage.py runserver");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok || body === null) {
    throw new Error(body?.error ?? `The backend answered ${response.status}.`);
  }
  return body as T;
}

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
      return request(`/findings/${encodeURIComponent(id)}/`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ resolution }),
      });
    }
    const found = await mockOne(id);
    found.resolution = resolution;
    return found;
  },
  report: async (id: string): Promise<{ text: string }> =>
    USE_MOCK
      ? { text: mockReport(await mockOne(id)) }
      : request(`/findings/${encodeURIComponent(id)}/report/`),
  analyze: (credential: string): Promise<Finding> =>
    USE_MOCK
      ? mockOne(String(mockFindings[0].id))
      : request("/analyze/", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ credential }),
        }),
};
