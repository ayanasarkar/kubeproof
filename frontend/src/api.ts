import { mockCertificate, mockDetail, mockFindings, mockMetrics, mockRegistry, mockReport, mockSamples } from "./mock";

export type Owner = {
  name: string;
  confidence: "low" | "medium" | "high";
  evidence: string[];
  contact?: string;
  registered_cluster?: number;
};

export type Proof = { issuer: string; jwks_uri: string; kid: string; alg: string; checked_at: string };

export type Liveness =
  | "dead" | "defanged" | "live" | "live_unrevocable" | "possibly_live" | "unknown" | "invalid" | "no_secret";

export type Permissions = { tier: string; summary: string; checks: { what: string; allowed: boolean }[] };

export type Finding = {
  id: number;
  type: "sa_token" | "kubeconfig" | "eks_token";
  secret_kind: string;
  fingerprint: string;
  fingerprint_kind: "sha256" | "keyed";
  issuer: string | null;
  server: string | null;
  cluster: { provider: string; project: string; location: string; name: string } | null;
  expires_at: string | null;
  signature: "verified" | "failed" | "not_checked";
  ca_match: "matched" | "no_match" | "not_checked";
  status: "possibly_live" | "expired" | "unknown";
  owners: Owner[];
  identity: { kind: "service_account" | "user"; name: string; namespace: string; groups: string[] } | null;
  claims: Record<string, unknown> | null;
  risk: "low" | "medium" | "high" | "critical";
  risk_reasons: string[];
  limits: string[];
  proof: Proof | null;
  sources: string[];
  resolution: Resolution;
  times_seen: number;
  created_at: string;
  last_seen_at: string;
  liveness: Liveness;
  liveness_source: "" | "public" | "owner" | "time";
  liveness_reasons: string[];
  liveness_checked_at: string | null;
  dead_at: string | null;
  permissions: Permissions | null;
  time_to_dead_seconds: number | null;
  pending: string | null;
  access: "finder" | "owner";
};

export type FindingEvent = {
  kind: string;
  liveness_from: string;
  liveness_to: string;
  detail: string;
  ledger_hash: string;
  created_at: string;
};

export type KillStep = { do: string; confirm: "public" | "agent" | "time" | "none" };

export type FindingDetail = Finding & {
  events: FindingEvent[];
  kill_plan: KillStep[];
  certificate: { public_id: string; created_at: string; revoked_at: string | null; revoked_reason: string } | null;
  disclosure_targets: { cluster_id: number; owner_name: string; proven: boolean; sent: boolean }[];
  disclosed_to: { owner_name: string; at: string }[];
  agent_check: string | null;
  /** Only for the cluster's owner, when its policy asks before each kill. */
  kill_approval: { can_approve: boolean; approved_at: string | null; approved_by: string } | null;
};

export type Resolution = "open" | "reported" | "rotated";

export type Sample = { id: string; title: string; shows: string; credential: string };

export type Challenge = { nonce: string; audience: string; expires_at: string };

export type Agent = {
  id: number;
  name: string;
  key_id: string;
  version: string;
  can_kill: boolean;
  created_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
};

export type Registration = {
  id: number;
  owner_name: string;
  contact: string;
  method: "token" | "certificate";
  issuer: string | null;
  ca_fingerprint: string | null;
  kill_policy: "report" | "approve" | "kill_safe";
  created_at: string;
  agents: Agent[];
};

export type RegisterBody = {
  owner_name: string;
  contact: string;
  method: Registration["method"];
  nonce: string;
  proof: string;
  ca_certificate?: string;
};

export type Enrollment = { code: string; expires_at: string; server: string; command: string };

export type Metrics = {
  total: number;
  by_liveness: Partial<Record<Liveness, number>>;
  alive: number;
  killed: number;
  median_time_to_dead_seconds: number | null;
};

export type Workspace = { id: number; name: string; role: string; via: string };

export type ApiKey = {
  id: number;
  name: string;
  prefix: string;
  created_by: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
};

export type Envelope = { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] };

export type Certificate = {
  public_id: string;
  statement: {
    _type: string;
    subject: { fingerprint: string; fingerprint_kind: string; credential_type: string; secret_kind: string; issuer: string | null;
      cluster: Finding["cluster"] };
    verdict: string;
    proven_by: string;
    reasons: string[];
    evidence: { signal?: string; kind?: string; agent?: { key_id: string; name: string; public_key: string }; attestation?: Envelope } & Record<string, unknown>;
    first_seen: string;
    dead_at: string | null;
    time_to_dead_seconds: number | null;
    ledger: { seq: number; entry_hash: string; prev_hash: string };
    signed_by: string;
    logged_in_with_the_credential: boolean;
  };
  envelope: Envelope;
  payload_type: string;
  server_key: { keyid: string; algorithm: string; public_key: string };
  revoked_at: string | null;
  revoked_reason: string;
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
const patch = <T>(path: string, body: unknown) => request<T>(path, { method: "PATCH", body: JSON.stringify(body) });
const id = (value: string | number) => encodeURIComponent(String(value));

const wait = () => new Promise((done) => setTimeout(done, 300));

async function mockOne(key: string) {
  await wait();
  const found = mockFindings.find((f) => String(f.id) === key);
  if (!found) throw new Error("No finding with this number.");
  return mockDetail(found);
}

const sampleOnly = async (): Promise<never> => {
  await wait();
  throw new Error("This needs the backend. Sample data is on.");
};

export const api = {
  list: async (): Promise<Finding[]> => {
    if (!USE_MOCK) return request("/findings/");
    await wait();
    return mockFindings;
  },
  get: async (key: string): Promise<FindingDetail> => (USE_MOCK ? mockOne(key) : request(`/findings/${id(key)}/`)),
  setResolution: async (key: string, resolution: Resolution): Promise<FindingDetail> => {
    if (!USE_MOCK) return patch(`/findings/${id(key)}/`, { resolution });
    const found = await mockOne(key);
    found.resolution = resolution;
    return found;
  },
  recheck: async (key: string): Promise<FindingDetail> =>
    USE_MOCK ? mockOne(key) : post(`/findings/${id(key)}/recheck/`, {}),
  approveKill: async (key: string): Promise<FindingDetail> =>
    USE_MOCK ? mockOne(key) : post(`/findings/${id(key)}/approve-kill/`, {}),
  disclose: async (key: string, clusterId: number): Promise<FindingDetail> =>
    USE_MOCK ? sampleOnly() : post(`/findings/${id(key)}/disclose/`, { cluster_id: clusterId }),
  report: async (key: string): Promise<{ text: string }> =>
    USE_MOCK ? { text: mockReport(await mockOne(key)) } : request(`/findings/${id(key)}/report/`),
  metrics: async (): Promise<Metrics> => {
    if (!USE_MOCK) return request("/metrics/");
    await wait();
    return mockMetrics;
  },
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
  certificate: async (publicId: string): Promise<Certificate> => {
    if (!USE_MOCK) return request(`/certificates/${id(publicId)}/`);
    await wait();
    return mockCertificate;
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
  register: async (body: RegisterBody): Promise<Registration> => (USE_MOCK ? sampleOnly() : post("/registry/", body)),
  unregister: async (key: number): Promise<void> => {
    if (!USE_MOCK) return request(`/registry/${key}/`, { method: "DELETE" });
    await wait();
  },
  setKillPolicy: async (key: number, kill_policy: Registration["kill_policy"]): Promise<Registration> =>
    USE_MOCK ? sampleOnly() : patch(`/registry/${key}/`, { kill_policy }),
  enrollAgent: async (key: number): Promise<Enrollment> =>
    USE_MOCK ? sampleOnly() : post(`/registry/${key}/agents/enrollment/`, {}),
  removeAgent: async (cluster: number, agent: number): Promise<Agent> =>
    USE_MOCK ? sampleOnly() : request(`/registry/${cluster}/agents/${agent}/`, { method: "DELETE" }),
  workspace: async (): Promise<Workspace> => {
    if (!USE_MOCK) return request("/workspace/");
    await wait();
    return { id: 1, name: "Sample workspace", role: "owner", via: "local" };
  },
  keys: async (): Promise<ApiKey[]> => {
    if (!USE_MOCK) return request("/workspace/keys/");
    await wait();
    return [];
  },
  createKey: async (name: string): Promise<ApiKey & { key: string }> =>
    USE_MOCK ? sampleOnly() : post("/workspace/keys/", { name }),
  revokeKey: async (key: number): Promise<void> =>
    USE_MOCK ? sampleOnly() : request(`/workspace/keys/${key}/`, { method: "DELETE" }),
};
