import type {
  AgentEnrollmentCreated,
  AgentItem,
  AIInspectResult,
  AISecurityStatus,
  Asset,
  AssetCriticality,
  AssetEnvironment,
  AssetStatus,
  AssetType,
  AuthResponse,
  AuditLog,
  AuditStatus,
  BackendServiceCreatedItem,
  BackendServiceItem,
  DatabaseConnectionItem,
  DatabaseEngine,
  EventSeverity,
  GitHubStatusResponse,
  HealthResponse,
  IncidentItem,
  IncidentStatus,
  IntegrationItem,
  InvestigationStatus,
  Member,
  MembershipRole,
  ModuleStatusItem,
  NotificationItem,
  Organization,
  OverviewResponse,
  PaginatedAuditLogs,
  PasswordEvaluation,
  PolicyEnforcementMode,
  PolicyEvalResult,
  PolicyType,
  RepositoryItem,
  ScanRunItem,
  SecurityEventItem,
  SecurityPolicyItem,
  SecurityReportSummary,
  TokenPair,
  User,
  VulnerabilityAnalysis,
  VulnerabilityCategory,
  VulnerabilityItem,
  VulnerabilitySeverity,
  VulnerabilityStatus,
  WebhookDeliveryItem,
} from "@/types/api";

const STORAGE_KEY = "raktrix_auth_session_v1";

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ||
  "/api/v1";

const HEALTH_URL = API_BASE.endsWith("/api/v1")
  ? `${API_BASE.slice(0, -"/api/v1".length)}/health`
  : "/health";

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

interface StoredSession {
  accessToken: string;
  refreshToken: string;
}

export function loadStoredSession(): StoredSession | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredSession>;
    if (parsed.accessToken && parsed.refreshToken) {
      return {
        accessToken: parsed.accessToken,
        refreshToken: parsed.refreshToken,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function saveStoredSession(pair: TokenPair): StoredSession {
  const session: StoredSession = {
    accessToken: pair.access_token,
    refreshToken: pair.refresh_token,
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
  return session;
}

export function clearStoredSession(): void {
  localStorage.removeItem(STORAGE_KEY);
}

let refreshInFlight: Promise<StoredSession | null> | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: () => void): void {
  unauthorizedHandler = handler;
}

async function parseErrorDetail(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body.detail === "string") return body.detail;
    if (Array.isArray(body.detail)) {
      const first = body.detail[0] as { msg?: string } | undefined;
      if (first?.msg) return first.msg;
    }
    return `Request failed with status ${res.status}`;
  } catch {
    return `Request failed with status ${res.status}`;
  }
}

async function rotateRefreshToken(): Promise<StoredSession | null> {
  if (refreshInFlight) return refreshInFlight;

  refreshInFlight = (async () => {
    const session = loadStoredSession();
    if (!session?.refreshToken) return null;

    const res = await fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: session.refreshToken }),
    });

    if (!res.ok) {
      clearStoredSession();
      return null;
    }
    const pair = (await res.json()) as TokenPair;
    return saveStoredSession(pair);
  })();

  try {
    return await refreshInFlight;
  } finally {
    refreshInFlight = null;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  { auth = true, retryOn401 = true }: { auth?: boolean; retryOn401?: boolean } = {}
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  if (auth) {
    const session = loadStoredSession();
    if (session?.accessToken) {
      headers.set("Authorization", `Bearer ${session.accessToken}`);
    }
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (res.status === 401 && auth && retryOn401) {
    const refreshed = await rotateRefreshToken();
    if (refreshed) {
      return request<T>(path, options, { auth: true, retryOn401: false });
    }
    unauthorizedHandler?.();
  }

  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorDetail(res));
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

export const api = {
  async health(): Promise<HealthResponse> {
    const res = await fetch(HEALTH_URL);
    if (!res.ok) {
      throw new ApiError(res.status, "Backend health check failed");
    }
    return (await res.json()) as HealthResponse;
  },

  register(payload: { email: string; password: string; full_name?: string }): Promise<User> {
    return request<User>(
      "/auth/register",
      { method: "POST", body: JSON.stringify(payload) },
      { auth: false, retryOn401: false }
    );
  },

  async login(payload: { email: string; password: string }): Promise<AuthResponse> {
    const response = await request<AuthResponse>(
      "/auth/login/json",
      { method: "POST", body: JSON.stringify(payload) },
      { auth: false, retryOn401: false }
    );
    if (response.access_token && response.refresh_token) {
      saveStoredSession({
        access_token: response.access_token,
        refresh_token: response.refresh_token,
        token_type: response.token_type,
        expires_in: response.expires_in || 0,
      });
    }
    return response;
  },

  async verifyEmailOtp(challengeId: string, code: string): Promise<TokenPair> {
    const pair = await request<TokenPair>(
      "/auth/login/verify-otp",
      {
        method: "POST",
        body: JSON.stringify({ challenge_id: challengeId, code }),
      },
      { auth: false, retryOn401: false }
    );
    saveStoredSession(pair);
    return pair;
  },

  evaluatePassword(password: string): Promise<PasswordEvaluation> {
    return request<PasswordEvaluation>(
      "/auth/evaluate-password",
      {
        method: "POST",
        body: JSON.stringify({ password }),
      },
      { auth: false, retryOn401: false }
    );
  },

  updateTwoFactor(enabled: boolean, password: string): Promise<User> {
    return request<User>(
      "/auth/2fa",
      {
        method: "PATCH",
        body: JSON.stringify({ enabled, password }),
      }
    );
  },

  async logout(): Promise<void> {
    const session = loadStoredSession();
    try {
      if (session?.accessToken) {
        await request<void>(
          "/auth/logout",
          {
            method: "POST",
            body: JSON.stringify({ refresh_token: session.refreshToken }),
          },
          { auth: true, retryOn401: false }
        );
      }
    } finally {
      clearStoredSession();
    }
  },

  me(): Promise<User> {
    return request<User>("/auth/me");
  },

  listOrganizations(): Promise<Organization[]> {
    return request<Organization[]>("/organizations");
  },

  createOrganization(payload: {
    name: string;
    slug?: string;
    description?: string;
  }): Promise<Organization> {
    return request<Organization>("/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateOrganization(
    orgId: string,
    payload: { name?: string; description?: string; is_active?: boolean }
  ): Promise<Organization> {
    return request<Organization>(`/organizations/${orgId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  deleteOrganization(orgId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}`, { method: "DELETE" });
  },

  listMembers(orgId: string): Promise<Member[]> {
    return request<Member[]>(`/organizations/${orgId}/members`);
  },

  addMember(
    orgId: string,
    payload: { email: string; role: MembershipRole }
  ): Promise<Member> {
    return request<Member>(`/organizations/${orgId}/members`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateMemberRole(
    orgId: string,
    userId: string,
    role: MembershipRole
  ): Promise<Member> {
    return request<Member>(`/organizations/${orgId}/members/${userId}`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    });
  },

  removeMember(orgId: string, userId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}/members/${userId}`, {
      method: "DELETE",
    });
  },

  listAssets(
    orgId: string,
    filters?: {
      asset_type?: AssetType | "";
      environment?: AssetEnvironment | "";
      criticality?: AssetCriticality | "";
      search?: string;
    }
  ): Promise<Asset[]> {
    const params = new URLSearchParams();
    if (filters?.asset_type) params.set("asset_type", filters.asset_type);
    if (filters?.environment) params.set("environment", filters.environment);
    if (filters?.criticality) params.set("criticality", filters.criticality);
    if (filters?.search?.trim()) params.set("search", filters.search.trim());
    const qs = params.toString();
    return request<Asset[]>(`/organizations/${orgId}/assets${qs ? `?${qs}` : ""}`);
  },

  createAsset(
    orgId: string,
    payload: {
      name: string;
      asset_type: AssetType;
      environment: AssetEnvironment;
      criticality: AssetCriticality;
      status: AssetStatus;
      identifier: string;
      description?: string;
      metadata_json?: Record<string, unknown>;
    }
  ): Promise<Asset> {
    return request<Asset>(`/organizations/${orgId}/assets`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateAsset(
    orgId: string,
    assetId: string,
    payload: {
      name?: string;
      environment?: AssetEnvironment;
      criticality?: AssetCriticality;
      status?: AssetStatus;
      identifier?: string;
      description?: string;
    }
  ): Promise<Asset> {
    return request<Asset>(`/organizations/${orgId}/assets/${assetId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  deleteAsset(orgId: string, assetId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}/assets/${assetId}`, {
      method: "DELETE",
    });
  },

  getOverview(orgId: string): Promise<OverviewResponse> {
    return request<OverviewResponse>(`/organizations/${orgId}/overview`);
  },

  getModulesStatus(orgId: string): Promise<ModuleStatusItem[]> {
    return request<ModuleStatusItem[]>(`/organizations/${orgId}/modules/status`);
  },

  listAuditLogs(
    orgId: string,
    params?: {
      status?: AuditStatus | "";
      search?: string;
      limit?: number;
      offset?: number;
    }
  ): Promise<PaginatedAuditLogs> {
    const qs = new URLSearchParams();
    if (params?.status) qs.set("status", params.status);
    if (params?.search?.trim()) qs.set("search", params.search.trim());
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const query = qs.toString();
    return request<PaginatedAuditLogs>(
      `/organizations/${orgId}/audit-logs${query ? `?${query}` : ""}`
    );
  },

  getAuditLog(orgId: string, logId: string): Promise<AuditLog> {
    return request<AuditLog>(`/organizations/${orgId}/audit-logs/${logId}`);
  },

  getGitHubStatus(orgId: string): Promise<GitHubStatusResponse> {
    return request<GitHubStatusResponse>(`/organizations/${orgId}/github/status`);
  },

  configureGitHubIntegration(
    orgId: string,
    payload: { account_login: string; external_installation_id?: string }
  ): Promise<IntegrationItem> {
    return request<IntegrationItem>(`/organizations/${orgId}/github/integrations`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  listRepositories(orgId: string): Promise<RepositoryItem[]> {
    return request<RepositoryItem[]>(`/organizations/${orgId}/github/repositories`);
  },

  connectRepository(
    orgId: string,
    payload: {
      full_name: string;
      default_branch: string;
      local_path?: string;
      is_private: boolean;
    }
  ): Promise<RepositoryItem> {
    return request<RepositoryItem>(`/organizations/${orgId}/github/repositories`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  disconnectRepository(orgId: string, repoId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}/github/repositories/${repoId}`, {
      method: "DELETE",
    });
  },

  triggerRepositoryScan(
    orgId: string,
    repoId: string,
    payload?: { branch?: string; pr_number?: number }
  ): Promise<ScanRunItem> {
    return request<ScanRunItem>(
      `/organizations/${orgId}/github/repositories/${repoId}/scan`,
      {
        method: "POST",
        body: JSON.stringify(payload || {}),
      }
    );
  },

  listScanRuns(orgId: string): Promise<ScanRunItem[]> {
    return request<ScanRunItem[]>(`/organizations/${orgId}/github/scans`);
  },

  listWebhookDeliveries(orgId: string): Promise<WebhookDeliveryItem[]> {
    return request<WebhookDeliveryItem[]>(`/organizations/${orgId}/github/webhooks`);
  },

  listVulnerabilities(
    orgId: string,
    filters?: {
      severity?: VulnerabilitySeverity | "";
      category?: VulnerabilityCategory | "";
      status?: VulnerabilityStatus | "";
      search?: string;
    }
  ): Promise<VulnerabilityItem[]> {
    const qs = new URLSearchParams();
    if (filters?.severity) qs.set("severity", filters.severity);
    if (filters?.category) qs.set("category", filters.category);
    if (filters?.status) qs.set("status", filters.status);
    if (filters?.search?.trim()) qs.set("search", filters.search.trim());
    const query = qs.toString();
    return request<VulnerabilityItem[]>(
      `/organizations/${orgId}/vulnerabilities${query ? `?${query}` : ""}`
    );
  },

  updateVulnerabilityStatus(
    orgId: string,
    vulnId: string,
    status: VulnerabilityStatus
  ): Promise<VulnerabilityItem> {
    return request<VulnerabilityItem>(
      `/organizations/${orgId}/vulnerabilities/${vulnId}`,
      {
        method: "PATCH",
        body: JSON.stringify({ status }),
      }
    );
  },

  analyzeVulnerability(
    orgId: string,
    vulnId: string
  ): Promise<VulnerabilityAnalysis> {
    return request<VulnerabilityAnalysis>(
      `/organizations/${orgId}/vulnerabilities/${vulnId}/analyze`,
      { method: "POST" }
    );
  },

  listDatabaseConnections(orgId: string): Promise<DatabaseConnectionItem[]> {
    return request<DatabaseConnectionItem[]>(`/organizations/${orgId}/databases`);
  },

  registerDatabaseConnection(
    orgId: string,
    payload: {
      name: string;
      engine: DatabaseEngine;
      host: string;
      port: number;
      database_name: string;
      readonly_username: string;
      ssl_mode: string;
      credential_ref: string;
      monitoring_mode: "customer_agent" | "control_plane_probe";
    }
  ): Promise<DatabaseConnectionItem> {
    return request<DatabaseConnectionItem>(`/organizations/${orgId}/databases`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  probeDatabaseConnection(
    orgId: string,
    dbId: string
  ): Promise<DatabaseConnectionItem> {
    return request<DatabaseConnectionItem>(
      `/organizations/${orgId}/databases/${dbId}/probe`,
      { method: "POST" }
    );
  },

  deleteDatabaseConnection(orgId: string, dbId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}/databases/${dbId}`, {
      method: "DELETE",
    });
  },

  listDatabaseEvents(
    orgId: string,
    filters?: { severity?: EventSeverity | ""; search?: string }
  ): Promise<SecurityEventItem[]> {
    const qs = new URLSearchParams();
    if (filters?.severity) qs.set("severity", filters.severity);
    if (filters?.search?.trim()) qs.set("search", filters.search.trim());
    const query = qs.toString();
    return request<SecurityEventItem[]>(
      `/organizations/${orgId}/databases/events${query ? `?${query}` : ""}`
    );
  },

  updateSecurityEventStatus(
    orgId: string,
    eventId: string,
    investigation_status: InvestigationStatus
  ): Promise<SecurityEventItem> {
    return request<SecurityEventItem>(
      `/organizations/${orgId}/security-events/${eventId}`,
      {
        method: "PATCH",
        body: JSON.stringify({ investigation_status }),
      }
    );
  },

  listBackendServices(orgId: string): Promise<BackendServiceItem[]> {
    return request<BackendServiceItem[]>(`/organizations/${orgId}/api-services`);
  },

  registerBackendService(
    orgId: string,
    payload: {
      name: string;
      base_url: string;
      environment: string;
      framework: string;
    }
  ): Promise<BackendServiceCreatedItem> {
    return request<BackendServiceCreatedItem>(
      `/organizations/${orgId}/api-services`,
      { method: "POST", body: JSON.stringify(payload) }
    );
  },

  auditServiceHeaders(orgId: string, serviceId: string): Promise<BackendServiceItem> {
    return request<BackendServiceItem>(
      `/organizations/${orgId}/api-services/${serviceId}/audit-headers`,
      { method: "POST" }
    );
  },

  deleteBackendService(orgId: string, serviceId: string): Promise<void> {
    return request<void>(`/organizations/${orgId}/api-services/${serviceId}`, {
      method: "DELETE",
    });
  },

  listApiEvents(orgId: string): Promise<SecurityEventItem[]> {
    return request<SecurityEventItem[]>(`/organizations/${orgId}/api-services/events`);
  },

  getAiSecurityStatus(orgId: string): Promise<AISecurityStatus> {
    return request<AISecurityStatus>(`/organizations/${orgId}/ai-security/status`);
  },

  inspectAiInteraction(
    orgId: string,
    payload: {
      application_name: string;
      prompt_text: string;
      model_output?: string;
      requested_tool?: string;
      mcp_server?: string;
    }
  ): Promise<AIInspectResult> {
    return request<AIInspectResult>(`/organizations/${orgId}/ai-security/inspect`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  listAiEvents(orgId: string): Promise<SecurityEventItem[]> {
    return request<SecurityEventItem[]>(`/organizations/${orgId}/ai-security/events`);
  },

  listIncidents(orgId: string): Promise<IncidentItem[]> {
    return request<IncidentItem[]>(`/organizations/${orgId}/incidents`);
  },

  correlateIncidents(orgId: string): Promise<IncidentItem[]> {
    return request<IncidentItem[]>(`/organizations/${orgId}/incidents/correlate`, {
      method: "POST",
    });
  },

  investigateIncident(orgId: string, incidentId: string): Promise<IncidentItem> {
    return request<IncidentItem>(
      `/organizations/${orgId}/incidents/${incidentId}/investigate`,
      { method: "POST" }
    );
  },

  updateIncident(
    orgId: string,
    incidentId: string,
    payload: {
      status?: IncidentStatus;
      assigned_analyst_email?: string;
      investigation_notes?: string;
    }
  ): Promise<IncidentItem> {
    return request<IncidentItem>(`/organizations/${orgId}/incidents/${incidentId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  listAgents(orgId: string): Promise<AgentItem[]> {
    return request<AgentItem[]>(`/organizations/${orgId}/agents`);
  },

  createAgentEnrollment(
    orgId: string,
    payload: { label: string; expires_in_hours?: number }
  ): Promise<AgentEnrollmentCreated> {
    return request<AgentEnrollmentCreated>(
      `/organizations/${orgId}/agents/enrollments`,
      { method: "POST", body: JSON.stringify(payload) }
    );
  },

  revokeAgent(orgId: string, agentId: string): Promise<AgentItem> {
    return request<AgentItem>(`/organizations/${orgId}/agents/${agentId}/revoke`, {
      method: "POST",
    });
  },

  listPolicies(orgId: string): Promise<SecurityPolicyItem[]> {
    return request<SecurityPolicyItem[]>(`/organizations/${orgId}/policies`);
  },

  seedDefaultPolicies(orgId: string): Promise<SecurityPolicyItem[]> {
    return request<SecurityPolicyItem[]>(`/organizations/${orgId}/policies/defaults`, {
      method: "POST",
    });
  },

  createPolicy(
    orgId: string,
    payload: {
      name: string;
      policy_type: PolicyType;
      enabled: boolean;
      enforcement_mode: PolicyEnforcementMode;
      config_json: Record<string, unknown>;
    }
  ): Promise<SecurityPolicyItem> {
    return request<SecurityPolicyItem>(`/organizations/${orgId}/policies`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updatePolicy(
    orgId: string,
    policyId: string,
    payload: { enabled?: boolean; enforcement_mode?: PolicyEnforcementMode }
  ): Promise<SecurityPolicyItem> {
    return request<SecurityPolicyItem>(`/organizations/${orgId}/policies/${policyId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  evaluatePolicies(orgId: string): Promise<{ evaluated_count: number; results: PolicyEvalResult[] }> {
    return request<{ evaluated_count: number; results: PolicyEvalResult[] }>(
      `/organizations/${orgId}/policies/evaluate`,
      { method: "POST" }
    );
  },

  listNotifications(
    orgId: string
  ): Promise<{ unread_count: number; items: NotificationItem[] }> {
    return request<{ unread_count: number; items: NotificationItem[] }>(
      `/organizations/${orgId}/notifications`
    );
  },

  markNotificationRead(orgId: string, notificationId: string): Promise<NotificationItem> {
    return request<NotificationItem>(
      `/organizations/${orgId}/notifications/${notificationId}/read`,
      { method: "POST" }
    );
  },

  getPushPublicKey(): Promise<{ public_key: string }> {
    return request<{ public_key: string }>("/push/vapid-public-key", {}, { auth: false });
  },

  subscribeToPush(
    orgId: string,
    payload: { endpoint: string; p256dh: string; auth: string }
  ): Promise<{ status: string }> {
    return request<{ status: string }>(`/push/organizations/${orgId}/subscriptions`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  unsubscribeFromPush(orgId: string, endpoint: string): Promise<{ status: string }> {
    return request<{ status: string }>(`/push/organizations/${orgId}/subscriptions`, {
      method: "DELETE",
      body: JSON.stringify({ endpoint }),
    });
  },

  getSecurityReport(orgId: string): Promise<SecurityReportSummary> {
    return request<SecurityReportSummary>(`/organizations/${orgId}/reports/summary`);
  },

  async downloadMarkdownReport(orgId: string): Promise<string> {
    const path = `/organizations/${orgId}/reports/summary?format=markdown`;
    const run = async (): Promise<Response> => {
      const session = loadStoredSession();
      return fetch(`${API_BASE}${path}`, {
        headers: session?.accessToken
          ? { Authorization: `Bearer ${session.accessToken}` }
          : {},
      });
    };
    let res = await run();
    if (res.status === 401) {
      const refreshed = await rotateRefreshToken();
      if (refreshed) {
        res = await run();
      } else {
        unauthorizedHandler?.();
      }
    }
    if (!res.ok) {
      throw new ApiError(res.status, await parseErrorDetail(res));
    }
    return res.text();
  },
};
