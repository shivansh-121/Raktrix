import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  clearStoredSession,
  loadStoredSession,
  setUnauthorizedHandler,
} from "@/lib/api";
import type { Organization, User } from "@/types/api";

const ACTIVE_ORG_KEY = "raktrix_active_org_id";

interface AuthContextValue {
  user: User | null;
  organizations: Organization[];
  activeOrg: Organization | null;
  loading: boolean;
  setActiveOrgId: (orgId: string) => void;
  refreshOrganizations: (preferredOrgId?: string) => Promise<Organization[]>;
  signIn: (email: string, password: string) => Promise<string | null>;
  verifyTwoFactor: (challengeId: string, code: string) => Promise<void>;
  refreshProfile: () => Promise<void>;
  registerAndSignIn: (payload: {
    email: string;
    password: string;
    full_name?: string;
  }) => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeOrgId, setActiveOrgIdState] = useState<string | null>(() =>
    localStorage.getItem(ACTIVE_ORG_KEY)
  );
  const [loading, setLoading] = useState(true);

  const setActiveOrgId = useCallback((orgId: string) => {
    setActiveOrgIdState(orgId);
    localStorage.setItem(ACTIVE_ORG_KEY, orgId);
  }, []);

  const refreshOrganizations = useCallback(
    async (preferredOrgId?: string): Promise<Organization[]> => {
      const orgs = await api.listOrganizations();
      setOrganizations(orgs);
      const targetId = preferredOrgId || localStorage.getItem(ACTIVE_ORG_KEY);
      const matched = orgs.find((item) => item.id === targetId) || orgs[0] || null;
      if (matched) {
        setActiveOrgId(matched.id);
      } else {
        setActiveOrgIdState(null);
        localStorage.removeItem(ACTIVE_ORG_KEY);
      }
      return orgs;
    },
    [setActiveOrgId]
  );

  const resetAuthState = useCallback(() => {
    clearStoredSession();
    setUser(null);
    setOrganizations([]);
    setActiveOrgIdState(null);
    localStorage.removeItem(ACTIVE_ORG_KEY);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(resetAuthState);
  }, [resetAuthState]);

  const hydrateSession = useCallback(async () => {
    const session = loadStoredSession();
    if (!session) {
      setLoading(false);
      return;
    }
    try {
      const profile = await api.me();
      setUser(profile);
      await refreshOrganizations();
    } catch {
      resetAuthState();
    } finally {
      setLoading(false);
    }
  }, [refreshOrganizations, resetAuthState]);

  useEffect(() => {
    void hydrateSession();
  }, [hydrateSession]);

  const signIn = useCallback(
    async (email: string, password: string) => {
      const response = await api.login({ email, password });
      if (response.requires_2fa && response.challenge_id) {
        return response.challenge_id;
      }
      const profile = await api.me();
      setUser(profile);
      await refreshOrganizations();
      return null;
    },
    [refreshOrganizations]
  );

  const verifyTwoFactor = useCallback(
    async (challengeId: string, code: string) => {
      await api.verifyEmailOtp(challengeId, code);
      const profile = await api.me();
      setUser(profile);
      await refreshOrganizations();
    },
    [refreshOrganizations]
  );

  const refreshProfile = useCallback(async () => {
    setUser(await api.me());
  }, []);

  const registerAndSignIn = useCallback(
    async (payload: { email: string; password: string; full_name?: string }) => {
      await api.register(payload);
      await signIn(payload.email, payload.password);
    },
    [signIn]
  );

  const signOut = useCallback(async () => {
    await api.logout();
    resetAuthState();
  }, [resetAuthState]);

  const activeOrg = useMemo(() => {
    if (!organizations.length) return null;
    return organizations.find((org) => org.id === activeOrgId) || organizations[0];
  }, [organizations, activeOrgId]);

  return (
    <AuthContext.Provider
      value={{
        user,
        organizations,
        activeOrg,
        loading,
        setActiveOrgId,
        refreshOrganizations,
        signIn,
        verifyTwoFactor,
        refreshProfile,
        registerAndSignIn,
        signOut,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
