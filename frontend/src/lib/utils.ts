import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type {
  AssetCriticality,
  AssetEnvironment,
  AssetStatus,
  AssetType,
  MembershipRole,
} from "@/types/api";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatUtcDate(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Invalid date";
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Unknown";
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return "Just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  repository: "GitHub Repository",
  database: "Database",
  backend_service: "Backend Service",
  api: "API Endpoint",
  ai_application: "AI Application",
};

export const ASSET_ENV_LABELS: Record<AssetEnvironment, string> = {
  production: "Production",
  staging: "Staging",
  development: "Development",
};

export const ASSET_STATUS_LABELS: Record<AssetStatus, string> = {
  active: "Active",
  inactive: "Inactive",
  pending_connection: "Pending Connection",
};

export const ROLE_LABELS: Record<MembershipRole, string> = {
  owner: "Owner",
  admin: "Admin",
  developer: "Developer",
  security_analyst: "Security Analyst",
  viewer: "Viewer",
};

export const CRITICALITY_COLOR: Record<AssetCriticality, string> = {
  critical: "#FF4D5A",
  high: "#FF4D5A",
  medium: "#FF4D5A",
  low: "#22E06A",
};

export function canManageOrg(role: MembershipRole | undefined): boolean {
  return role === "owner" || role === "admin";
}

export function canWriteAssets(role: MembershipRole | undefined): boolean {
  return role === "owner" || role === "admin" || role === "developer";
}

export function canDeleteAssets(role: MembershipRole | undefined): boolean {
  return role === "owner" || role === "admin";
}

export function canViewAuditLogs(role: MembershipRole | undefined): boolean {
  return role === "owner" || role === "admin" || role === "security_analyst";
}
