/**
 * Authenticated local IPC client for AEGIS AV Engine (127.0.0.1:17842).
 * Reads the ACL-protected ipc.token automatically inside Tauri, or from manual
 * localStorage entry when previewing in a standard browser.
 */

const DEFAULT_API_BASE = "http://127.0.0.1:17842";
const TOKEN_STORAGE_KEY = "aegis_ipc_token";

export interface IpcCreds {
  apiBase: string;
  token: string;
}

let cachedCreds: IpcCreds | null = null;

export async function resolveCredentials(): Promise<IpcCreds> {
  if (cachedCreds && cachedCreds.token) {
    return cachedCreds;
  }

  // Try Tauri IPC bridge first
  const win = window as unknown as { __TAURI_INTERNALS__?: unknown };
  if (win.__TAURI_INTERNALS__) {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const res = await invoke<{ api_base: string; token: string | null }>("get_ipc_credentials");
      if (res?.token) {
        cachedCreds = { apiBase: res.api_base || DEFAULT_API_BASE, token: res.token };
        return cachedCreds;
      }
    } catch {
      // fall through
    }
  }

  const stored = localStorage.getItem(TOKEN_STORAGE_KEY) || "";
  cachedCreds = { apiBase: DEFAULT_API_BASE, token: stored };
  return cachedCreds;
}

export function setManualToken(token: string): void {
  const clean = token.trim();
  localStorage.setItem(TOKEN_STORAGE_KEY, clean);
  cachedCreds = { apiBase: DEFAULT_API_BASE, token: clean };
}

export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const creds = await resolveCredentials();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (creds.token) {
    headers["Authorization"] = `Bearer ${creds.token}`;
  }

  const resp = await fetch(`${creds.apiBase}${path}`, {
    ...init,
    headers,
  });

  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // ignore
    }
    throw new Error(detail);
  }

  return (await resp.json()) as T;
}

export const aegisApi = {
  health: () => fetch(`${DEFAULT_API_BASE}/health`).then((r) => r.json()),
  overview: () => apiRequest<any>("/api/overview"),
  defenderStatus: () => apiRequest<any>("/api/defender/status"),
  triggerDefenderScan: (scanType: "QuickScan" | "FullScan") =>
    apiRequest<any>("/api/defender/scan", { method: "POST", body: JSON.stringify({ scan_type: scanType }) }),
  scans: () => apiRequest<any>("/api/scans"),
  startScan: (mode: string, targets?: string[]) =>
    apiRequest<any>("/api/scans/start", { method: "POST", body: JSON.stringify({ mode, targets }) }),
  pauseScan: () => apiRequest<any>("/api/scans/pause", { method: "POST" }),
  resumeScan: () => apiRequest<any>("/api/scans/resume", { method: "POST" }),
  cancelScan: () => apiRequest<any>("/api/scans/cancel", { method: "POST" }),
  scanFile: (filePath: string) =>
    apiRequest<any>("/api/scans/file", { method: "POST", body: JSON.stringify({ file_path: filePath }) }),
  threats: () => apiRequest<any>("/api/threats"),
  threatIntel: () => apiRequest<any>("/api/threat-intel"),
  syncThreatIntel: () => apiRequest<any>("/api/threat-intel/sync", { method: "POST" }),
  reloadYara: () => apiRequest<any>("/api/threat-intel/reload-yara", { method: "POST" }),
  processes: () => apiRequest<any>("/api/processes"),
  terminateProcess: (pid: number) =>
    apiRequest<any>(`/api/processes/${pid}/terminate`, { method: "POST", body: JSON.stringify({ confirm: true }) }),
  persistence: () => apiRequest<any>("/api/persistence"),
  network: () => apiRequest<any>("/api/network"),
  blockIp: (ip: string) =>
    apiRequest<any>("/api/network/block", { method: "POST", body: JSON.stringify({ ip }) }),
  unblockIp: (ip: string) =>
    apiRequest<any>("/api/network/unblock", { method: "POST", body: JSON.stringify({ ip }) }),
  ransomware: () => apiRequest<any>("/api/ransomware"),
  quarantine: () => apiRequest<any>("/api/quarantine"),
  restoreQuarantine: (id: string) =>
    apiRequest<any>(`/api/quarantine/${id}/restore`, { method: "POST", body: JSON.stringify({ confirm: true }) }),
  deleteQuarantine: (id: string) =>
    apiRequest<any>(`/api/quarantine/${id}/delete`, { method: "POST", body: JSON.stringify({ confirm: true }) }),
  reports: () => apiRequest<any>("/api/reports"),
  exportReport: () => apiRequest<any>("/api/reports/export", { method: "POST" }),
  getSettings: () => apiRequest<any>("/api/settings"),
  saveSettings: (cfg: any) =>
    apiRequest<any>("/api/settings", { method: "PUT", body: JSON.stringify(cfg) }),
  testSiem: () => apiRequest<any>("/api/siem/test", { method: "POST" }),
};
