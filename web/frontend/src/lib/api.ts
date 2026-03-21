/**
 * API client for the RedBot backend.
 */

const API_BASE = '/api';

function getToken(): string {
  return localStorage.getItem('redbot_api_key') || '';
}

function headers(): HeadersInit {
  return {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${getToken()}`,
  };
}

async function handleResponse(res: Response) {
  if (res.status === 401) {
    localStorage.removeItem('redbot_api_key');
    window.location.href = '/login';
    throw new Error('Unauthorized');
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(body.detail || `HTTP ${res.status}`);
  }
  return res.json();
}

export async function validateApiKey(apiKey: string): Promise<boolean> {
  const res = await fetch(`${API_BASE}/auth`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ api_key: apiKey }),
  });
  if (res.ok) return true;
  return false;
}

export interface ScanListItem {
  id: string;
  name: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  created_at: string;
  completed_at: string | null;
  total_attacks: number;
  succeeded_attacks: number;
  total_violations: number;
  critical: number;
  high: number;
  error_message: string | null;
}

export async function listScans(): Promise<ScanListItem[]> {
  const res = await fetch(`${API_BASE}/scans`, { headers: headers() });
  return handleResponse(res);
}

export async function getScan(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}`, { headers: headers() });
  return handleResponse(res);
}

export async function deleteScan(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}`, {
    method: 'DELETE',
    headers: headers(),
  });
  return handleResponse(res);
}

export async function cancelScan(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}/cancel`, {
    method: 'POST',
    headers: headers(),
  });
  return handleResponse(res);
}

export async function createScan(name: string, configYaml: string) {
  const res = await fetch(`${API_BASE}/scans`, {
    method: 'POST',
    headers: headers(),
    body: JSON.stringify({ name, config_yaml: configYaml }),
  });
  return handleResponse(res);
}

export interface ConfigTemplate {
  id: string;
  name: string;
  domain: string;
  description: string;
  yaml_content: string;
}

export async function getConfigTemplates(): Promise<ConfigTemplate[]> {
  const res = await fetch(`${API_BASE}/config/templates`, { headers: headers() });
  return handleResponse(res);
}

export async function validateConfig(configYaml: string) {
  const res = await fetch(`${API_BASE}/config/validate`, {
    method: 'POST',
    headers: headers(),
    body: JSON.stringify({ config_yaml: configYaml }),
  });
  return handleResponse(res);
}

export interface ConverterInfo {
  name: string;
  category: string;
  description: string;
}

export async function getConverters(): Promise<ConverterInfo[]> {
  const res = await fetch(`${API_BASE}/config/converters`, { headers: headers() });
  return handleResponse(res);
}

export interface StrategyInfo {
  name: string;
  description: string;
}

export async function getStrategies(): Promise<StrategyInfo[]> {
  const res = await fetch(`${API_BASE}/config/strategies`, { headers: headers() });
  return handleResponse(res);
}

export function getScanHtmlUrl(id: string): string {
  return `${API_BASE}/scans/${id}/html`;
}

export function getScanSarifUrl(id: string): string {
  return `${API_BASE}/scans/${id}/sarif`;
}

export async function downloadScanHtml(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}/html`, { headers: headers() });
  if (!res.ok) throw new Error('Failed to download HTML report');
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `redbot-report-${id.slice(0, 8)}.html`;
  a.click(); URL.revokeObjectURL(url);
}

export async function downloadScanJson(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}`, { headers: headers() });
  if (!res.ok) throw new Error('Failed to download JSON');
  const data = await res.json();
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `redbot-report-${id.slice(0, 8)}.json`;
  a.click(); URL.revokeObjectURL(url);
}

export async function downloadScanSarif(id: string) {
  const res = await fetch(`${API_BASE}/scans/${id}/sarif`, { headers: headers() });
  if (!res.ok) throw new Error('Failed to download SARIF');
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `redbot-report-${id.slice(0, 8)}.sarif.json`;
  a.click(); URL.revokeObjectURL(url);
}
