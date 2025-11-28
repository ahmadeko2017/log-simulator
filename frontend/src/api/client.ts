import type { EngineStatus, EventRecord, Metrics, Scenario, Severity } from '../types';

const fallbackHost = typeof window !== 'undefined' ? window.location.hostname : '127.0.0.1';
const fallbackProtocol = typeof window !== 'undefined' ? window.location.protocol : 'http:';
const rawBase =
  import.meta.env.VITE_API_BASE ||
  `${fallbackProtocol}//${fallbackHost}:8000`;

const API_BASE = rawBase.replace(/\/+$/, '');
const WS_URL = `${API_BASE.replace(/^http/i, 'ws')}/ws/events`;

async function http<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text();
    const detail = text || res.statusText || 'Request failed';
    throw new Error(`${res.status} ${detail}`.trim());
  }
  return res.json() as Promise<T>;
}

export const api = {
  status: () => http<EngineStatus>('/api/status'),
  start: () => http<EngineStatus>('/api/engine/start', { method: 'POST' }),
  stop: () => http<EngineStatus>('/api/engine/stop', { method: 'POST' }),
  metrics: () => http<Metrics>('/api/metrics'),
  getNoise: () => http<{ noise_enabled: boolean }>('/api/noise'),
  setNoise: (enabled: boolean) => http<{ noise_enabled: boolean }>(`/api/noise?enabled=${enabled}`, { method: 'POST' }),
  getPlatformFilter: () => http<{ platform_filter: string[] }>('/api/platform-filter'),
  setPlatformFilter: (platforms: string[]) =>
    http<{ platform_filter: string[] }>('/api/platform-filter', {
      method: 'POST',
      body: JSON.stringify(platforms),
      headers: { 'Content-Type': 'application/json' },
    }),
  scenarios: () => http<Scenario[]>('/api/scenarios'),
  createScenario: (body: Partial<Scenario>) =>
    http<Scenario>('/api/scenarios', { method: 'POST', body: JSON.stringify(body) }),
  updateScenario: (id: string, body: Partial<Scenario>) =>
    http<Scenario>(`/api/scenarios/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  replaceScenario: (id: string, body: Partial<Scenario>) =>
    http<Scenario>(`/api/scenarios/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteScenario: (id: string) => http<void>(`/api/scenarios/${id}`, { method: 'DELETE' }),
  triggerBurst: (id: string) => http<Scenario>(`/api/scenarios/${id}/burst`, { method: 'POST' }),
  logs: (params?: { severity?: Severity; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.severity) search.set('severity', params.severity);
    if (params?.limit) search.set('limit', String(params.limit));
    const qs = search.toString() ? `?${search.toString()}` : '';
    return http<EventRecord[]>(`/api/logs${qs}`);
  },
  exportLogs: (params?: { severity?: Severity; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.severity) search.set('severity', params.severity);
    if (params?.limit) search.set('limit', String(params.limit));
    const qs = search.toString() ? `?${search.toString()}` : '';
    return http<EventRecord[]>(`/api/logs/export${qs}`);
  },
};

export { API_BASE, WS_URL };
