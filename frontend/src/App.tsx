import { useEffect, useMemo, useRef, useState } from 'react';
import { api, WS_URL } from './api/client';
import type { EngineStatus, EventRecord, Metrics, Scenario, Severity } from './types';

type Tab = 'dashboard' | 'scenarios' | 'logs' | 'settings';
type ScenarioFormState = {
  name: string;
  application: string;
  severity: Severity;
  probability: number;
  platforms: string[];
  pattern: string;
  burst_rate: number | string;
  burst_duration_sec: number | string;
  cooldown_rate: number | string;
  expected_alert: string;
  message: string;
  enabled: boolean;
  java_overrides: Record<string, string>;
  java_stacktrace_enabled: boolean;
  java_field_flags: Record<string, boolean>;
  linux_overrides: Record<string, string>;
  linux_field_flags: Record<string, boolean>;
};

const severityColors: Record<'dark' | 'light', Record<Severity, string>> = {
  dark: {
    INFO: 'bg-emerald-500/20 text-emerald-200',
    WARN: 'bg-amber-500/20 text-amber-200',
    ERROR: 'bg-rose-500/20 text-rose-200',
    CRITICAL: 'bg-red-600/30 text-red-100',
  },
  light: {
    INFO: 'bg-emerald-100 text-emerald-800 border border-emerald-200',
    WARN: 'bg-amber-100 text-amber-800 border border-amber-200',
    ERROR: 'bg-rose-100 text-rose-800 border border-rose-200',
    CRITICAL: 'bg-red-100 text-red-800 border border-red-200',
  },
};
const platformOptions = ['linux_syslog', 'nginx_error', 'java_app', 'api_json', 'k8s_event', 'aws_cloudwatch', 'mq_broker'];
const platformTooltips: Record<string, string> = {
  java_app:
    'Java format: 2025-11-29 16:42:11.824 ERROR [AUTH-SERVICE] [http-nio-8080-exec-12]\\nc.b.n.auth.service.LoginService - Authentication failed\\nUser: johndoe\\nReason: Invalid credentials\\nIP: 10.12.45.23\\nTraceID: f92c91b2c5844d0e9d2c29dfe13c6e74',
};

const pad = (n: number, width = 2) => String(n).padStart(width, '0');
const formatJavaTime = (d: Date) =>
  `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes()
  )}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
const javaServiceTag = (raw: string) => {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/-{2,}/g, '-').replace(/^[-_]+|[-_]+$/g, '');
  return (cleaned || 'APP').replace(/_/g, '-').toUpperCase();
};
const javaLoggerName = (tag: string) => {
  const parts = tag.toLowerCase().split(/[-_]+/).filter(Boolean);
  const packageName = ['c', 'b', 'n', ...parts, 'service'].join('.');
  const classStub = parts.map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join('') || 'App';
  const className = classStub.toLowerCase().endsWith('service') ? classStub : `${classStub}Service`;
  return `${packageName}.${className}`;
};
const formatLinuxTime = (d: Date) =>
  d.toLocaleString('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).replace(',', '');

type JavaPreviewInput = Pick<Scenario, 'application' | 'severity' | 'message'> & {
  id?: string;
  name?: string;
  java_stacktrace_enabled?: boolean | null;
};

function Toggle({ checked, onChange }: { checked: boolean; onChange: (value: boolean) => void }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition ${
        checked ? 'bg-sky-500' : 'bg-slate-500/60'
      }`}
    >
      <span
        className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition ${
          checked ? 'translate-x-5' : 'translate-x-1'
        }`}
      />
    </button>
  );
}

const buildJavaPreview = (
  scenario: JavaPreviewInput,
  overrides?: Record<string, string>,
  includeStacktrace = true,
  fieldFlags?: Record<string, boolean>
) => {
  const ts = formatJavaTime(new Date());
  const ov = overrides || {};
  const flags = {
    user: true,
    reason: true,
    ip: true,
    trace: true,
    agent: true,
    ...(fieldFlags || {}),
  };
  const serviceTag = javaServiceTag(ov.service || scenario.application || scenario.id || scenario.name || 'APP');
  const logger = ov.logger_name || javaLoggerName(serviceTag);
  const reason = ov.reason || (scenario.message.toLowerCase().includes('auth') ? 'Invalid credentials' : scenario.message);
  const user = ov.user_name || 'johndoe';
  const ip = ov.ip_address || '10.12.45.23';
  const trace = ov.trace_id || 'f92c91b2c5844d0e9d2c29dfe13c6e74';
  const span = ov.span_id || 'span-1';
  const session = ov.session_id || 'sess-12345';
  const method = ov.http_method || 'POST';
  const path = ov.http_path || '/api/login';
  const agent = ov.user_agent || 'Mobile/17.4 (iOS)';
  const thread = ov.thread_name || 'http-nio-8080-exec-12';
  const exception = ov.exception || 'java.lang.SecurityException: Invalid credentials';
  let out = `${ts} ${scenario.severity} [${serviceTag}] [${thread}]
${logger} - ${scenario.message}
${flags.user ? `User: ${user}\n` : ''}${flags.reason ? `Reason: ${reason}\n` : ''}${flags.ip ? `IP: ${ip}\n` : ''}${flags.trace ? `TraceID: ${trace} | Span: ${span} | Session: ${session} | Req: ${method} ${path}\n` : ''}${flags.agent ? `Agent: ${agent}` : ''}`.trimEnd();
  if (includeStacktrace) {
    out += `\nStacktrace:\n${exception}\n\\tat ${logger}.handle(${serviceTag}.java:123)\n\\tat ${logger}.dispatch(${serviceTag}.java:88)\n\\tat java.base/java.lang.Thread.run(Thread.java:840)`;
  }
  return out;
};

const buildLinuxPreview = (
  scenario: Pick<Scenario, 'severity' | 'message'> & { host?: string; service?: string },
  overrides?: Record<string, string>,
  fieldFlags?: Record<string, boolean>
) => {
  const ts = formatLinuxTime(new Date());
  const ov = overrides || {};
  const flags = {
    host: true,
    service: true,
    pid: true,
    severity: true,
    message: true,
    ...(fieldFlags || {}),
  };
  const host = ov.host || scenario.service || 'app01';
  const service = ov.service || scenario.service || 'service';
  const pid = ov.pid || '1234';
  const severity = ov.severity || scenario.severity;
  const message = ov.message || scenario.message;
  const parts = [ts];
  parts.push(flags.host ? host : '-');
  parts.push(flags.service ? `${service}[${flags.pid ? pid : ''}]` : '-');
  let line = parts.join(' ') + ': ';
  const sevPart = flags.severity ? severity : '';
  const msgPart = flags.message ? message : '';
  if (sevPart && msgPart) line += `${sevPart} - ${msgPart}`;
  else if (sevPart) line += sevPart;
  else line += msgPart;
  return line;
};

function App() {
  const [activeTab, setActiveTab] = useState<Tab>('dashboard');
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [liveEvents, setLiveEvents] = useState<EventRecord[]>([]);
  const [logs, setLogs] = useState<EventRecord[]>([]);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [groupByService, setGroupByService] = useState<boolean>(true);
  const [expandedScenario, setExpandedScenario] = useState<string | null>(null);
  const [showScenarioForm, setShowScenarioForm] = useState<boolean>(false);
  const [platformFilter, setPlatformFilter] = useState<string[]>([]);
  const [platformViewFilter, setPlatformViewFilter] = useState<string[]>([]);
  const [showPlatformFilter, setShowPlatformFilter] = useState<boolean>(false);
  const [loading, setLoading] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [noiseEnabled, setNoiseEnabled] = useState<boolean>(true);
  const [scenarioSearch, setScenarioSearch] = useState<string>('');
  const [scenarioSort, setScenarioSort] = useState<{ by: 'name' | 'probability' | 'severity' | 'application'; dir: 'asc' | 'desc' }>({ by: 'name', dir: 'asc' });
  const [scenarioForm, setScenarioForm] = useState<ScenarioFormState>({
    name: '',
    application: '',
    severity: 'ERROR' as Severity,
    probability: 0.1,
    platforms: [] as string[],
    pattern: '',
    burst_rate: '',
    burst_duration_sec: '',
    cooldown_rate: '',
    expected_alert: '',
    message: '',
    enabled: true,
    java_overrides: {},
    java_stacktrace_enabled: true,
    java_field_flags: {
      user: true,
      reason: true,
      ip: true,
      trace: true,
      agent: true,
    },
    linux_overrides: {},
    linux_field_flags: {
      host: true,
      service: true,
      pid: true,
      severity: true,
      message: true,
    },
  });
  const [editingScenario, setEditingScenario] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const isRunning = status?.running ?? false;

  // Initial load
  useEffect(() => {
    refreshStatus();
    refreshScenarios();
    refreshMetrics();
    refreshNoise();
    refreshPlatformFilter();
  }, []);

  // Poll status regularly
  useEffect(() => {
    const id = setInterval(() => refreshStatus(), 2500);
    return () => clearInterval(id);
  }, []);

  // Poll metrics regularly
  useEffect(() => {
    const id = setInterval(() => refreshMetrics(), 3000);
    return () => clearInterval(id);
  }, []);

  // WebSocket stream for live events
  useEffect(() => {
    let retry: number | undefined;
    const connect = () => {
      const ws = new WebSocket(WS_URL);
      wsRef.current = ws;
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        retry = window.setTimeout(connect, 2000);
      };
      ws.onerror = () => ws.close();
      ws.onmessage = (evt) => {
        try {
          const payload = JSON.parse(evt.data);
          if (payload.type === 'ping') return;
          const incoming = payload as EventRecord;
          setLiveEvents((prev) => {
            const merged = [incoming, ...prev];
            const seen = new Set<string>();
            const deduped: EventRecord[] = [];
            for (const ev of merged) {
              if (seen.has(ev.id)) continue;
              seen.add(ev.id);
              deduped.push(ev);
              if (deduped.length >= 50) break;
            }
            return deduped;
          });
        } catch (err) {
          console.error(err);
        }
      };
    };
    connect();
    return () => {
      if (retry) window.clearTimeout(retry);
      wsRef.current?.close();
    };
  }, []);

  useEffect(() => {
    if (activeTab === 'logs') {
      refreshLogs();
    }
  }, [activeTab, severityFilter]);

  async function refreshStatus() {
    try {
      const data = await api.status();
      setStatus(data);
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Tidak dapat mengambil status backend: ${String(err)}`);
    }
  }

  async function refreshMetrics() {
    try {
      const data = await api.metrics();
      setMetrics(data);
      setPlatformFilter(data.platform_filter || []);
    } catch (err) {
      console.error(err);
    }
  }

  async function refreshNoise() {
    try {
      const res = await api.getNoise();
      setNoiseEnabled(res.noise_enabled);
    } catch (err) {
      console.error(err);
    }
  }

  async function refreshPlatformFilter() {
    try {
      const res = await api.getPlatformFilter();
      setPlatformFilter(res.platform_filter || []);
    } catch (err) {
      console.error(err);
    }
  }

  async function refreshScenarios() {
    try {
      const data = await api.scenarios();
      setScenarios(data);
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Gagal memuat skenario dari backend: ${String(err)}`);
    }
  }

  async function refreshLogs() {
    try {
      const data = await api.logs({
        severity: severityFilter === 'ALL' ? undefined : severityFilter,
        limit: 120,
      });
      setLogs(data);
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Gagal memuat log dari backend: ${String(err)}`);
    }
  }

  async function downloadLogs() {
    try {
      const data = await api.exportLogs({
        severity: severityFilter === 'ALL' ? undefined : severityFilter,
        limit: 500,
      });
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'ews-simulator-logs.json';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error(err);
      setError(`Gagal mengunduh log: ${String(err)}`);
    }
  }

  async function downloadScenarios() {
    try {
      const data = await api.scenarios();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'scenarios.json';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error(err);
      setError(`Gagal mengunduh konfigurasi skenario: ${String(err)}`);
    }
  }

  async function toggleNoise() {
    const next = !noiseEnabled;
    setNoiseEnabled(next);
    try {
      await api.setNoise(next);
      await refreshPlatformFilter();
    } catch (err) {
      console.error(err);
      setError(`Gagal mengubah noise: ${String(err)}`);
      setNoiseEnabled(!next);
    }
  }

  async function togglePlatformFilter(name: string) {
    setPlatformFilter((prev) => {
      const exists = prev.includes(name);
      const next = exists ? prev.filter((p) => p !== name) : [...prev, name];
      api
        .setPlatformFilter(next)
        .then(() => refreshStatus())
        .catch((err) => {
          console.error(err);
          setError(`Gagal mengubah filter platform: ${String(err)}`);
        });
      return next;
    });
  }

  function LogCard({ log }: { log: EventRecord }) {
    const cardRow = theme === 'dark' ? 'bg-slate-800/60 border border-slate-700 text-slate-200' : 'bg-white border border-slate-200 text-slate-900';
    return (
      <div className={`rounded-xl px-3 py-2 ${cardRow}`}>
        <div className="flex items-center gap-3">
          <SeverityBadge severity={log.severity} theme={theme} />
          <div className="flex-1">
            <div className="flex items-center gap-3 flex-wrap">
              <span className={`font-semibold ${textPrimary}`}>{log.scenario}</span>
              <span className={`text-xs ${mutedText}`}>
                {new Date(log.timestamp).toLocaleTimeString()} · {log.host} · {log.service}
              </span>
              <div className="flex gap-1 flex-wrap">
                {log.platforms.map((p) => (
                  <span
                    key={p}
                    title={platformTooltips[p] || ''}
                    className={`text-[10px] px-2 py-1 rounded-full ${
                      theme === 'dark'
                        ? 'bg-slate-700/70 text-slate-200'
                        : 'bg-slate-100 text-slate-700 border border-slate-200'
                    }`}
                  >
                    {p}
                  </span>
                ))}
              </div>
            </div>
            <p className={textPrimary}>{log.message}</p>
            <div className="mt-2 grid md:grid-cols-2 gap-2">
              {Object.entries(log.formatted || {}).map(([platform, text]) => (
                <div
                  key={platform}
                  className={`text-xs ${mutedText} ${
                    theme === 'dark' ? 'bg-slate-900/70 border border-slate-800' : 'bg-slate-100 border border-slate-200'
                  } rounded-lg px-2 py-2`}
                >
                  <p className="text-[11px] uppercase tracking-wide">{platform}</p>
                  <code className={`${textPrimary} block break-words whitespace-pre-wrap`}>{text}</code>
                </div>
              ))}
            </div>
            <details className="mt-2 text-xs text-slate-400">
              <summary className="cursor-pointer text-slate-300">context</summary>
              <div className="mt-1 flex flex-wrap gap-3">
                <span>trace: {String(log.extra?.trace_id ?? '')}</span>
                <span>span: {String(log.extra?.span_id ?? '')}</span>
                <span>user: {String(log.extra?.user_id ?? '')}</span>
                <span>ip: {String(log.extra?.ip_address ?? '')}</span>
                <span>session: {String(log.extra?.session_id ?? '')}</span>
                <span>req: {`${String(log.extra?.http_method ?? '')} ${String(log.extra?.http_path ?? '')}`}</span>
                <span>tenant: {String(log.extra?.tenant ?? '')}</span>
                <span>region: {String(log.extra?.region ?? '')}</span>
                <span>env: {String(log.extra?.env ?? '')}</span>
              </div>
            </details>
          </div>
        </div>
      </div>
    );
  }

  async function handleStart() {
    setLoading(true);
    try {
      const data = await api.start();
      setStatus(data);
      await refreshStatus();
      await refreshMetrics();
      await refreshNoise();
      await refreshPlatformFilter();
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Start engine gagal: ${String(err)}. Pastikan backend aktif dan CORS mengizinkan host ini.`);
    } finally {
      setLoading(false);
    }
  }

  async function handleStop() {
    setLoading(true);
    try {
      const data = await api.stop();
      setStatus(data);
      await refreshStatus();
      await refreshMetrics();
      await refreshNoise();
      await refreshPlatformFilter();
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Stop engine gagal: ${String(err)}. Cek koneksi backend.`);
    } finally {
      setLoading(false);
    }
  }

  async function toggleScenario(scenario: Scenario, enabled: boolean) {
    setScenarios((prev) => prev.map((s) => (s.id === scenario.id ? { ...s, enabled } : s)));
    try {
      const updated = await api.updateScenario(scenario.id, { enabled });
      setScenarios((prev) => prev.map((s) => (s.id === scenario.id ? updated : s)));
    } catch (err) {
      console.error(err);
      refreshScenarios();
    }
  }

  async function changeProbability(scenario: Scenario, probability: number) {
    setScenarios((prev) => prev.map((s) => (s.id === scenario.id ? { ...s, probability } : s)));
    try {
      const updated = await api.updateScenario(scenario.id, { probability });
      setScenarios((prev) => prev.map((s) => (s.id === scenario.id ? updated : s)));
    } catch (err) {
      console.error(err);
      refreshScenarios();
    }
  }

  async function bulkScenarioEnable(enabled: boolean) {
    setLoading(true);
    try {
      const updates = filteredScenarios.map((s) => api.updateScenario(s.id, { enabled }));
      const results = await Promise.all(updates);
      const next = scenarios.map((s) => {
        const updated = results.find((r) => r.id === s.id);
        return updated ? updated : s;
      });
      setScenarios(next);
    } catch (err) {
      console.error(err);
      setError(`Bulk update gagal: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }

  const handleScenarioInput = (field: string, value: string | boolean | number) => {
    setScenarioForm((prev) => ({ ...prev, [field]: value }));
  };
  const handleJavaOverride = (field: string, value: string) => {
    setScenarioForm((prev) => ({
      ...prev,
      java_overrides: { ...(prev.java_overrides || {}), [field]: value },
    }));
  };
  const handleJavaFlag = (field: string, value: boolean) => {
    setScenarioForm((prev) => ({
      ...prev,
      java_field_flags: { ...(prev.java_field_flags || {}), [field]: value },
    }));
  };
  const handleLinuxOverride = (field: string, value: string) => {
    setScenarioForm((prev) => ({
      ...prev,
      linux_overrides: { ...(prev.linux_overrides || {}), [field]: value },
    }));
  };
  const handleLinuxFlag = (field: string, value: boolean) => {
    setScenarioForm((prev) => ({
      ...prev,
      linux_field_flags: { ...(prev.linux_field_flags || {}), [field]: value },
    }));
  };
  const resetJavaOverrides = () => {
    setScenarioForm((prev) => ({
      ...prev,
      java_overrides: {},
      java_field_flags: { user: true, reason: true, ip: true, trace: true, agent: true },
      java_stacktrace_enabled: true,
    }));
  };
  const toggleScenarioPlatform = (platform: string) => {
    setScenarioForm((prev) => {
      const exists = prev.platforms.includes(platform);
      const next = exists ? prev.platforms.filter((p) => p !== platform) : [...prev.platforms, platform];
      return { ...prev, platforms: next };
    });
  };

  async function submitScenarioForm() {
    const burstRate = scenarioForm.burst_rate === '' ? undefined : Number(scenarioForm.burst_rate);
    const burstDuration =
      scenarioForm.burst_duration_sec === '' ? undefined : Number(scenarioForm.burst_duration_sec);
    const cooldown = scenarioForm.cooldown_rate === '' ? undefined : Number(scenarioForm.cooldown_rate);
    const javaOverrides = Object.fromEntries(
      Object.entries(scenarioForm.java_overrides || {}).filter(([, v]) => v !== '')
    );
    const payload = {
      name: scenarioForm.name,
      severity: scenarioForm.severity,
      application: scenarioForm.application || undefined,
      probability: Number(scenarioForm.probability),
      platforms: scenarioForm.platforms,
      message: scenarioForm.message,
      enabled: scenarioForm.enabled,
      pattern: scenarioForm.pattern || undefined,
      burst_rate: burstRate,
      burst_duration_sec: burstDuration,
      cooldown_rate: cooldown,
      expected_alert: scenarioForm.expected_alert || undefined,
      java_overrides: Object.keys(javaOverrides).length ? javaOverrides : undefined,
      java_stacktrace_enabled: scenarioForm.java_stacktrace_enabled,
      java_field_flags: scenarioForm.java_field_flags,
      linux_overrides: Object.keys(scenarioForm.linux_overrides || {}).length
        ? scenarioForm.linux_overrides
        : undefined,
      linux_field_flags: scenarioForm.linux_field_flags,
    };
    setLoading(true);
    try {
      if (editingScenario) {
        await api.replaceScenario(editingScenario, payload);
      } else {
      await api.createScenario(payload);
    }
    await refreshScenarios();
      setScenarioForm({
        name: '',
        application: '',
        severity: 'ERROR',
        probability: 0.1,
        platforms: [],
        pattern: '',
        burst_rate: '',
        burst_duration_sec: '',
        cooldown_rate: '',
        expected_alert: '',
        message: '',
        enabled: true,
        java_overrides: {},
        java_stacktrace_enabled: true,
        java_field_flags: {
          user: true,
          reason: true,
          ip: true,
          trace: true,
          agent: true,
        },
        linux_overrides: {},
        linux_field_flags: {
          host: true,
          service: true,
          pid: true,
          severity: true,
          message: true,
        },
      });
      setEditingScenario(null);
      setShowScenarioForm(false);
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Gagal menyimpan skenario: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }

  function startEditScenario(scenario: Scenario) {
    setEditingScenario(scenario.id);
    setShowScenarioForm(true);
    setScenarioForm({
      name: scenario.name,
      application: scenario.application || '',
      severity: scenario.severity,
      probability: scenario.probability,
      platforms: scenario.platforms,
      pattern: scenario.pattern || '',
      burst_rate: scenario.burst_rate ?? '',
      burst_duration_sec: scenario.burst_duration_sec ?? '',
      cooldown_rate: scenario.cooldown_rate ?? '',
      expected_alert: scenario.expected_alert ?? '',
      message: scenario.message,
      enabled: scenario.enabled,
      java_overrides: scenario.java_overrides || {},
      java_stacktrace_enabled:
        typeof scenario.java_stacktrace_enabled === 'boolean' ? scenario.java_stacktrace_enabled : true,
      java_field_flags: scenario.java_field_flags || {
        user: true,
        reason: true,
        ip: true,
        trace: true,
        agent: true,
      },
      linux_overrides: scenario.linux_overrides || {},
      linux_field_flags: scenario.linux_field_flags || {
        host: true,
        service: true,
        pid: true,
        severity: true,
        message: true,
      },
    });
  }

  async function deleteScenario(id: string) {
    setLoading(true);
    try {
      await api.deleteScenario(id);
      await refreshScenarios();
      if (editingScenario === id) {
        setEditingScenario(null);
      }
    } catch (err) {
      console.error(err);
      setError(`Gagal menghapus skenario: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }

  async function triggerBurst(id: string) {
    setLoading(true);
    try {
      await api.triggerBurst(id);
      setError(null);
    } catch (err) {
      console.error(err);
      setError(`Burst gagal: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }

  const statusCards = useMemo(() => {
    const lastEvent = status?.last_event_time
      ? new Date(status.last_event_time).toLocaleTimeString()
      : '—';
    return [
      {
        label: 'Engine',
        value: status?.running ? 'Running' : 'Stopped',
        accent: status?.running ? 'text-emerald-300' : 'text-rose-200',
        accentLight: status?.running ? 'text-emerald-700' : 'text-rose-700',
        hint: `WS ${wsConnected ? 'online' : 'offline'}`,
      },
      {
        label: 'Rate (eps)',
        value: metrics ? metrics.events_per_second.toFixed(2) : '—',
        accent: 'text-sky-200',
        accentLight: 'text-sky-700',
        hint: metrics ? `noise ${metrics.noise_enabled ? 'on' : 'off'}` : '',
      },
      {
        label: 'Events',
        value: status?.events_generated ?? 0,
        accent: 'text-slate-100',
        accentLight: 'text-slate-800',
        hint: `last ${lastEvent}`,
      },
      {
        label: 'Error Rate',
        value: `${((status?.error_rate ?? 0) * 100).toFixed(1)}%`,
        accent: 'text-amber-200',
        accentLight: 'text-amber-700',
        hint: '',
      },
      {
        label: 'Active Scenarios',
        value: status?.active_scenarios ?? 0,
        accent: 'text-sky-200',
        accentLight: 'text-sky-700',
        hint: `${status?.active_scenarios ?? 0}/${status?.total_scenarios ?? 0} active`,
      },
    ];
  }, [status, metrics, wsConnected]);

  const filteredLogs = logs;
  const logsGrouped = useMemo(() => {
    if (!groupByService) return null;
    const groups = new Map<string, EventRecord[]>();
    filteredLogs.forEach((log) => {
      const key = log.service || 'unknown';
      const arr = groups.get(key) || [];
      arr.push(log);
      groups.set(key, arr);
    });
    return Array.from(groups.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [filteredLogs, groupByService]);

  const filteredScenarios = useMemo(() => {
    const term = scenarioSearch.toLowerCase().trim();
    const severityRank: Record<Severity, number> = { CRITICAL: 4, ERROR: 3, WARN: 2, INFO: 1 };
    let list = scenarios.filter((s) => {
      if (!term) return true;
      return (
        s.name.toLowerCase().includes(term) ||
        (s.application || '').toLowerCase().includes(term) ||
        s.message.toLowerCase().includes(term) ||
        s.platforms.some((p) => p.toLowerCase().includes(term))
      );
    });
    if (platformViewFilter.length > 0) {
      list = list.filter((s) => s.platforms.some((p) => platformViewFilter.includes(p)));
    }
    list = list.sort((a, b) => {
      const dir = scenarioSort.dir === 'asc' ? 1 : -1;
      if (scenarioSort.by === 'probability') return (a.probability - b.probability) * dir;
      if (scenarioSort.by === 'severity') return (severityRank[a.severity] - severityRank[b.severity]) * dir;
      if (scenarioSort.by === 'application')
        return ((a.application || '').localeCompare(b.application || '')) * dir;
      return a.name.localeCompare(b.name) * dir;
    });
    return list;
  }, [scenarios, scenarioSearch, scenarioSort, platformViewFilter]);
  const allScenariosEnabled =
    filteredScenarios.length > 0 && filteredScenarios.every((s) => s.enabled === true);

  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    if (typeof window !== 'undefined') {
      return (localStorage.getItem('ews-theme') as 'dark' | 'light') || 'dark';
    }
    return 'dark';
  });
  const panelClass =
    theme === 'dark' ? 'rounded-2xl bg-slate-900/70 border border-slate-800' : 'rounded-2xl bg-white border border-slate-200';
  const panelShadow = theme === 'dark' ? 'shadow-soft' : 'shadow-lg shadow-slate-200/60';
  const mutedText = theme === 'dark' ? 'text-slate-400' : 'text-slate-600';
  const textPrimary = theme === 'dark' ? 'text-slate-200' : 'text-slate-900';
  const inputClass =
    theme === 'dark'
      ? 'w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-white'
      : 'w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-slate-900';

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('ews-theme', theme);
  }, [theme]);

  return (
    <div
      className={`min-h-screen ${
        theme === 'dark'
          ? 'text-slate-100 bg-gradient-to-br from-[#0b1220] via-[#0f172a] to-[#0b1220]'
          : 'text-slate-900 bg-gradient-to-br from-[#f8fafc] via-white to-[#e2e8f0]'
      }`}
    >
      <div className="max-w-6xl mx-auto px-6 py-8">
        <header className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <p className={`text-sm uppercase tracking-[0.2em] ${theme === 'dark' ? 'text-sky-300' : 'text-sky-600'}`}>
              EWS Playground
            </p>
            <h1
              className={`text-3xl md:text-4xl font-semibold font-display ${
                theme === 'dark' ? 'text-white' : 'text-slate-900'
              }`}
            >
              Log Simulator Control Panel
            </h1>
            <p className={theme === 'dark' ? 'text-slate-400 max-w-2xl' : 'text-slate-600 max-w-2xl'}>
              Simulate cross-platform incidents, validate alerting rules, and watch the live event stream
              before you hit production.
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap justify-end">
            <span
              className={`px-3 py-2 rounded-lg text-sm border ${
                isRunning
                  ? theme === 'dark'
                    ? 'border-emerald-400/60 bg-emerald-900/30 text-emerald-100'
                    : 'border-emerald-300 bg-emerald-100 text-emerald-900'
                  : theme === 'dark'
                  ? 'border-rose-400/60 bg-rose-900/30 text-rose-100'
                  : 'border-rose-300 bg-rose-100 text-rose-900'
              }`}
            >
              {isRunning ? 'Engine Running' : 'Engine Stopped'}
            </span>
            <label
              className={`flex items-center gap-2 text-sm ${
                theme === 'dark'
                  ? 'text-slate-200 bg-slate-800/60 border border-slate-700'
                  : 'text-slate-700 bg-white border border-slate-300'
              } rounded-lg px-3 py-2 cursor-pointer`}
            >
              <input
                type="checkbox"
                checked={noiseEnabled}
                onChange={toggleNoise}
                className="h-4 w-4 accent-sky-400"
              />
              Noise (INFO/WARN)
            </label>
            <button
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
              className={`px-3 py-2 rounded-lg border ${
                theme === 'dark'
                  ? 'border-slate-700 text-slate-200 hover:border-sky-400/60'
                  : 'border-slate-300 text-slate-700 hover:border-sky-500/60'
              }`}
            >
              {theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
            </button>
            <button
              onClick={isRunning ? handleStop : handleStart}
              disabled={loading}
              className={`px-4 py-2 rounded-lg font-semibold shadow-soft transition ${
                isRunning
                  ? theme === 'dark'
                    ? 'bg-rose-500 hover:bg-rose-400 text-slate-900'
                    : 'bg-rose-500 hover:bg-rose-400 text-white'
                  : theme === 'dark'
                  ? 'bg-sky-500 hover:bg-sky-400 text-slate-900'
                  : 'bg-sky-500 hover:bg-sky-400 text-white'
              } disabled:opacity-40`}
            >
              {loading ? 'Please wait...' : isRunning ? 'Stop' : 'Start'}
            </button>
          </div>
        </header>
        {error && (
          <div className="mt-4 rounded-lg border border-rose-500/60 bg-rose-950/50 px-4 py-3 text-rose-100">
            {error}
          </div>
        )}

        <nav className="mt-8 grid grid-cols-2 md:grid-cols-4 gap-3">
          {(['dashboard', 'scenarios', 'logs', 'settings'] as Tab[]).map((tab) => (
            <button
              key={tab}
              onClick={() => setActiveTab(tab)}
              className={`rounded-xl px-4 py-3 text-left transition border ${
                activeTab === tab
                  ? theme === 'dark'
                    ? 'bg-slate-800/80 border-sky-500/60'
                    : 'bg-sky-100 border-sky-300'
                  : theme === 'dark'
                  ? 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                  : 'bg-white border-slate-200 hover:border-slate-300'
              }`}
            >
              <p className={`text-xs uppercase tracking-wide ${mutedText}`}>{tab}</p>
              <p className={`text-lg font-semibold capitalize ${theme === 'dark' ? 'text-white' : 'text-slate-900'}`}>{tab}</p>
            </button>
          ))}
        </nav>

        {activeTab === 'dashboard' && (
          <section className="mt-8 space-y-6">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {statusCards.map((card) => (
                <div
                  key={card.label}
                  className={`rounded-2xl ${
                    theme === 'dark'
                      ? 'bg-slate-900/70 border border-slate-800'
                      : 'bg-white border border-slate-200'
                  } p-4 ${panelShadow}`}
                >
                  <p className={`text-xs uppercase tracking-wide ${mutedText}`}>
                    {card.label}
                  </p>
                  <p
                    className={`text-2xl font-semibold ${
                      theme === 'dark' ? card.accent : card.accentLight || card.accent
                    }`}
                  >
                    {card.value}
                  </p>
                  {card.hint && <p className={`text-xs ${mutedText}`}>{card.hint}</p>}
                </div>
              ))}
            </div>
            {metrics?.eps_per_severity && (
              <div className="flex flex-wrap gap-3">
                {Object.entries(metrics.eps_per_severity).map(([sev, v]) => (
                  <span
                    key={sev}
                    className={`text-xs px-3 py-2 rounded-full border ${
                      theme === 'dark'
                        ? 'bg-slate-800/70 border-slate-700 text-slate-200'
                        : 'bg-white border-slate-200 text-slate-800'
                    }`}
                  >
                    {sev}: {v.toFixed(2)} eps
                  </span>
                ))}
              </div>
            )}
            <div className={`${panelClass} p-5 ${panelShadow}`}>
              <div className="flex items-center justify-between">
                <div>
                  <p className={`text-sm uppercase tracking-wide ${mutedText}`}>
                    Live Event Stream
                  </p>
                  <p className={`text-lg font-semibold ${theme === 'dark' ? 'text-white' : 'text-slate-900'}`}>
                    {status?.events_generated ?? 0} events | WebSocket {wsConnected ? 'online' : 'offline'}
                  </p>
                </div>
                <span className={`${theme === 'dark' ? 'text-slate-500' : 'text-slate-600'} text-sm`}>
                  Last event:{' '}
                  {status?.last_event_time ? new Date(status.last_event_time).toLocaleTimeString() : '—'}
                </span>
              </div>
              <div className="mt-4 space-y-2 max-h-96 overflow-auto pr-2">
                {liveEvents.length === 0 && (
                  <p className={theme === 'dark' ? 'text-slate-500' : 'text-slate-600'}>
                    No events yet. Start the engine to stream.
                  </p>
                )}
                {liveEvents.map((evt) => (
                  <div
                    key={evt.id}
                    className={`flex items-start gap-3 rounded-xl ${
                      theme === 'dark' ? 'bg-slate-800/60 border border-slate-700/60' : 'bg-white border border-slate-200'
                    } px-3 py-2`}
                  >
                    <SeverityBadge severity={evt.severity} theme={theme} />
                    <div className="flex-1">
                      <div className={`flex items-center gap-3 ${textPrimary}`}>
                        <span className="text-sm font-semibold">{evt.scenario}</span>
                        <span className={`text-xs ${mutedText}`}>
                          {new Date(evt.timestamp).toLocaleTimeString()} · {evt.host} · {evt.service}
                        </span>
                      </div>
                      <p className={textPrimary}>{evt.message}</p>
                      <div className="flex flex-wrap gap-2 mt-1">
                        {evt.platforms.map((p) => (
                          <span
                            key={p}
                            title={platformTooltips[p] || ''}
                            className={`text-xs px-2 py-1 rounded-full ${
                              theme === 'dark'
                                ? 'bg-slate-700/70 text-slate-200'
                                : 'bg-slate-100 text-slate-700 border border-slate-200'
                            }`}
                          >
                            {p}
                          </span>
                        ))}
                      </div>
                      <details className="mt-1 text-xs text-slate-400">
                        <summary className="cursor-pointer text-slate-300">context</summary>
                      <div className="mt-1 flex flex-wrap gap-3">
                        <span>trace: {String(evt.extra?.trace_id ?? '')}</span>
                        <span>span: {String(evt.extra?.span_id ?? '')}</span>
                        <span>user: {String(evt.extra?.user_id ?? '')}</span>
                        <span>ip: {String(evt.extra?.ip_address ?? '')}</span>
                        <span>session: {String(evt.extra?.session_id ?? '')}</span>
                        <span>req: {`${String(evt.extra?.http_method ?? '')} ${String(evt.extra?.http_path ?? '')}`}</span>
                        <span>tenant: {String(evt.extra?.tenant ?? '')}</span>
                        <span>region: {String(evt.extra?.region ?? '')}</span>
                        <span>env: {String(evt.extra?.env ?? '')}</span>
                      </div>
                    </details>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {activeTab === 'scenarios' && (
          <section className="mt-8 space-y-4">
            <div className={`${panelClass} p-5 ${panelShadow}`}>
              <div className="flex items-center justify-between">
                <div>
                  <p className={`text-sm uppercase tracking-wide ${mutedText}`}>Scenario Management</p>
                  <p className={`text-lg font-semibold ${theme === 'dark' ? 'text-white' : 'text-slate-900'}`}>
                    Enable/disable and tune probabilities
                  </p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <input
                    value={scenarioSearch}
                    onChange={(e) => setScenarioSearch(e.target.value)}
                    placeholder="Cari nama/app/platform..."
                    className={`rounded-lg px-3 py-2 border ${
                      theme === 'dark'
                        ? 'bg-slate-800 border-slate-700 text-white'
                        : 'bg-white border-slate-300 text-slate-900'
                    }`}
                  />
                  <button
                    onClick={() => {
                      setShowScenarioForm((prev) => {
                        const next = !prev;
                        if (!next) {
                          setEditingScenario(null);
                        }
                        return next;
                      });
                    }}
                    className={`px-3 py-2 rounded-lg border ${
                      theme === 'dark'
                        ? 'border-slate-700 text-slate-200 hover:border-sky-400/60'
                        : 'border-slate-300 text-slate-700 hover:border-sky-500/60'
                    }`}
                  >
                    {showScenarioForm ? 'Hide form' : 'Add Scenario'}
                  </button>
                  <button
                    onClick={refreshScenarios}
                    className={`px-3 py-2 rounded-lg border ${
                      theme === 'dark'
                        ? 'border-slate-700 text-slate-200 hover:border-sky-400/60'
                        : 'border-slate-300 text-slate-700 hover:border-sky-500/60'
                    }`}
                  >
                    Reload
                  </button>
                  <button
                    onClick={downloadScenarios}
                    className={`px-3 py-2 rounded-lg border ${
                      theme === 'dark'
                        ? 'bg-slate-800 text-slate-100 border-slate-700 hover:border-sky-400/60'
                        : 'bg-white text-slate-800 border-slate-300 hover:border-sky-500/60'
                    }`}
                  >
                    Export Config
                  </button>
                </div>
              </div>
              {showScenarioForm && (
                <div
                  className={`mt-4 rounded-xl p-4 space-y-3 ${
                    theme === 'dark'
                      ? 'border border-slate-800 bg-slate-900/60'
                      : 'border border-slate-200 bg-white'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <h4 className={`font-semibold ${textPrimary}`}>
                      {editingScenario ? 'Edit Scenario' : 'Add Scenario'}
                    </h4>
                    <div className="flex items-center gap-2">
                      {editingScenario && (
                        <button
                          onClick={() => {
                            setEditingScenario(null);
                            setScenarioForm({
                              name: '',
                              application: '',
                              severity: 'ERROR',
                              probability: 0.1,
                              platforms: [],
                              pattern: '',
                              burst_rate: '',
                              burst_duration_sec: '',
                              cooldown_rate: '',
                              expected_alert: '',
                              message: '',
                              enabled: true,
                              java_overrides: {},
                              java_stacktrace_enabled: true,
                              java_field_flags: { user: true, reason: true, ip: true, trace: true, agent: true },
                              linux_overrides: {},
                              linux_field_flags: { host: true, service: true, pid: true, severity: true, message: true },
                            });
                          }}
                          className={`text-sm ${theme === 'dark' ? 'text-slate-300 hover:text-sky-200' : 'text-slate-600 hover:text-sky-600'}`}
                        >
                          Cancel edit
                        </button>
                      )}
                      <button
                        onClick={() => {
                          setShowScenarioForm(false);
                          setEditingScenario(null);
                        }}
                        className={`text-sm ${theme === 'dark' ? 'text-slate-300 hover:text-sky-200' : 'text-slate-600 hover:text-sky-600'}`}
                      >
                        Close
                      </button>
                    </div>
                  </div>
                  <div className="grid md:grid-cols-2 gap-3">
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Name</label>
                      <input
                        value={scenarioForm.name}
                        onChange={(e) => handleScenarioInput('name', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. Cache Miss Surge"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Application / Group</label>
                      <input
                        value={scenarioForm.application}
                        onChange={(e) => handleScenarioInput('application', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. payments, edge, auth"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Severity</label>
                      <select
                        value={scenarioForm.severity}
                        onChange={(e) => handleScenarioInput('severity', e.target.value as Severity)}
                        className={inputClass}
                      >
                        <option value="INFO">INFO</option>
                        <option value="WARN">WARN</option>
                        <option value="ERROR">ERROR</option>
                        <option value="CRITICAL">CRITICAL</option>
                      </select>
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Probability (0-1)</label>
                      <input
                        type="number"
                        step="0.01"
                        min={0}
                        max={1}
                        value={scenarioForm.probability}
                        onChange={(e) => handleScenarioInput('probability', Number(e.target.value))}
                        className={inputClass}
                      />
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Burst rate (0-1, optional)</label>
                      <input
                        type="number"
                        step="0.05"
                        min={0}
                        max={1}
                        value={scenarioForm.burst_rate}
                        onChange={(e) => handleScenarioInput('burst_rate', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. 0.9"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Burst duration (sec)</label>
                      <input
                        type="number"
                        min={0}
                        value={scenarioForm.burst_duration_sec}
                        onChange={(e) => handleScenarioInput('burst_duration_sec', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. 30"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className={`block text-sm ${mutedText}`}>Cooldown rate (0-1)</label>
                      <input
                        type="number"
                        step="0.05"
                        min={0}
                        max={1}
                        value={scenarioForm.cooldown_rate}
                        onChange={(e) => handleScenarioInput('cooldown_rate', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. 0.05"
                      />
                    </div>
                    <div className="space-y-2 md:col-span-1">
                      <label className={`block text-sm ${mutedText}`}>Other pattern (regex, optional)</label>
                      <input
                        value={scenarioForm.pattern}
                        onChange={(e) => handleScenarioInput('pattern', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. ^ERROR\\s+PAYMENT_.*timeout"
                      />
                      <p className={`text-xs ${mutedText}`}>Gunakan untuk platform custom/other; disimpan sebagai pola regex.</p>
                    </div>
                    <div className="space-y-2 md:col-span-2">
                      <label className={`block text-sm ${mutedText}`}>Platforms</label>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {platformOptions.map((opt) => {
                          const checked = scenarioForm.platforms.includes(opt);
                          return (
                            <div
                              key={opt}
                              title={platformTooltips[opt] || ''}
                              className={`flex items-center justify-between gap-3 rounded-lg px-3 py-2 border ${
                                theme === 'dark'
                                  ? 'text-slate-200 bg-slate-800/60 border-slate-700'
                                  : 'text-slate-800 bg-white border-slate-300'
                              }`}
                            >
                              <div className="flex flex-col">
                                <span className="font-medium">{opt}</span>
                                {platformTooltips[opt] && opt !== 'java_app' && (
                                  <span className={`text-[11px] ${mutedText}`}>Preview tooltip tersedia</span>
                                )}
                              </div>
                              <Toggle checked={checked} onChange={() => toggleScenarioPlatform(opt)} />
                            </div>
                          );
                        })}
                      </div>
                    </div>
                    {scenarioForm.platforms.includes('linux_syslog') && (
                      <div
                        className={`space-y-2 md:col-span-2 rounded-lg border px-3 py-3 ${
                          theme === 'dark'
                            ? 'border-slate-800 bg-slate-900/60'
                            : 'border-slate-200 bg-white'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div>
                            <p className="text-sm font-semibold">Linux syslog (advanced)</p>
                            <p className={`text-xs ${mutedText}`}>Override host/service/pid/severity/message or hide lines.</p>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              setScenarioForm((prev) => ({
                                ...prev,
                                linux_overrides: {},
                                linux_field_flags: { host: true, service: true, pid: true, severity: true, message: true },
                              }))
                            }
                            className="text-xs px-2 py-1 rounded border border-slate-300 text-slate-700 hover:border-sky-400"
                          >
                            Reset Linux
                          </button>
                        </div>
                        <div className="grid md:grid-cols-2 gap-2">
                          <input
                            value={scenarioForm.linux_overrides.host || ''}
                            onChange={(e) => handleLinuxOverride('host', e.target.value)}
                            placeholder="Host (e.g. app01)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.linux_overrides.service || ''}
                            onChange={(e) => handleLinuxOverride('service', e.target.value)}
                            placeholder="Service (e.g. auth-service)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.linux_overrides.pid || ''}
                            onChange={(e) => handleLinuxOverride('pid', e.target.value)}
                            placeholder="PID (e.g. 1234)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.linux_overrides.severity || ''}
                            onChange={(e) => handleLinuxOverride('severity', e.target.value)}
                            placeholder="Severity override (INFO/WARN/ERROR)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.linux_overrides.message || ''}
                            onChange={(e) => handleLinuxOverride('message', e.target.value)}
                            placeholder="Message override"
                            className={inputClass}
                          />
                        </div>
                        <div className="grid md:grid-cols-3 gap-2 text-sm">
                          {(['host', 'service', 'pid', 'severity', 'message'] as const).map((k) => (
                            <label
                              key={k}
                              className="flex items-center justify-between gap-3 border rounded-lg px-3 py-2"
                            >
                              <span className={textPrimary}>Include {k}</span>
                              <Toggle checked={scenarioForm.linux_field_flags[k]} onChange={(v) => handleLinuxFlag(k, v)} />
                            </label>
                          ))}
                        </div>
                        <div className="text-xs flex items-center gap-2 flex-wrap">
                          <span className={mutedText}>Preview</span>
                          <div className="flex flex-wrap gap-1">
                            {(['host', 'service', 'pid', 'severity', 'message'] as const).map((k) => (
                              <span
                                key={k}
                                className={`px-2 py-1 rounded-full border text-[11px] ${
                                  scenarioForm.linux_field_flags[k]
                                    ? 'border-emerald-400 text-emerald-600 bg-emerald-50'
                                    : 'border-slate-300 text-slate-500 bg-slate-100'
                                }`}
                              >
                                {k}
                              </span>
                            ))}
                          </div>
                        </div>
                        <pre className={`${textPrimary} text-xs whitespace-pre-wrap`}>
                          {buildLinuxPreview(
                            {
                              severity: scenarioForm.severity,
                              message: scenarioForm.message || 'Sample linux log',
                              service: scenarioForm.application || 'service',
                            },
                            scenarioForm.linux_overrides,
                            scenarioForm.linux_field_flags
                          )}
                        </pre>
                      </div>
                    )}
                    <div className="space-y-2 md:col-span-2">
                      <label className={`block text-sm ${mutedText}`}>Expected alert (hint)</label>
                      <input
                        value={scenarioForm.expected_alert}
                        onChange={(e) => handleScenarioInput('expected_alert', e.target.value)}
                        className={inputClass}
                        placeholder="e.g. PagerDuty P1 within 2 minutes"
                      />
                    </div>
                    <div className="space-y-2 md:col-span-2">
                      <label className={`block text-sm ${mutedText}`}>Message</label>
                      <input
                        value={scenarioForm.message}
                        onChange={(e) => handleScenarioInput('message', e.target.value)}
                        className={inputClass}
                        placeholder="Short error message"
                      />
                    </div>
                    {scenarioForm.platforms.includes('java_app') && (
                      <div
                        className={`space-y-2 md:col-span-2 rounded-lg border px-3 py-3 ${
                          theme === 'dark'
                            ? 'border-slate-800 bg-slate-900/60'
                            : 'border-slate-200 bg-white'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div>
                            <p className="text-sm font-semibold">Java custom fields (optional)</p>
                            <p className={`text-xs ${mutedText}`}>Kosongkan untuk nilai otomatis; centang untuk sembunyikan/ tampilkan.</p>
                          </div>
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => {
                                setScenarioForm((prev) => ({
                                  ...prev,
                                  java_field_flags: {
                                    ...(prev.java_field_flags || {}),
                                    user: true,
                                    reason: true,
                                    ip: true,
                                    trace: true,
                                    agent: true,
                                  },
                                }));
                              }}
                              className="text-xs px-2 py-1 rounded border border-slate-300 text-slate-700 hover:border-sky-400"
                            >
                              Show all lines
                            </button>
                            <button
                              type="button"
                              onClick={resetJavaOverrides}
                              className="text-xs px-2 py-1 rounded border border-slate-300 text-slate-700 hover:border-rose-400"
                            >
                              Clear overrides
                            </button>
                          </div>
                        </div>
                        <div className="grid md:grid-cols-2 gap-2">
                          <input
                            value={scenarioForm.java_overrides.service || ''}
                            onChange={(e) => handleJavaOverride('service', e.target.value)}
                            placeholder="Service name (e.g. auth-service)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.user_name || ''}
                            onChange={(e) => handleJavaOverride('user_name', e.target.value)}
                            placeholder="User (e.g. johndoe)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.ip_address || ''}
                            onChange={(e) => handleJavaOverride('ip_address', e.target.value)}
                            placeholder="IP (e.g. 10.12.45.23)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.trace_id || ''}
                            onChange={(e) => handleJavaOverride('trace_id', e.target.value)}
                            placeholder="Trace ID"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.span_id || ''}
                            onChange={(e) => handleJavaOverride('span_id', e.target.value)}
                            placeholder="Span ID"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.session_id || ''}
                            onChange={(e) => handleJavaOverride('session_id', e.target.value)}
                            placeholder="Session ID"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.http_method || ''}
                            onChange={(e) => handleJavaOverride('http_method', e.target.value)}
                            placeholder="HTTP method (e.g. POST)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.http_path || ''}
                            onChange={(e) => handleJavaOverride('http_path', e.target.value)}
                            placeholder="HTTP path (e.g. /api/login)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.user_agent || ''}
                            onChange={(e) => handleJavaOverride('user_agent', e.target.value)}
                            placeholder="User agent"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.thread_name || ''}
                            onChange={(e) => handleJavaOverride('thread_name', e.target.value)}
                            placeholder="Thread name"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.logger_name || ''}
                            onChange={(e) => handleJavaOverride('logger_name', e.target.value)}
                            placeholder="Logger (e.g. c.b.n.auth.LoginService)"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.reason || ''}
                            onChange={(e) => handleJavaOverride('reason', e.target.value)}
                            placeholder="Reason"
                            className={inputClass}
                          />
                          <input
                            value={scenarioForm.java_overrides.exception || ''}
                            onChange={(e) => handleJavaOverride('exception', e.target.value)}
                            placeholder="Exception line"
                            className={inputClass}
                          />
                          <div className="grid grid-cols-2 gap-2 text-sm md:col-span-2">
                            <label className="flex items-center justify-between gap-3 border rounded-lg px-3 py-2">
                              <div className="text-sm">
                                <p className={textPrimary}>Include stacktrace</p>
                                <p className={`text-xs ${mutedText}`}>Toggle stacktrace lines in Java log</p>
                              </div>
                              <Toggle
                                checked={scenarioForm.java_stacktrace_enabled}
                                onChange={(v) => handleScenarioInput('java_stacktrace_enabled', v)}
                              />
                            </label>
                            {(['user', 'reason', 'ip', 'trace', 'agent'] as const).map((k) => (
                              <label
                                key={k}
                                className="flex items-center justify-between gap-3 border rounded-lg px-3 py-2"
                              >
                                <span className={textPrimary}>Include {k}</span>
                                <Toggle
                                  checked={scenarioForm.java_field_flags[k]}
                                  onChange={(v) => handleJavaFlag(k, v)}
                                />
                              </label>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                    {scenarioForm.platforms.includes('java_app') && (
                      <div
                        className={`space-y-2 md:col-span-2 rounded-lg border px-3 py-2 ${
                          theme === 'dark'
                            ? 'border-slate-800 bg-slate-900/60'
                            : 'border-slate-200 bg-white'
                        }`}
                      >
                        <p className="text-xs uppercase tracking-wide">Java log preview</p>
                        <div className="flex items-center gap-2 text-xs">
                          <span className={`${mutedText}`}>Preview</span>
                          <div className="flex flex-wrap gap-1">
                            {(['user', 'reason', 'ip', 'trace', 'agent'] as const).map((k) => (
                              <span
                                key={k}
                                className={`px-2 py-1 rounded-full border text-[11px] ${
                                  scenarioForm.java_field_flags[k]
                                    ? 'border-emerald-400 text-emerald-600 bg-emerald-50'
                                    : 'border-slate-300 text-slate-500 bg-slate-100'
                                }`}
                              >
                                {k}
                              </span>
                            ))}
                            <span
                              className={`px-2 py-1 rounded-full border text-[11px] ${
                                scenarioForm.java_stacktrace_enabled
                                  ? 'border-emerald-400 text-emerald-600 bg-emerald-50'
                                  : 'border-slate-300 text-slate-500 bg-slate-100'
                              }`}
                            >
                              stacktrace
                            </span>
                          </div>
                        </div>
                        <pre className={`${textPrimary} text-xs whitespace-pre-wrap`}>
                          {buildJavaPreview(
                            {
                              id: scenarioForm.name || 'NEW_SCENARIO',
                              name: scenarioForm.name || 'New Scenario',
                              application: scenarioForm.application || '',
                              severity: scenarioForm.severity,
                              message: scenarioForm.message || 'Authentication failed',
                            },
                            scenarioForm.java_overrides,
                            scenarioForm.java_stacktrace_enabled,
                            scenarioForm.java_field_flags
                          )}
                        </pre>
                        <p className={`text-[11px] ${mutedText}`}>
                          Preview follows the emitted format and updates as you type.
                        </p>
                      </div>
                    )}
                    <div className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={scenarioForm.enabled}
                        onChange={(e) => handleScenarioInput('enabled', e.target.checked)}
                        className="h-4 w-4 accent-sky-400"
                      />
                      <span className="text-slate-200 text-sm">Enabled</span>
                    </div>
                    <div className="flex items-center justify-end gap-3 md:col-span-2">
                      <button
                        onClick={submitScenarioForm}
                        disabled={loading}
                        className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-900 font-semibold shadow-soft transition disabled:opacity-50"
                      >
                        {editingScenario ? 'Save Changes' : 'Add Scenario'}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              <div className="mt-4 overflow-x-auto">
                <table className="min-w-full text-left text-sm">
                  <thead className={theme === 'dark' ? 'text-slate-400' : 'text-slate-600'}>
                    <tr>
                  <th className="py-2 pr-2 cursor-pointer">
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => bulkScenarioEnable(!allScenariosEnabled)}
                        className={`w-12 h-6 rounded-full border transition flex items-center px-1 ${
                              allScenariosEnabled
                                ? theme === 'dark'
                                  ? 'bg-emerald-500/60 border-emerald-400'
                                  : 'bg-emerald-400 border-emerald-500'
                                : theme === 'dark'
                                ? 'bg-slate-800 border-slate-600'
                                : 'bg-slate-200 border-slate-300'
                            }`}
                            title={allScenariosEnabled ? 'Disable all' : 'Enable all'}
                          >
                            <span
                              className={`h-5 w-5 rounded-full bg-white shadow transition-transform ${
                                allScenariosEnabled ? 'translate-x-6' : ''
                              }`}
                            ></span>
                          </button>
                          <span className={`text-xs ${mutedText}`}></span>
                        </div>
                      </th>
                  <th
                    className="py-2 pr-4 cursor-pointer"
                    onClick={() => setScenarioSort((prev) => ({ by: 'name', dir: prev.dir === 'asc' && prev.by === 'name' ? 'desc' : 'asc' }))}
                  >
                    Name {scenarioSort.by === 'name' ? (scenarioSort.dir === 'asc' ? '▲' : '▼') : ''}
                  </th>
                  <th
                    className="py-2 pr-4 cursor-pointer"
                    onClick={() =>
                      setScenarioSort((prev) => ({
                        by: 'application',
                        dir: prev.dir === 'asc' && prev.by === 'application' ? 'desc' : 'asc',
                      }))
                    }
                  >
                    App {scenarioSort.by === 'application' ? (scenarioSort.dir === 'asc' ? '▲' : '▼') : ''}
                  </th>
                  <th
                    className="py-2 pr-4 cursor-pointer"
                    onClick={() =>
                      setScenarioSort((prev) => ({
                        by: 'severity',
                        dir: prev.dir === 'asc' && prev.by === 'severity' ? 'desc' : 'asc',
                      }))
                    }
                  >
                    Severity {scenarioSort.by === 'severity' ? (scenarioSort.dir === 'asc' ? '▲' : '▼') : ''}
                  </th>
                  <th
                    className="py-2 pr-4 cursor-pointer"
                    onClick={() =>
                      setScenarioSort((prev) => ({
                        by: 'probability',
                        dir: prev.dir === 'asc' && prev.by === 'probability' ? 'desc' : 'asc',
                      }))
                    }
                  >
                    Probability {scenarioSort.by === 'probability' ? (scenarioSort.dir === 'asc' ? '▲' : '▼') : ''}
                  </th>
                  <th className="py-2 pr-4 relative">
                    <button
                      onClick={() => setShowPlatformFilter((prev) => !prev)}
                      className="flex items-center gap-1 text-left"
                    >
                      Platforms {platformViewFilter.length ? `(${platformViewFilter.length})` : ''}
                      <span className="text-xs">{showPlatformFilter ? '▲' : '▼'}</span>
                    </button>
                    {showPlatformFilter && (
                      <div
                        className={`absolute z-10 mt-2 w-56 rounded-xl border p-3 space-y-2 ${
                          theme === 'dark'
                            ? 'bg-slate-900 border-slate-700 text-slate-100'
                            : 'bg-white border-slate-200 text-slate-800 shadow-lg shadow-slate-200/60'
                        }`}
                      >
                        <label className="flex items-center gap-2 text-sm cursor-pointer">
                          <input
                            type="checkbox"
                            checked={platformViewFilter.length === 0}
                            onChange={() => setPlatformViewFilter([])}
                            className="h-4 w-4 accent-sky-400"
                          />
                          <span>All platforms</span>
                        </label>
                        <div className="grid grid-cols-1 gap-1">
                          {platformOptions.map((p) => (
                            <label
                              key={p}
                              title={platformTooltips[p] || ''}
                              className="flex items-center gap-2 text-sm cursor-pointer"
                            >
                              <input
                                type="checkbox"
                                checked={platformViewFilter.includes(p)}
                                onChange={() =>
                                  setPlatformViewFilter((prev) => {
                                    const exists = prev.includes(p);
                                    return exists ? prev.filter((x) => x !== p) : [...prev, p];
                                  })
                                }
                                className="h-4 w-4 accent-sky-400"
                              />
                              <span>{p}</span>
                            </label>
                          ))}
                        </div>
                      </div>
                    )}
                  </th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
                  <tbody
                    className={
                      theme === 'dark'
                        ? 'divide-y divide-slate-800'
                        : 'divide-y divide-slate-200'
                    }
                  >
                    {filteredScenarios.map((scenario) => {
                      const isExpanded = expandedScenario === scenario.id;
                      return (
                        <tr key={scenario.id} className="align-top">
                          <td className="py-3 pr-2">
                            <button
                              type="button"
                              onClick={() => toggleScenario(scenario, !scenario.enabled)}
                              className={`w-12 h-6 rounded-full border transition flex items-center px-1 ${
                                scenario.enabled
                                  ? theme === 'dark'
                                    ? 'bg-emerald-500/60 border-emerald-400'
                                    : 'bg-emerald-400 border-emerald-500'
                                  : theme === 'dark'
                                  ? 'bg-slate-800 border-slate-600'
                                  : 'bg-slate-200 border-slate-300'
                              }`}
                            >
                              <span
                                className={`h-5 w-5 rounded-full bg-white shadow transition-transform ${
                                  scenario.enabled ? 'translate-x-6' : ''
                                }`}
                              ></span>
                            </button>
                          </td>
                          <td className={`py-3 pr-4 font-semibold ${textPrimary}`}>
                          <button
                            onClick={() => setExpandedScenario(isExpanded ? null : scenario.id)}
                            className={`text-left ${theme === 'dark' ? 'text-white hover:text-sky-200' : 'text-slate-900 hover:text-sky-600'}`}
                          >
                            {scenario.name}
                          </button>
                          {isExpanded && (
                              <div className={`mt-2 text-xs ${mutedText} space-y-1`}>
                                <div>Message: {scenario.message}</div>
                                {scenario.pattern && <div>Regex: {scenario.pattern}</div>}
                                {scenario.expected_alert && <div>Alert hint: {scenario.expected_alert}</div>}
                                {scenario.java_overrides && Object.keys(scenario.java_overrides).length > 0 && (
                                  <div className="space-y-1">
                                    <div className="font-semibold text-[11px] uppercase">Java overrides</div>
                                    <div className="flex flex-wrap gap-2">
                                      {Object.entries(scenario.java_overrides).map(([k, v]) => (
                                        <span
                                          key={k}
                                          className={`text-[11px] px-2 py-1 rounded ${
                                            theme === 'dark'
                                              ? 'bg-slate-800 text-slate-200'
                                              : 'bg-slate-100 text-slate-700 border border-slate-200'
                                          }`}
                                        >
                                          {k}: {String(v)}
                                        </span>
                                      ))}
                                    </div>
                                  </div>
                                )}
                                {scenario.platforms.includes('linux_syslog') && (
                                  <div
                                    className={`mt-2 rounded-lg border px-3 py-2 ${
                                      theme === 'dark'
                                        ? 'border-slate-700 bg-slate-900/70 text-slate-200'
                                        : 'border-slate-200 bg-white text-slate-900'
                                    }`}
                                  >
                                    <p className="text-[11px] uppercase tracking-wide">Linux preview</p>
                                    <pre className="text-xs whitespace-pre-wrap text-left">
                                      {buildLinuxPreview(
                                        {
                                          severity: scenario.severity,
                                          message: scenario.message,
                                          service: scenario.application || 'service',
                                        },
                                        scenario.linux_overrides || undefined,
                                        scenario.linux_field_flags || undefined
                                      )}
                                    </pre>
                                  </div>
                                )}
                                {scenario.platforms.includes('java_app') && (
                                  <div
                                    className={`mt-2 rounded-lg border px-3 py-2 ${
                                    theme === 'dark'
                                      ? 'border-slate-700 bg-slate-900/70 text-slate-200'
                                      : 'border-slate-200 bg-white text-slate-900'
                                  }`}
                                >
                                  <p className="text-[11px] uppercase tracking-wide">Java preview</p>
                                  <pre className="text-xs whitespace-pre-wrap text-left">
                                    {buildJavaPreview(
                                      scenario,
                                      scenario.java_overrides || {},
                                      typeof scenario.java_stacktrace_enabled === 'boolean'
                                        ? scenario.java_stacktrace_enabled
                                        : true,
                                      scenario.java_field_flags || undefined
                                    )}
                                  </pre>
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                          <td className={`py-3 pr-4 ${mutedText}`}>{scenario.application || '—'}</td>
                          <td className="py-3 pr-4">
                            <SeverityBadge severity={scenario.severity} theme={theme} />
                          </td>
                          <td className="py-3 pr-4">
                            <div className="space-y-1">
                              <div className="flex items-center gap-3">
                                <input
                                  type="range"
                                  min={0}
                                  max={1}
                                  step={0.01}
                                  value={scenario.probability}
                                  onChange={(e) => changeProbability(scenario, Number(e.target.value))}
                                  className="accent-sky-400 w-28"
                                />
                                <span className={textPrimary + ' font-semibold'}>
                                  {(scenario.probability * 100).toFixed(0)}%
                                </span>
                              </div>
                              <div className={`w-28 h-1.5 rounded-full ${theme === 'dark' ? 'bg-slate-800' : 'bg-slate-200'}`}>
                                <div
                                  className="h-1.5 rounded-full bg-sky-400"
                                  style={{ width: `${Math.min(100, Math.max(0, scenario.probability * 100))}%` }}
                                ></div>
                              </div>
                            </div>
                          </td>
                          <td className="py-3 pr-4">
                            <div className="flex flex-wrap gap-2">
                              {scenario.platforms.map((p) => (
                                <span
                                  key={p}
                                  title={platformTooltips[p] || ''}
                                  className={`text-xs px-2 py-1 rounded-full ${
                                    theme === 'dark'
                                      ? 'bg-slate-800 text-slate-200'
                                      : 'bg-slate-100 text-slate-700 border border-slate-200'
                                  }`}
                                >
                                  {p}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className={`py-3 ${mutedText}`}>
                            <div className="flex items-center gap-3 flex-wrap">
                              <button
                                onClick={() => triggerBurst(scenario.id)}
                                className="text-xs px-2 py-1 rounded bg-amber-500/80 text-slate-900 hover:bg-amber-400"
                              >
                                Burst
                              </button>
                              <button
                                onClick={() => startEditScenario(scenario)}
                                className="text-xs px-2 py-1 rounded bg-sky-500/80 text-slate-900 hover:bg-sky-400"
                              >
                                Edit
                              </button>
                              <button
                                onClick={() => deleteScenario(scenario.id)}
                                className="text-xs px-2 py-1 rounded bg-rose-500/80 text-white hover:bg-rose-400"
                              >
                                Delete
                              </button>
                              {!scenario.burst_rate && !scenario.burst_duration_sec && (
                                <span className={`text-xs ${mutedText}`}>Burst not configured</span>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}

        {activeTab === 'logs' && (
          <section className="mt-8 space-y-4">
            <div className={`${panelClass} p-5 ${panelShadow}`}>
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div>
                  <p className={`text-sm uppercase tracking-wide ${mutedText}`}>Log Viewer</p>
                  <p className={`text-lg font-semibold ${theme === 'dark' ? 'text-white' : 'text-slate-900'}`}>
                    Recent simulator events
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <select
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
                    className={`rounded-lg border px-3 py-2 ${
                      theme === 'dark'
                        ? 'bg-slate-800 text-slate-100 border-slate-700'
                        : 'bg-white text-slate-800 border-slate-300'
                    }`}
                  >
                    <option value="ALL">All severities</option>
                    <option value="INFO">Info</option>
                    <option value="WARN">Warn</option>
                    <option value="ERROR">Error</option>
                    <option value="CRITICAL">Critical</option>
                  </select>
                  <label
                    className={`flex items-center gap-2 text-sm rounded-lg px-3 py-2 cursor-pointer border ${
                      theme === 'dark'
                        ? 'text-slate-200 bg-slate-800/60 border-slate-700'
                        : 'text-slate-700 bg-white border-slate-300'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={groupByService}
                      onChange={(e) => setGroupByService(e.target.checked)}
                      className="h-4 w-4 accent-sky-400"
                    />
                    Group by service
                  </label>
                  <button
                    onClick={refreshLogs}
                    className="px-3 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-900 font-semibold"
                  >
                    Refresh
                  </button>
                  <button
                    onClick={downloadLogs}
                    className={`px-3 py-2 rounded-lg border ${
                      theme === 'dark'
                        ? 'border-slate-700 text-slate-200 hover:border-sky-400/60'
                        : 'border-slate-300 text-slate-700 hover:border-sky-500/60'
                    }`}
                  >
                    Download
                  </button>
                </div>
              </div>
              <div className="mt-4 max-h-[70vh] overflow-auto space-y-2">
                {filteredLogs.length === 0 && <p className="text-slate-500">No logs yet. Start the engine to generate events.</p>}
                {groupByService && logsGrouped
                  ? logsGrouped.map(([service, items]) => (
                      <div
                        key={service}
                        className={`rounded-2xl p-3 space-y-2 ${
                          theme === 'dark' ? 'bg-slate-900/70 border border-slate-800' : 'bg-white border border-slate-200'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <div className={`text-sm font-semibold ${textPrimary}`}>{service}</div>
                          <span className={`text-xs ${mutedText}`}>{items.length} logs</span>
                        </div>
                        {items.map((log) => (
                          <LogCard key={log.id} log={log} />
                        ))}
                      </div>
                    ))
                  : filteredLogs.map((log) => <LogCard key={log.id} log={log} />)}
              </div>
            </div>
          </section>
        )}

        {activeTab === 'settings' && (
          <section className="mt-8 space-y-4">
            <div className={`${panelClass} ${panelShadow} p-5 space-y-3`}>
              <p className={`text-sm uppercase tracking-wide ${mutedText}`}>Settings</p>
              <h3 className={`text-xl font-semibold ${textPrimary}`}>Output & Pipeline</h3>
              <p className={mutedText}>
                Configure sinks and pipeline endpoints. The simulator ships logs to the shared volume at
                <code
                  className={`mx-1 px-2 py-1 rounded ${
                    theme === 'dark' ? 'bg-slate-800 text-slate-100' : 'bg-slate-100 text-slate-800 border border-slate-200'
                  }`}
                >
                  /data/logs/simulator.log
                </code>
                . Filebeat (via
                Docker Compose) tails that file and forwards to Logstash → Elasticsearch.
              </p>
              <div className="grid md:grid-cols-2 gap-3">
                <div
                  className={`rounded-xl p-4 border ${
                    theme === 'dark' ? 'border-slate-800 bg-slate-900/60' : 'border-slate-200 bg-white'
                  }`}
                >
                  <p className={`text-sm ${mutedText}`}>API Base</p>
                  <p className={`text-lg ${textPrimary}`}>
                    {import.meta.env.VITE_API_BASE || 'http://localhost:8000'}
                  </p>
                </div>
                <div
                  className={`rounded-xl p-4 border ${
                    theme === 'dark' ? 'border-slate-800 bg-slate-900/60' : 'border-slate-200 bg-white'
                  }`}
                >
                  <p className={`text-sm ${mutedText}`}>WebSocket</p>
                  <p className={`text-lg ${textPrimary}`}>{WS_URL}</p>
                </div>
              </div>
              <div
                className={`rounded-xl p-4 space-y-2 border ${
                  theme === 'dark' ? 'border-slate-800 bg-slate-900/60' : 'border-slate-200 bg-white'
                }`}
              >
                <p className={`text-sm uppercase tracking-wide ${mutedText}`}>Platform Filter (simulated logs)</p>
                <p className={mutedText}>Kosongkan untuk semua platform, centang untuk membatasi.</p>
                <div className="flex flex-wrap gap-2">
                  {platformOptions.map((p) => {
                    const checked = platformFilter.includes(p);
                    return (
                      <label
                        key={p}
                        title={platformTooltips[p] || ''}
                        className={`flex items-center gap-2 text-sm rounded-lg px-3 py-2 cursor-pointer border ${
                          theme === 'dark'
                            ? 'text-slate-200 bg-slate-800/60 border-slate-700'
                            : 'text-slate-800 bg-white border-slate-300'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => togglePlatformFilter(p)}
                          className="h-4 w-4 accent-sky-400"
                        />
                        <span>{p}</span>
                      </label>
                    );
                  })}
                </div>
                <p className={`text-xs ${mutedText}`}>
                  Aktif: {platformFilter.length === 0 ? 'all platforms' : platformFilter.join(', ')}
                </p>
              </div>
              <div
                className={`rounded-xl p-4 space-y-2 border ${
                  theme === 'dark' ? 'border-slate-800 bg-slate-900/60' : 'border-slate-200 bg-white'
                }`}
              >
                <p className={`text-sm uppercase tracking-wide ${mutedText}`}>Next steps</p>
                <ul className={`list-disc list-inside ${textPrimary} space-y-1`}>
                  <li>Point Filebeat to Logstash (`infra/filebeat/filebeat.yml`).</li>
                  <li>Update alert rules in Elasticsearch or your APM suite.</li>
                  <li>Schedule bursts or quiet periods via scenario probabilities.</li>
                </ul>
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}

function SeverityBadge({ severity, theme }: { severity: Severity; theme: 'dark' | 'light' }) {
  return (
    <span
      className={`text-[11px] px-2 py-1 rounded-full font-semibold ${
        severityColors[theme][severity]
      }`}
    >
      {severity}
    </span>
  );
}

export default App;
