export type Severity = 'INFO' | 'WARN' | 'ERROR' | 'CRITICAL';

export interface Scenario {
  id: string;
  name: string;
  application?: string | null;
  severity: Severity;
  probability: number;
  platforms: string[];
  message: string;
  enabled: boolean;
  pattern?: string | null;
  burst_rate?: number | null;
  burst_duration_sec?: number | null;
  cooldown_rate?: number | null;
  expected_alert?: string | null;
}

export interface EventRecord {
  id: string;
  timestamp: string;
  severity: Severity;
  scenario: string;
  system: string;
  service: string;
  host: string;
  env: string;
  message: string;
  platforms: string[];
  extra: Record<string, unknown>;
  formatted: Record<string, string>;
}

export interface EngineStatus {
  running: boolean;
  events_generated: number;
  error_rate: number;
  active_scenarios: number;
  total_scenarios: number;
  last_event_time?: string | null;
  per_severity: Record<Severity, number>;
}

export interface Metrics {
  running: boolean;
  events_per_second: number;
  events_generated: number;
  error_rate: number;
  active_scenarios: number;
  total_scenarios: number;
  eps_per_severity: Record<string, number>;
  noise_enabled: boolean;
  platform_filter?: string[] | null;
}
