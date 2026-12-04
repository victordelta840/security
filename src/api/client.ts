import type {
  AllowlistEntry,
  AuditRecord,
  AuditVerificationResult,
  ClaimMatrixRow,
  EvalSuiteResult,
  GraphBenchmarkRow,
  LiveScanRequest,
  PackageAnalysis,
  PolicyConfig,
  RuleCatalogEntry,
  RuleTestResult,
  ScanRecord,
} from '../types/shadowtrace';

export interface PackageDirectoryItem {
  purl: string;
  name: string;
  version: string;
  ecosystem: PackageAnalysis['ecosystem'];
  pMalicious: number;
  band: PackageAnalysis['ml']['band'];
  provenanceVerified: boolean;
  capabilities: string[];
  ruleCount: number;
  scanId: string;
  projectName: string;
  decision: ScanRecord['decision'];
  lastSeenAt: string;
}

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers ?? {}) },
    ...options,
  });
  if (!res.ok) {
    const errBody = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(errBody.error || `Request failed with status ${res.status}`);
  }
  return (await res.json()) as T;
}

export const shadowtraceApi = {
  listScans: () => requestJson<{ scans: ScanRecord[] }>('/v1/scans'),
  getScan: (id: string) => requestJson<{ scan: ScanRecord }>(`/v1/scans/${encodeURIComponent(id)}`),
  runScan: (payload: LiveScanRequest) =>
    requestJson<{ scan: ScanRecord }>('/v1/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteScan: (id: string) =>
    requestJson<{ deletedId: string }>(`/v1/scans/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  reevaluateScan: (id: string) =>
    requestJson<{ scan: ScanRecord }>(`/v1/scans/${encodeURIComponent(id)}/reevaluate`, {
      method: 'POST',
    }),
  reevaluateAllScans: () =>
    requestJson<{ scans: ScanRecord[]; changedCount: number }>('/v1/scans/reevaluate-all', {
      method: 'POST',
    }),
  exportScanText: async (id: string, format: 'cyclonedx' | 'sarif' | 'pr-comment'): Promise<string> => {
    const res = await fetch(`/v1/scans/${encodeURIComponent(id)}/exports/${format}`);
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    if (format === 'pr-comment') return res.text();
    const json = await res.json();
    return JSON.stringify(json, null, 2);
  },
  listPackages: () => requestJson<{ packages: PackageDirectoryItem[] }>('/v1/packages'),
  getPackageRisk: (purl: string) =>
    requestJson<{ scanId: string; projectName: string; package: PackageAnalysis }>(
      `/v1/packages/${encodeURIComponent(purl)}/risk`
    ),
  getPolicyYaml: async (): Promise<string> => {
    const res = await fetch('/v1/integrations/policy-yaml');
    if (!res.ok) throw new Error(`Policy YAML export failed (${res.status})`);
    return res.text();
  },
  getGithubActionYaml: async (): Promise<string> => {
    const res = await fetch('/v1/integrations/github-action');
    if (!res.ok) throw new Error(`GitHub Action export failed (${res.status})`);
    return res.text();
  },
  getPolicy: () => requestJson<{ policy: PolicyConfig; policyHash: string }>('/v1/policy'),
  updatePolicy: (policy: PolicyConfig) =>
    requestJson<{ policy: PolicyConfig; policyHash: string }>('/v1/policy', {
      method: 'PUT',
      body: JSON.stringify(policy),
    }),
  addAllowlist: (entry: Omit<AllowlistEntry, 'id' | 'createdAt'>) =>
    requestJson<{ entry: AllowlistEntry; policy: PolicyConfig; policyHash: string }>(
      '/v1/policy/allowlist',
      {
        method: 'POST',
        body: JSON.stringify(entry),
      }
    ),
  deleteAllowlist: (id: string) =>
    requestJson<{ policy: PolicyConfig; policyHash: string }>(
      `/v1/policy/allowlist/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  getAudit: () =>
    requestJson<{
      records: AuditRecord[];
      verification: AuditVerificationResult;
      tampered: boolean;
    }>('/v1/audit'),
  verifyAudit: () =>
    requestJson<{ verification: AuditVerificationResult; tampered: boolean }>('/v1/audit/verify'),
  tamperAuditDemo: () =>
    requestJson<{
      records: AuditRecord[];
      verification: AuditVerificationResult;
      tampered: boolean;
    }>('/v1/audit/tamper-demo', { method: 'POST' }),
  restoreAuditDemo: () =>
    requestJson<{
      records: AuditRecord[];
      verification: AuditVerificationResult;
      tampered: boolean;
    }>('/v1/audit/restore-demo', { method: 'POST' }),
  getClaims: () => requestJson<{ claims: ClaimMatrixRow[] }>('/v1/claims'),
  getLatestEval: () => requestJson<{ result: EvalSuiteResult; cacheEntries: number }>('/v1/eval/latest'),
  runEvalSuite: () =>
    requestJson<{ result: EvalSuiteResult; claims: ClaimMatrixRow[]; cacheEntries: number }>(
      '/v1/eval/run',
      { method: 'POST' }
    ),
  runGraphBenchmark: () =>
    requestJson<{ benchmarks: GraphBenchmarkRow[]; ranAt: string }>('/v1/blast-radius/benchmark', {
      method: 'POST',
    }),
  listRules: () => requestJson<{ rules: RuleCatalogEntry[]; rulesetVersion: string }>('/v1/rules'),
  runRuleTests: () =>
    requestJson<{ results: RuleTestResult[]; passed: number; total: number; ranAt: string }>(
      '/v1/rules/test',
      { method: 'POST' }
    ),
  resetWorkspaceDemo: () =>
    requestJson<{ scans: ScanRecord[]; policy: PolicyConfig; policyHash: string }>(
      '/v1/admin/reset',
      { method: 'POST' }
    ),
  streamAiChat: async (
    payload: {
      messages: Array<{ role: 'user' | 'model'; text: string }>;
      activeView: string;
      selectedScanId?: string | null;
      shields?: Record<string, boolean>;
    },
    onDelta: (chunk: string) => void,
    signal?: AbortSignal
  ): Promise<void> => {
    const res = await fetch('/v1/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(errBody.error || `AI request failed (${res.status})`);
    }
    if (!res.body) {
      throw new Error('Streaming response body unavailable');
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split('\n\n');
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith('data:')) continue;
        const jsonStr = line.slice(5).trim();
        if (!jsonStr) continue;
        const evt = JSON.parse(jsonStr) as { delta?: string; done?: boolean; error?: string };
        if (evt.error) throw new Error(evt.error);
        if (evt.delta) onDelta(evt.delta);
      }
    }
  },
};


