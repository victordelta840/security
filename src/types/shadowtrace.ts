export type Ecosystem = 'npm' | 'pypi' | 'github-actions';

export type RiskBand = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type PolicyAction = 'ALLOW' | 'WARN' | 'BLOCK' | 'ERROR';

export type ExitCode = 0 | 10 | 20 | 30;

export type CapabilityTag =
  | 'NET_CONNECT'
  | 'PROC_EXEC'
  | 'DYN_EVAL'
  | 'FS_SENSITIVE_READ'
  | 'ENV_BULK_READ'
  | 'NATIVE_LOAD'
  | 'PERSISTENCE'
  | 'ENCODED_PAYLOAD'
  | 'NET_IN_INSTALL';

export type FileParseStatus = 'parsed' | 'skipped' | 'failed';

export interface FileCoverageEntry {
  path: string;
  language: string;
  status: FileParseStatus;
  reason?: string;
  lines: number;
}

export interface EvidenceSnippet {
  file: string;
  line: number;
  column?: number;
  snippet: string;
  contextLines: Array<{ lineNumber: number; content: string; highlight?: boolean }>;
}

export interface CapabilityHit {
  tag: CapabilityTag;
  severity: RiskBand;
  description: string;
  evidence: EvidenceSnippet;
}

export interface ObfuscationMetrics {
  score: number; // [0, 1]
  stringEntropy: number;
  identifierEntropy: number;
  hexUnicodeEscapeRatio: number;
  packedLineRatio: number;
  stringArrayRotation: boolean;
  evalOverDecoded: boolean;
  abnormalAstDepth: number;
  avgIdentifierLength: number;
}

export interface RuleHit {
  ruleId: string;
  title: string;
  severity: RiskBand;
  ecosystem: Ecosystem;
  attackTechnique: string;
  description: string;
  remediation: string;
  evidence: EvidenceSnippet;
}

export interface NameCheckResult {
  isTyposquat: boolean;
  closestPopularPackage?: string;
  damerauLevenshteinDistance?: number;
  homoglyphDetected: boolean;
  dependencyConfusion: boolean;
  matchedInternalNamespace?: string;
}

export interface VersionDelta {
  previousVersion: string;
  currentVersion: string;
  newCapabilities: CapabilityTag[];
  newInstallScript: boolean;
  newDependencyCount: number;
  entropyDelta: number;
  sizeDeltaBytes: number;
  maintainerChanged: boolean;
  previousMaintainer?: string;
  currentMaintainer?: string;
  provenanceRegressed: boolean;
  abnormalReleaseCadence: boolean;
  integrityMismatchUnchangedVersion: boolean;
}

export interface FeatureAttribution {
  feature: string;
  group: 'capabilities' | 'obfuscation' | 'install_hooks' | 'registry' | 'version_diff' | 'name_similarity';
  value: string;
  contribution: number; // signed SHAP-style log-odds contribution
}

export interface HybridMLScore {
  pMalicious: number; // calibrated probability in [0, 1]
  confidenceLow: number;
  confidenceHigh: number;
  band: RiskBand;
  subScores: {
    supervisedEnsemble: number;
    noveltyAnomaly: number;
    ruleEngine: number;
  };
  attributions: FeatureAttribution[];
  whySummary: string;
  modelVersion: string;
  rulesetVersion: string;
}

export interface RegistryMetadata {
  maintainers: string[];
  publishedAt: string;
  releaseCount: number;
  hasInstallScripts: boolean;
  installScriptCommands: string[];
  repositoryUrl: string;
  provenanceVerified: boolean;
  provenanceStandard?: string;
  sourceArtifactDriftFiles: string[];
  lastKnownGoodVersion?: string;
}

export interface PackageAnalysis {
  purl: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  changeType: 'added' | 'updated' | 'removed' | 'unchanged' | 'workflow';
  integrityHash: string;
  depth: number;
  scope: 'prod' | 'dev' | 'optional' | 'peer' | 'ci';
  parentPurl?: string;
  astCoverage: {
    parsedFiles: number;
    supportedSourceFiles: number;
    skippedFiles: number;
    failedFiles: number;
    coverageRatio: number;
    files: FileCoverageEntry[];
  };
  capabilities: CapabilityHit[];
  obfuscation: ObfuscationMetrics;
  nameChecks: NameCheckResult;
  versionDelta?: VersionDelta;
  registry: RegistryMetadata;
  ruleHits: RuleHit[];
  ml: HybridMLScore;
  allowlisted?: {
    entryId: string;
    owner: string;
    expired: boolean;
    expiresAt: string;
  };
  versionTimeline: Array<{
    version: string;
    publishedAt: string;
    pMalicious: number;
    capabilities: CapabilityTag[];
    maintainer: string;
    provenanceVerified: boolean;
  }>;
}

export type GraphNodeType =
  | 'Project'
  | 'Module'
  | 'PackageVersion'
  | 'Maintainer'
  | 'Repository'
  | 'Workflow'
  | 'Finding';

export type GraphEdgeType =
  | 'IMPORTS'
  | 'DEPENDS_ON'
  | 'MAINTAINED_BY'
  | 'SOURCED_FROM'
  | 'RUNS'
  | 'FLAGGED_BY';

export interface GraphNode {
  id: string;
  label: string;
  sublabel?: string;
  type: GraphNodeType;
  criticality?: number; // 1-5 for Project/Module
  internetFacing?: boolean;
  handlesSecrets?: boolean;
  riskBand?: RiskBand;
  pMalicious?: number;
  purl?: string;
  layer: number; // 0: Project/Workflow, 1: Module, 2: Direct Pkg, 3: Transitive Pkg, 4: Finding/Maintainer
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: GraphEdgeType;
  scope?: string;
  depth?: number;
}

export interface AttackPath {
  id: string;
  nodeIds: string[];
  narrative: string;
  length: number;
  impactScore: number;
  isShortest: boolean;
  isHighestImpact: boolean;
}

export interface BlastRadiusResult {
  flaggedPurl: string;
  depthCap: number;
  affectedProjectCount: number;
  affectedModuleCount: number;
  affectedWorkflowCount: number;
  totalPathCount: number;
  impactScore: number; // [0, 1]
  compositeRisk: number; // P(malicious) * impact
  hardOverrideTriggered: boolean;
  hardOverrideReason?: string;
  shortestPath?: AttackPath;
  highestImpactPath?: AttackPath;
  topPaths: AttackPath[];
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface ScanRecord {
  id: string;
  projectName: string;
  repository: string;
  prNumber?: number;
  prTitle: string;
  branch: string;
  commitSha: string;
  author: string;
  ecosystem: Ecosystem;
  trigger: 'github-pr' | 'cli' | 'live-scanner' | 'watcher';
  createdAt: string;
  durationMs: number;
  lockfileHash: string;
  policyHash: string;
  decision: PolicyAction;
  exitCode: ExitCode;
  maxRiskBand: RiskBand;
  maxPMalicious: number;
  maxCompositeRisk: number;
  totalDependenciesScanned: number;
  changedDependencies: number;
  flaggedCount: number;
  astCoverageRatio: number;
  cacheHits?: number;
  cacheMisses?: number;
  packages: PackageAnalysis[];
  blastRadius: BlastRadiusResult;
  remediationSummary: string[];
}

export interface ConfusionMatrix {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}

export interface EvalMetrics {
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  alertsPer1000: number;
  explanationCompleteness: number;
  matrix: ConfusionMatrix;
}

export interface AblationRow {
  mode: string;
  description: string;
  metrics: EvalMetrics;
}

export interface RobustnessCase {
  name: string;
  category: 'evasion-transform' | 'benign-minification';
  originalScore: number;
  transformedScore: number;
  originalDetected: boolean;
  transformedDetected: boolean;
  delta: number;
  passed: boolean;
  notes: string;
}

export interface LatencyBenchmarkRow {
  changedDeps: number;
  coldP50Ms: number;
  coldP95Ms: number;
  warmP50Ms: number;
  warmP95Ms: number;
  speedupRatio: number;
}

export interface GraphBenchmarkRow {
  nodeCount: number;
  edgeCount: number;
  p50Ms: number;
  p95Ms: number;
  pathsFound: number;
}

export interface EvalSuiteResult {
  runId: string;
  ranAt: string;
  corpusSize: number;
  maliciousCount: number;
  benignCount: number;
  thresholdUsed: number;
  overall: EvalMetrics;
  byAttackFamily: Array<{ family: string; total: number; detected: number; recall: number }>;
  ablations: AblationRow[];
  robustness: RobustnessCase[];
  latencyBenchmarks: LatencyBenchmarkRow[];
  graphBenchmarks: GraphBenchmarkRow[];
  resultsMarkdown: string;
}

export interface RuleCatalogEntry {
  ruleId: string;
  title: string;
  severity: RiskBand;
  ecosystem: Ecosystem | 'all';
  attackTechnique: string;
  description: string;
  remediation: string;
}

export interface RuleTestResult {
  ruleId: string;
  positivePassed: boolean;
  negativePassed: boolean;
  status: 'PASS' | 'FAIL';
  durationMs: number;
}

export interface AllowlistEntry {
  id: string;
  purlPattern: string;
  owner: string;
  justification: string;
  createdAt: string;
  expiresAt: string; // ISO date YYYY-MM-DD
}

export interface PolicyConfig {
  version: string;
  thresholds: {
    tauWarn: number;
    tauBlock: number;
    compositeWarn: number;
    compositeBlock: number;
  };
  severityActions: Record<RiskBand, PolicyAction>;
  ecosystemOverrides: Record<Ecosystem, { tauBlock: number; requireProvenance: boolean }>;
  internalNamespaces: string[];
  onAnalyzerError: 'fail-closed-on-evidence' | 'fail-closed' | 'fail-open-warn';
  allowlist: AllowlistEntry[];
  updatedAt: string;
}

export interface AuditRecord {
  index: number;
  timestamp: string;
  eventType: 'SCAN_DECISION' | 'POLICY_UPDATE' | 'ALLOWLIST_CHANGE';
  scanId?: string;
  actor: string;
  decision: PolicyAction;
  exitCode: ExitCode;
  lockfileHash: string;
  policyHash: string;
  rulesetVersion: string;
  modelVersion: string;
  summary: string;
  prevHash: string;
  recordHash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalRecords: number;
  checkedAt: string;
  brokenAtIndex?: number;
  expectedHash?: string;
  actualHash?: string;
  reason?: string;
}

export interface ClaimMatrixRow {
  claim: string;
  definition: string;
  module: string;
  evidenceSource: string;
  measuredValue: string;
  status: 'VERIFIED' | 'PARTIAL' | 'NOT MET' | 'NOT TESTED';
  recommendedSlideWording: string;
}

export interface LiveScanRequest {
  projectName: string;
  moduleName: string;
  prTitle: string;
  ecosystem: Ecosystem;
  mode: 'lockfile-diff' | 'source-snippet' | 'workflow-yaml';
  baseContent?: string;
  headContent: string;
  packageName?: string;
  packageVersion?: string;
  previousVersion?: string;
  criticality: number;
  internetFacing: boolean;
  handlesSecrets: boolean;
}
