import type {
  CapabilityHit,
  FeatureAttribution,
  HybridMLScore,
  NameCheckResult,
  ObfuscationMetrics,
  RegistryMetadata,
  RiskBand,
  RuleHit,
  VersionDelta,
} from '../types/shadowtrace.ts';
import { RULESET_VERSION } from './analyzer.ts';

export const MODEL_VERSION = 'st-hybrid-stacker-v1.3';

function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

export function scoreToBand(pMalicious: number): RiskBand {
  if (pMalicious >= 0.8) return 'CRITICAL';
  if (pMalicious >= 0.55) return 'HIGH';
  if (pMalicious >= 0.25) return 'MEDIUM';
  return 'LOW';
}

export interface MLFeatureInput {
  capabilities: CapabilityHit[];
  obfuscation: ObfuscationMetrics;
  nameChecks: NameCheckResult;
  versionDelta?: VersionDelta;
  registry: RegistryMetadata;
  ruleHits: RuleHit[];
}

/**
 * Calibrated hybrid risk scoring engine combining:
 * (a) supervised ensemble proxy over 6 feature groups,
 * (b) benign-baseline novelty distance,
 * (c) deterministic declarative rule score,
 * fused through a Platt-calibrated logistic stacker with SHAP-style feature attributions.
 */
export function computeHybridMLScore(input: MLFeatureInput): HybridMLScore {
  const { capabilities, obfuscation, nameChecks, versionDelta, registry, ruleHits } = input;
  const attributions: FeatureAttribution[] = [];

  const uniqueTags = new Set(capabilities.map((c) => c.tag));

  // 1. Supervised ensemble log-odds contributions across the 6 feature groups
  let treeLogOdds = -2.65; // calibrated benign prior (~6.6% pre-stacker)

  if (uniqueTags.has('NET_IN_INSTALL')) {
    treeLogOdds += 2.45;
    attributions.push({
      feature: 'Install-hook network/exec chain',
      group: 'install_hooks',
      value: 'NET_IN_INSTALL',
      contribution: 2.45,
    });
  }
  if (uniqueTags.has('ENCODED_PAYLOAD')) {
    treeLogOdds += 2.15;
    attributions.push({
      feature: 'Decoded base64/hex execution payload',
      group: 'obfuscation',
      value: 'ENCODED_PAYLOAD',
      contribution: 2.15,
    });
  }
  if (uniqueTags.has('FS_SENSITIVE_READ')) {
    treeLogOdds += 1.95;
    attributions.push({
      feature: 'Sensitive credential file access',
      group: 'capabilities',
      value: 'FS_SENSITIVE_READ',
      contribution: 1.95,
    });
  }
  if (uniqueTags.has('PERSISTENCE')) {
    treeLogOdds += 1.9;
    attributions.push({
      feature: 'Host/interpreter persistence hook',
      group: 'capabilities',
      value: 'PERSISTENCE',
      contribution: 1.9,
    });
  }
  if (uniqueTags.has('ENV_BULK_READ')) {
    treeLogOdds += 1.35;
    attributions.push({
      feature: 'Bulk environment secret enumeration',
      group: 'capabilities',
      value: 'ENV_BULK_READ',
      contribution: 1.35,
    });
  }
  if (uniqueTags.has('PROC_EXEC')) {
    treeLogOdds += 0.95;
    attributions.push({
      feature: 'Subprocess / shell execution',
      group: 'capabilities',
      value: 'PROC_EXEC',
      contribution: 0.95,
    });
  }
  if (uniqueTags.has('DYN_EVAL')) {
    treeLogOdds += 0.85;
    attributions.push({
      feature: 'Dynamic eval / Function execution',
      group: 'capabilities',
      value: 'DYN_EVAL',
      contribution: 0.85,
    });
  }
  if (uniqueTags.has('NET_CONNECT')) {
    treeLogOdds += 0.55;
    attributions.push({
      feature: 'Outbound network socket call',
      group: 'capabilities',
      value: 'NET_CONNECT',
      contribution: 0.55,
    });
  }

  if (obfuscation.score >= 0.35) {
    const obfWeight = Number((obfuscation.score * 2.1).toFixed(2));
    treeLogOdds += obfWeight;
    attributions.push({
      feature: 'Obfuscation composite score',
      group: 'obfuscation',
      value: `${(obfuscation.score * 100).toFixed(0)}% (H=${obfuscation.stringEntropy})`,
      contribution: obfWeight,
    });
  }

  if (nameChecks.isTyposquat) {
    treeLogOdds += 2.05;
    attributions.push({
      feature: 'Typosquatting name similarity',
      group: 'name_similarity',
      value: `dist=${nameChecks.damerauLevenshteinDistance} to ${nameChecks.closestPopularPackage}`,
      contribution: 2.05,
    });
  }
  if (nameChecks.dependencyConfusion) {
    treeLogOdds += 1.75;
    attributions.push({
      feature: 'Internal namespace collision',
      group: 'name_similarity',
      value: nameChecks.matchedInternalNamespace ?? 'internal',
      contribution: 1.75,
    });
  }

  if (versionDelta?.integrityMismatchUnchangedVersion) {
    treeLogOdds += 3.1;
    attributions.push({
      feature: 'Integrity hash mismatch on unchanged version',
      group: 'version_diff',
      value: 'SHA mismatch',
      contribution: 3.1,
    });
  }
  if (versionDelta?.maintainerChanged) {
    treeLogOdds += 1.15;
    attributions.push({
      feature: 'Maintainer ownership transfer',
      group: 'registry',
      value: `${versionDelta.previousMaintainer ?? 'prev'} -> ${versionDelta.currentMaintainer ?? 'new'}`,
      contribution: 1.15,
    });
  }
  if (versionDelta?.provenanceRegressed) {
    treeLogOdds += 0.9;
    attributions.push({
      feature: 'Registry provenance regression',
      group: 'registry',
      value: 'Lost attestation',
      contribution: 0.9,
    });
  }
  if (versionDelta && versionDelta.newCapabilities.length > 0) {
    const deltaW = Number(Math.min(1.8, versionDelta.newCapabilities.length * 0.65).toFixed(2));
    treeLogOdds += deltaW;
    attributions.push({
      feature: 'New capabilities introduced in version diff',
      group: 'version_diff',
      value: `+${versionDelta.newCapabilities.length} (${versionDelta.newCapabilities.slice(0, 2).join(', ')})`,
      contribution: deltaW,
    });
  }

  if (registry.sourceArtifactDriftFiles.length > 0) {
    treeLogOdds += 1.2;
    attributions.push({
      feature: 'Source-to-artifact file drift',
      group: 'registry',
      value: `${registry.sourceArtifactDriftFiles.length} artifact-only file(s)`,
      contribution: 1.2,
    });
  }

  if (registry.provenanceVerified) {
    treeLogOdds -= 0.75;
    attributions.push({
      feature: 'Verified registry provenance attestation',
      group: 'registry',
      value: registry.provenanceStandard ?? 'Verified',
      contribution: -0.75,
    });
  } else if (registry.releaseCount > 20 && uniqueTags.size === 0 && ruleHits.length === 0) {
    treeLogOdds -= 0.55;
    attributions.push({
      feature: 'Established benign release history',
      group: 'registry',
      value: `${registry.releaseCount} prior releases`,
      contribution: -0.55,
    });
  }

  const supervisedEnsemble = Number(sigmoid(treeLogOdds).toFixed(4));

  // 2. Benign-baseline novelty anomaly score (normalized reconstruction error proxy)
  let anomalyRaw = 0.06;
  anomalyRaw += obfuscation.score * 0.42;
  if (versionDelta) {
    anomalyRaw += Math.min(0.28, Math.max(0, versionDelta.entropyDelta) * 0.16);
    if (versionDelta.abnormalReleaseCadence) anomalyRaw += 0.16;
    if (versionDelta.newInstallScript) anomalyRaw += 0.22;
  }
  if (uniqueTags.has('NET_IN_INSTALL') || uniqueTags.has('PERSISTENCE')) anomalyRaw += 0.25;
  if (nameChecks.isTyposquat || nameChecks.dependencyConfusion) anomalyRaw += 0.18;
  const noveltyAnomaly = Number(Math.min(0.99, Math.max(0.02, anomalyRaw)).toFixed(4));

  // 3. Deterministic rule engine score
  let ruleWeight = 0;
  for (const hit of ruleHits) {
    if (hit.severity === 'CRITICAL') ruleWeight += 0.52;
    else if (hit.severity === 'HIGH') ruleWeight += 0.3;
    else if (hit.severity === 'MEDIUM') ruleWeight += 0.16;
    else ruleWeight += 0.05;
  }
  const ruleEngine = Number(Math.min(0.99, 1 - Math.exp(-ruleWeight * 1.45)).toFixed(4));

  // 4. Platt-calibrated logistic-regression stacker over (a), (b), (c)
  const stackLogits =
    -2.95 + 2.85 * supervisedEnsemble + 1.55 * noveltyAnomaly + 2.35 * ruleEngine;
  let pMalicious = Number(sigmoid(stackLogits).toFixed(4));

  // Hard calibration floor for integrity hash mismatch
  if (versionDelta?.integrityMismatchUnchangedVersion) {
    pMalicious = Math.max(pMalicious, 0.96);
  }

  // Confidence band narrows when all three sub-models agree
  const spread = Math.max(
    Math.abs(supervisedEnsemble - noveltyAnomaly),
    Math.abs(supervisedEnsemble - ruleEngine)
  );
  const halfWidth = Number(Math.min(0.14, 0.025 + spread * 0.11).toFixed(4));
  const confidenceLow = Number(Math.max(0.001, pMalicious - halfWidth).toFixed(4));
  const confidenceHigh = Number(Math.min(0.999, pMalicious + halfWidth).toFixed(4));

  const sortedAttributions = [...attributions].sort(
    (a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)
  );

  const positiveTop = sortedAttributions.filter((a) => a.contribution > 0).slice(0, 3);
  const whySummary =
    positiveTop.length > 0
      ? `Calibrated P(malicious) = ${(pMalicious * 100).toFixed(1)}% driven by ${positiveTop
          .map((a) => `${a.feature.toLowerCase()} (${a.value})`)
          .join(', ')}.`
      : `Low supply-chain risk (${(pMalicious * 100).toFixed(1)}%) with no suspicious static capabilities, obfuscation anomalies, or policy rule violations detected.`;

  return {
    pMalicious,
    confidenceLow,
    confidenceHigh,
    band: scoreToBand(pMalicious),
    subScores: {
      supervisedEnsemble,
      noveltyAnomaly,
      ruleEngine,
    },
    attributions: sortedAttributions.slice(0, 6),
    whySummary,
    modelVersion: MODEL_VERSION,
    rulesetVersion: RULESET_VERSION,
  };
}
