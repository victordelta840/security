import type {
  AllowlistEntry,
  ExitCode,
  PackageAnalysis,
  PolicyAction,
  PolicyConfig,
  RiskBand,
  ScanRecord,
} from '../types/shadowtrace.ts';

export function isAllowlistExpired(entry: AllowlistEntry, now = new Date()): boolean {
  const expiry = new Date(`${entry.expiresAt}T23:59:59Z`);
  return Number.isNaN(expiry.getTime()) || expiry.getTime() < now.getTime();
}

export function matchAllowlist(
  purl: string,
  allowlist: AllowlistEntry[]
): { entry: AllowlistEntry; expired: boolean } | undefined {
  for (const entry of allowlist) {
    const pattern = entry.purlPattern.trim();
    if (!pattern) continue;
    const regexStr =
      '^' +
      pattern
        .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*') +
      '$';
    if (new RegExp(regexStr, 'i').test(purl)) {
      return { entry, expired: isAllowlistExpired(entry) };
    }
  }
  return undefined;
}

export function evaluatePolicyDecision(
  packages: PackageAnalysis[],
  compositeRisk: number,
  policy: PolicyConfig
): {
  decision: PolicyAction;
  exitCode: ExitCode;
  maxRiskBand: RiskBand;
  reasons: string[];
} {
  const bandRank: Record<RiskBand, number> = {
    LOW: 0,
    MEDIUM: 1,
    HIGH: 2,
    CRITICAL: 3,
  };

  let decision: PolicyAction = 'ALLOW';
  let maxRiskBand: RiskBand = 'LOW';
  const reasons: string[] = [];

  const escalate = (next: PolicyAction) => {
    const rank: Record<PolicyAction, number> = { ALLOW: 0, WARN: 1, BLOCK: 2, ERROR: 3 };
    if (rank[next] > rank[decision]) decision = next;
  };

  for (const pkg of packages) {
    if (bandRank[pkg.ml.band] > bandRank[maxRiskBand]) {
      maxRiskBand = pkg.ml.band;
    }

    const allowMatch = matchAllowlist(pkg.purl, policy.allowlist);
    if (allowMatch) {
      pkg.allowlisted = {
        entryId: allowMatch.entry.id,
        owner: allowMatch.entry.owner,
        expired: allowMatch.expired,
        expiresAt: allowMatch.entry.expiresAt,
      };
      if (allowMatch.expired) {
        escalate('BLOCK');
        reasons.push(
          `Expired allowlist entry for ${pkg.purl} (owner: ${allowMatch.entry.owner}, expired ${allowMatch.entry.expiresAt}) failed the gate.`
        );
        continue;
      } else {
        reasons.push(
          `Allowlist exception active for ${pkg.purl} (owner: ${allowMatch.entry.owner}, expires ${allowMatch.entry.expiresAt}).`
        );
        continue;
      }
    }

    const ecoBlock = policy.ecosystemOverrides[pkg.ecosystem]?.tauBlock ?? policy.thresholds.tauBlock;

    if (pkg.versionDelta?.integrityMismatchUnchangedVersion) {
      escalate('BLOCK');
      reasons.push(`CRITICAL integrity hash mismatch on unchanged version for ${pkg.purl}.`);
    } else if (pkg.ml.pMalicious >= ecoBlock) {
      escalate('BLOCK');
      reasons.push(
        `${pkg.purl} exceeded block threshold (P=${(pkg.ml.pMalicious * 100).toFixed(1)}% >= ${(ecoBlock * 100).toFixed(0)}%).`
      );
    } else if (pkg.ml.pMalicious >= policy.thresholds.tauWarn) {
      escalate('WARN');
      reasons.push(
        `${pkg.purl} exceeded warn threshold (P=${(pkg.ml.pMalicious * 100).toFixed(1)}% >= ${(policy.thresholds.tauWarn * 100).toFixed(0)}%).`
      );
    }

    const bandAction = policy.severityActions[pkg.ml.band];
    if (bandAction === 'BLOCK' || bandAction === 'WARN') {
      escalate(bandAction);
    }
  }

  if (compositeRisk >= policy.thresholds.compositeBlock) {
    escalate('BLOCK');
    reasons.push(
      `Blast-radius composite risk ${(compositeRisk * 100).toFixed(1)}% exceeded block cap ${(policy.thresholds.compositeBlock * 100).toFixed(0)}%.`
    );
  } else if (compositeRisk >= policy.thresholds.compositeWarn) {
    escalate('WARN');
    reasons.push(
      `Blast-radius composite risk ${(compositeRisk * 100).toFixed(1)}% exceeded warn cap ${(policy.thresholds.compositeWarn * 100).toFixed(0)}%.`
    );
  }

  const exitCode: ExitCode =
    decision === 'ALLOW' ? 0 : decision === 'WARN' ? 10 : decision === 'BLOCK' ? 20 : 30;

  return { decision, exitCode, maxRiskBand, reasons };
}

/**
 * Generates a schema-compliant CycloneDX 1.5 JSON SBOM with purls, hashes, and ShadowTrace risk properties.
 */
export function generateCycloneDXSbom(scan: ScanRecord): Record<string, unknown> {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:shadowtrace-${scan.id}`,
    version: 1,
    metadata: {
      timestamp: scan.createdAt,
      tools: {
        components: [
          {
            type: 'application',
            name: 'ShadowTrace',
            version: '1.3.0',
            description: 'AI-Powered Software Supply-Chain Attack Detector',
          },
        ],
      },
      component: {
        type: 'application',
        name: scan.projectName,
        version: scan.commitSha.slice(0, 7),
        properties: [
          { name: 'shadowtrace:scan_id', value: scan.id },
          { name: 'shadowtrace:gate_decision', value: scan.decision },
          { name: 'shadowtrace:exit_code', value: String(scan.exitCode) },
          { name: 'shadowtrace:lockfile_sha256', value: scan.lockfileHash },
        ],
      },
    },
    components: scan.packages.map((pkg) => {
      const [algRaw, hashVal] = pkg.integrityHash.includes('-')
        ? pkg.integrityHash.split('-', 2)
        : pkg.integrityHash.includes(':')
          ? pkg.integrityHash.split(':', 2)
          : ['SHA-256', pkg.integrityHash];

      const alg =
        algRaw.toLowerCase().includes('512')
          ? 'SHA-512'
          : algRaw.toLowerCase().includes('1')
            ? 'SHA-1'
            : 'SHA-256';

      return {
        type: 'library',
        'bom-ref': pkg.purl,
        name: pkg.name,
        version: pkg.version,
        purl: pkg.purl,
        scope: pkg.scope === 'optional' ? 'optional' : 'required',
        hashes: [{ alg, content: hashVal || pkg.integrityHash }],
        properties: [
          { name: 'shadowtrace:p_malicious', value: pkg.ml.pMalicious.toFixed(4) },
          { name: 'shadowtrace:risk_band', value: pkg.ml.band },
          { name: 'shadowtrace:obfuscation_score', value: pkg.obfuscation.score.toFixed(3) },
          {
            name: 'shadowtrace:capabilities',
            value: pkg.capabilities.map((c) => c.tag).join(',') || 'none',
          },
          { name: 'shadowtrace:model_version', value: pkg.ml.modelVersion },
        ],
      };
    }),
    vulnerabilities: scan.packages
      .flatMap((pkg) =>
        pkg.ruleHits.map((hit) => ({
          id: `${hit.ruleId}-${pkg.name}-${pkg.version}`,
          source: { name: 'ShadowTrace Hybrid Analyzer' },
          ratings: [
            {
              severity: hit.severity.toLowerCase(),
              score: Number((pkg.ml.pMalicious * 10).toFixed(1)),
              method: 'other',
            },
          ],
          description: `${hit.title}: ${hit.description}`,
          recommendation: hit.remediation,
          affects: [{ ref: pkg.purl }],
        }))
      ),
  };
}

/**
 * Generates SARIF 2.1.0 output for GitHub Code Scanning / Security tab ingestion.
 */
export function generateSarifReport(scan: ScanRecord): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const pkg of scan.packages) {
    for (const hit of pkg.ruleHits) {
      if (!rulesMap.has(hit.ruleId)) {
        rulesMap.set(hit.ruleId, {
          id: hit.ruleId,
          name: hit.title,
          shortDescription: { text: hit.title },
          fullDescription: { text: hit.description },
          help: { text: hit.remediation },
          properties: {
            tags: ['supply-chain', hit.ecosystem, hit.attackTechnique],
            severity: hit.severity,
          },
        });
      }

      results.push({
        ruleId: hit.ruleId,
        level: hit.severity === 'CRITICAL' || hit.severity === 'HIGH' ? 'error' : 'warning',
        message: {
          text: `[${pkg.purl}] ${hit.title} (P=${(pkg.ml.pMalicious * 100).toFixed(1)}%). ${hit.remediation}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: hit.evidence.file },
              region: { startLine: hit.evidence.line },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ShadowTrace',
            version: '1.3.0',
            informationUri: 'https://shadowtrace.local/docs',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Generates a Markdown Pull Request gate comment with collapsible evidence and actionable remediation.
 */
export function generatePrMarkdownComment(scan: ScanRecord): string {
  const flagged = scan.packages.filter((p) => p.ruleHits.length > 0 || p.ml.pMalicious >= 0.25);
  const topPath = scan.blastRadius.highestImpactPath?.narrative ?? 'No critical attack path detected.';

  const rows = flagged
    .map((pkg) => {
      const caps = Array.from(new Set(pkg.capabilities.map((c) => c.tag))).join(', ') || 'None';
      const lkg = pkg.registry.lastKnownGoodVersion
        ? `Pin \`${pkg.name}@${pkg.registry.lastKnownGoodVersion}\``
        : `Remove \`${pkg.name}\``;
      return `| \`${pkg.purl}\` | **${pkg.ml.band}** | ${(pkg.ml.pMalicious * 100).toFixed(1)}% | ${caps} | ${lkg} |`;
    })
    .join('\n');

  const evidenceDetails = flagged
    .flatMap((pkg) =>
      pkg.ruleHits.map(
        (hit) =>
          `- **${hit.ruleId}** (${hit.attackTechnique}) in \`${hit.evidence.file}:${hit.evidence.line}\`: ${hit.title}\n  \`\`\`\n  ${hit.evidence.snippet}\n  \`\`\`\n  Remediation: ${hit.remediation}`
      )
    )
    .join('\n');

  return [
    `## ShadowTrace Supply-Chain Gate: ${scan.decision} (Exit Code ${scan.exitCode})`,
    '',
    `- **Repository:** \`${scan.repository}\` (${scan.branch} · \`${scan.commitSha.slice(0, 7)}\`)`,
    `- **Calibrated Peak Risk:** \`P(malicious) = ${(scan.maxPMalicious * 100).toFixed(1)}%\` · **Blast-Radius Impact:** \`${(scan.blastRadius.impactScore * 100).toFixed(0)}%\` · **Composite Risk:** \`${(scan.maxCompositeRisk * 100).toFixed(1)}%\``,
    `- **AST Coverage:** \`${(scan.astCoverageRatio * 100).toFixed(1)}%\` across ${scan.changedDependencies} changed dependencies`,
    `- **Highest-Impact Attack Path:** \`${topPath}\``,
    '',
    flagged.length > 0
      ? `### Flagged Dependencies\n\n| Package URL | Band | P(malicious) | Capabilities | Actionable Remediation |\n| --- | --- | --- | --- | --- |\n${rows}`
      : '### Result\n\nNo malicious capabilities, obfuscation anomalies, or policy violations detected in this pull request.',
    '',
    flagged.length > 0
      ? `<details>\n<summary>Inspect static evidence & rule hits (${flagged.reduce((a, b) => a + b.ruleHits.length, 0)} findings)</summary>\n\n${evidenceDetails}\n\n</details>`
      : '',
    '',
    `<sub>ShadowTrace Policy Hash \`${scan.policyHash.slice(0, 12)}\` · Lockfile Hash \`${scan.lockfileHash.slice(0, 12)}\`</sub>`,
  ]
    .filter((line) => line !== undefined)
    .join('\n');
}

/**
 * Serializes the active PolicyConfig to a portable shadowtrace.yml file.
 */
export function generatePolicyYaml(policy: PolicyConfig): string {
  const allowlistYaml =
    policy.allowlist.length === 0
      ? '  []'
      : policy.allowlist
          .map(
            (e) =>
              `  - id: "${e.id}"\n    purl_pattern: "${e.purlPattern}"\n    owner: "${e.owner}"\n    justification: "${e.justification.replace(/"/g, '\\"')}"\n    expires_at: "${e.expiresAt}"`
          )
          .join('\n');

  const namespacesYaml =
    policy.internalNamespaces.length === 0
      ? '  []'
      : policy.internalNamespaces.map((ns) => `  - "${ns}"`).join('\n');

  return [
    `# ShadowTrace Supply-Chain Security Policy-as-Code`,
    `# Exit codes: 0 = ALLOW | 10 = WARN | 20 = BLOCK | 30 = ANALYZER ERROR`,
    `version: "${policy.version}"`,
    `updated_at: "${policy.updatedAt}"`,
    ``,
    `thresholds:`,
    `  tau_warn: ${policy.thresholds.tauWarn}`,
    `  tau_block: ${policy.thresholds.tauBlock}`,
    `  composite_warn: ${policy.thresholds.compositeWarn}`,
    `  composite_block: ${policy.thresholds.compositeBlock}`,
    ``,
    `severity_actions:`,
    `  LOW: ${policy.severityActions.LOW}`,
    `  MEDIUM: ${policy.severityActions.MEDIUM}`,
    `  HIGH: ${policy.severityActions.HIGH}`,
    `  CRITICAL: ${policy.severityActions.CRITICAL}`,
    ``,
    `ecosystem_overrides:`,
    `  npm:`,
    `    tau_block: ${policy.ecosystemOverrides.npm.tauBlock}`,
    `    require_provenance: ${policy.ecosystemOverrides.npm.requireProvenance}`,
    `  pypi:`,
    `    tau_block: ${policy.ecosystemOverrides.pypi.tauBlock}`,
    `    require_provenance: ${policy.ecosystemOverrides.pypi.requireProvenance}`,
    `  github-actions:`,
    `    tau_block: ${policy.ecosystemOverrides['github-actions'].tauBlock}`,
    `    require_provenance: ${policy.ecosystemOverrides['github-actions'].requireProvenance}`,
    ``,
    `on_analyzer_error: "${policy.onAnalyzerError}"`,
    ``,
    `internal_namespaces:`,
    namespacesYaml,
    ``,
    `allowlist:`,
    allowlistYaml,
    ``,
  ].join('\n');
}

/**
 * Generates a hardened, SHA-pinned GitHub Actions pre-merge gate workflow synced to active policy.
 */
export function generateGithubActionWorkflow(policy: PolicyConfig): string {
  return [
    `# ShadowTrace Pre-Merge Supply-Chain Security Gate`,
    `# Policy v${policy.version} · tau_warn=${policy.thresholds.tauWarn} · tau_block=${policy.thresholds.tauBlock} · composite_block=${policy.thresholds.compositeBlock}`,
    `name: ShadowTrace Supply-Chain Gate`,
    ``,
    `on:`,
    `  pull_request:`,
    `    paths:`,
    `      - 'package-lock.json'`,
    `      - 'package.json'`,
    `      - 'requirements*.txt'`,
    `      - 'poetry.lock'`,
    `      - '.github/workflows/**'`,
    ``,
    `permissions:`,
    `  contents: read`,
    `  pull-requests: write`,
    `  security-events: write`,
    ``,
    `jobs:`,
    `  shadowtrace-gate:`,
    `    name: Static Supply-Chain & Blast-Radius Gate`,
    `    runs-on: ubuntu-latest`,
    `    steps:`,
    `      - name: Checkout repository (SHA-pinned)`,
    `        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`,
    `        with:`,
    `          fetch-depth: 2`,
    ``,
    `      - name: Run ShadowTrace lockfile diff & blast-radius scan`,
    `        id: scan`,
    `        env:`,
    `          SHADOWTRACE_API: \${{ secrets.SHADOWTRACE_API_URL }}`,
    `          PR_TITLE: \${{ github.event.pull_request.title }}`,
    `        run: |`,
    `          set -euo pipefail`,
    `          BASE_LOCK=$(git show HEAD~1:package-lock.json 2>/dev/null || echo '{}')`,
    `          HEAD_LOCK=$(cat package-lock.json 2>/dev/null || echo '{}')`,
    `          PAYLOAD=$(jq -n \\`,
    `            --arg proj "$GITHUB_REPOSITORY" \\`,
    `            --arg title "$PR_TITLE" \\`,
    `            --arg base "$BASE_LOCK" \\`,
    `            --arg head "$HEAD_LOCK" \\`,
    `            '{projectName:$proj, moduleName:"ci-gate", prTitle:$title, ecosystem:"npm", mode:"lockfile-diff", baseContent:$base, headContent:$head, criticality:5, internetFacing:true, handlesSecrets:true}')`,
    `          RESP=$(curl -sSf -X POST "$SHADOWTRACE_API/v1/scans" -H "Content-Type: application/json" -d "$PAYLOAD")`,
    `          SCAN_ID=$(echo "$RESP" | jq -r '.scan.id')`,
    `          EXIT_CODE=$(echo "$RESP" | jq -r '.scan.exitCode')`,
    `          DECISION=$(echo "$RESP" | jq -r '.scan.decision')`,
    `          echo "scan_id=$SCAN_ID" >> "$GITHUB_OUTPUT"`,
    `          echo "exit_code=$EXIT_CODE" >> "$GITHUB_OUTPUT"`,
    `          echo "decision=$DECISION" >> "$GITHUB_OUTPUT"`,
    `          curl -sSf "$SHADOWTRACE_API/v1/scans/$SCAN_ID/exports/sarif" -o shadowtrace.sarif.json`,
    `          curl -sSf "$SHADOWTRACE_API/v1/scans/$SCAN_ID/exports/cyclonedx" -o shadowtrace.sbom.cdx.json`,
    `          curl -sSf "$SHADOWTRACE_API/v1/scans/$SCAN_ID/exports/pr-comment" -o shadowtrace-pr-comment.md`,
    ``,
    `      - name: Upload SARIF 2.1.0 to GitHub Code Scanning`,
    `        if: always()`,
    `        uses: github/codeql-action/upload-sarif@ff0a06e83cb2de871e5a09832bc6a81e7276941f # v3`,
    `        with:`,
    `          sarif_file: shadowtrace.sarif.json`,
    ``,
    `      - name: Upload CycloneDX 1.5 SBOM Artifact`,
    `        if: always()`,
    `        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4`,
    `        with:`,
    `          name: shadowtrace-cyclonedx-sbom`,
    `          path: shadowtrace.sbom.cdx.json`,
    ``,
    `      - name: Enforce ShadowTrace Policy Gate Exit Code`,
    `        env:`,
    `          GATE_EXIT: \${{ steps.scan.outputs.exit_code }}`,
    `          GATE_DECISION: \${{ steps.scan.outputs.decision }}`,
    `        run: |`,
    `          echo "ShadowTrace Decision: $GATE_DECISION (exit $GATE_EXIT)"`,
    `          if [ "$GATE_EXIT" = "20" ] || [ "$GATE_EXIT" = "30" ]; then`,
    `            exit "$GATE_EXIT"`,
    `          fi`,
    ``,
  ].join('\n');
}

