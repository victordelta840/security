import type {
  CapabilityHit,
  CapabilityTag,
  Ecosystem,
  EvidenceSnippet,
  FileCoverageEntry,
  NameCheckResult,
  ObfuscationMetrics,
  RiskBand,
  RuleHit,
} from '../types/shadowtrace.ts';

export const RULESET_VERSION = '2026.11.r4';

export interface ParsedDependency {
  purl: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  integrityHash: string;
  depth: number;
  scope: 'prod' | 'dev' | 'optional' | 'peer' | 'ci';
  parentPurl?: string;
  resolvedUrl?: string;
}

export interface LockfileDiffEntry {
  dependency: ParsedDependency;
  changeType: 'added' | 'updated' | 'removed' | 'unchanged';
  previousVersion?: string;
  integrityMismatchUnchangedVersion: boolean;
}

const POPULAR_NPM_PACKAGES = [
  'lodash',
  'react',
  'react-dom',
  'express',
  'axios',
  'chalk',
  'commander',
  'debug',
  'typescript',
  'webpack',
  'eslint',
  'prettier',
  'moment',
  'dayjs',
  'dotenv',
  'uuid',
  'semver',
  'minimist',
  'yargs',
  'glob',
  'rimraf',
  'mkdirp',
  'fs-extra',
  'bluebird',
  'async',
  'underscore',
  'request',
  'node-fetch',
  'ws',
  'socket.io',
  'jsonwebtoken',
  'bcrypt',
  'mongoose',
  'pg',
  'redis',
  'zod',
  'next',
  'vite',
  'tailwindcss',
  'lucide-react',
  'ua-parser-js',
  'event-stream',
  'colors',
  'faker',
  'cross-env',
];

const POPULAR_PYPI_PACKAGES = [
  'requests',
  'urllib3',
  'numpy',
  'pandas',
  'scipy',
  'flask',
  'django',
  'fastapi',
  'pydantic',
  'sqlalchemy',
  'pytest',
  'boto3',
  'botocore',
  'cryptography',
  'pyyaml',
  'pillow',
  'matplotlib',
  'scikit-learn',
  'torch',
  'tensorflow',
  'aiohttp',
  'httpx',
  'celery',
  'redis',
  'psycopg2',
  'beautifulsoup4',
  'lxml',
  'click',
  'rich',
  'jinja2',
  'setuptools',
  'wheel',
  'pip',
  'colorama',
  'tqdm',
  'paramiko',
  'jwt',
  'pyjwt',
  'certifi',
  'idna',
];

const ALLOWED_REGISTRY_HOSTS = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
]);

/**
 * SSRF Guard for registry artifact URLs.
 * Restricts scheme to https:, enforces host allowlist, and blocks private/loopback/link-local targets.
 */
export function validateRegistryUrl(rawUrl: string): { safe: boolean; reason?: string } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') {
      return { safe: false, reason: `Disallowed scheme "${parsed.protocol}"; HTTPS required` };
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.startsWith('169.254.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return { safe: false, reason: `SSRF guard blocked private/loopback host "${host}"` };
    }
    if (!ALLOWED_REGISTRY_HOSTS.has(host)) {
      return { safe: false, reason: `Registry host "${host}" is not in allowlist` };
    }
    return { safe: true };
  } catch {
    return { safe: false, reason: 'Malformed registry URL' };
  }
}

export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

export function buildPurl(ecosystem: Ecosystem, name: string, version: string): string {
  const normalized = ecosystem === 'pypi' ? normalizePypiName(name) : name.trim();
  const safeName = normalized.replace(/^@/, '%40');
  const eco = ecosystem === 'github-actions' ? 'github' : ecosystem;
  return `pkg:${eco}/${safeName}@${version}`;
}

export function damerauLevenshtein(a: string, b: string): number {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[m][n];
}

export function runNameChecks(
  name: string,
  ecosystem: Ecosystem,
  internalNamespaces: string[]
): NameCheckResult {
  const cleanName = ecosystem === 'pypi' ? normalizePypiName(name) : name.toLowerCase().trim();

  // Check dependency confusion against configured internal namespaces
  for (const ns of internalNamespaces) {
    const cleanNs = ns.toLowerCase().trim();
    if (cleanNs && (cleanName.startsWith(cleanNs) || cleanName.includes(cleanNs))) {
      return {
        isTyposquat: false,
        homoglyphDetected: false,
        dependencyConfusion: true,
        matchedInternalNamespace: ns,
      };
    }
  }

  // Check homoglyphs (non-ASCII lookalikes or 0/O, 1/l swaps)
  const hasNonAscii = /[^\x20-\x7E]/.test(name);
  const dehomoglyphed = cleanName
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm');

  const popularList = ecosystem === 'pypi' ? POPULAR_PYPI_PACKAGES : POPULAR_NPM_PACKAGES;
  const baseSegment = cleanName.includes('/') ? cleanName.split('/')[1] : cleanName;
  const strippedSuffix = baseSegment.replace(/-(js|py|auth|util|utils|core|shim|helper|client|sdk)$/, '');

  let closest: string | undefined;
  let minDist = Infinity;

  for (const pop of popularList) {
    if (baseSegment === pop) {
      return {
        isTyposquat: false,
        homoglyphDetected: hasNonAscii,
        dependencyConfusion: false,
      };
    }
    const d1 = damerauLevenshtein(baseSegment, pop);
    const d2 = strippedSuffix !== baseSegment ? damerauLevenshtein(strippedSuffix, pop) : Infinity;
    const d3 = damerauLevenshtein(dehomoglyphed, pop);
    const best = Math.min(d1, d2, d3);
    if (best < minDist) {
      minDist = best;
      closest = pop;
    }
  }

  const isTyposquat =
    (minDist === 1 && baseSegment.length >= 4) ||
    (minDist === 2 && baseSegment.length >= 7) ||
    (strippedSuffix !== baseSegment &&
      closest !== undefined &&
      damerauLevenshtein(strippedSuffix, closest) === 1);

  return {
    isTyposquat,
    closestPopularPackage: isTyposquat ? closest : undefined,
    damerauLevenshteinDistance: isTyposquat ? minDist : undefined,
    homoglyphDetected: hasNonAscii || (dehomoglyphed !== cleanName && minDist <= 1),
    dependencyConfusion: false,
  };
}

export function shannonEntropy(input: string): number {
  if (!input.length) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function buildEvidence(file: string, lines: string[], lineIndex: number): EvidenceSnippet {
  const start = Math.max(0, lineIndex - 2);
  const end = Math.min(lines.length - 1, lineIndex + 2);
  const contextLines: EvidenceSnippet['contextLines'] = [];
  for (let i = start; i <= end; i++) {
    contextLines.push({
      lineNumber: i + 1,
      content: lines[i].slice(0, 180),
      highlight: i === lineIndex,
    });
  }
  return {
    file,
    line: lineIndex + 1,
    snippet: lines[lineIndex].trim().slice(0, 160),
    contextLines,
  };
}

/**
 * Parses package-lock.json (v1-v3), package.json, requirements.txt, or poetry.lock into normalized purls.
 */
export function parseLockfile(content: string, ecosystem: Ecosystem): ParsedDependency[] {
  const trimmed = content.trim();
  if (!trimmed) return [];

  if (ecosystem === 'npm') {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const deps: ParsedDependency[] = [];

      // package-lock.json v2/v3 "packages"
      if (parsed.packages && typeof parsed.packages === 'object') {
        const pkgs = parsed.packages as Record<string, Record<string, unknown>>;
        for (const [pkgPath, meta] of Object.entries(pkgs)) {
          if (!pkgPath) continue;
          const segments = pkgPath.split('node_modules/').filter(Boolean);
          const name = segments[segments.length - 1];
          const version = typeof meta.version === 'string' ? meta.version : '0.0.0';
          const integrity =
            typeof meta.integrity === 'string' ? meta.integrity : `sha512-unverified-${name}-${version}`;
          const depth = Math.max(1, segments.length);
          const scope = meta.dev
            ? 'dev'
            : meta.optional
              ? 'optional'
              : meta.peer
                ? 'peer'
                : 'prod';
          const resolvedUrl = typeof meta.resolved === 'string' ? meta.resolved : undefined;
          const parentName = segments.length > 1 ? segments[segments.length - 2] : undefined;
          deps.push({
            purl: buildPurl('npm', name, version),
            name,
            version,
            ecosystem: 'npm',
            integrityHash: integrity,
            depth,
            scope,
            parentPurl: parentName ? `pkg:npm/${parentName}` : undefined,
            resolvedUrl,
          });
        }
        return deps;
      }

      // package-lock.json v1 "dependencies"
      if (parsed.dependencies && typeof parsed.dependencies === 'object') {
        const walkV1 = (
          map: Record<string, unknown>,
          depth: number,
          parentPurl?: string
        ): void => {
          for (const [name, raw] of Object.entries(map)) {
            if (typeof raw === 'string') {
              // Plain package.json dependencies
              const version = raw.replace(/^[\^~>=<]+/, '') || '0.0.0';
              deps.push({
                purl: buildPurl('npm', name, version),
                name,
                version,
                ecosystem: 'npm',
                integrityHash: 'sha512-manifest-only',
                depth,
                scope: 'prod',
                parentPurl,
              });
            } else if (raw && typeof raw === 'object') {
              const obj = raw as Record<string, unknown>;
              const version = typeof obj.version === 'string' ? obj.version : '0.0.0';
              const integrity =
                typeof obj.integrity === 'string' ? obj.integrity : `sha512-unverified-${name}`;
              const purl = buildPurl('npm', name, version);
              deps.push({
                purl,
                name,
                version,
                ecosystem: 'npm',
                integrityHash: integrity,
                depth,
                scope: obj.dev ? 'dev' : obj.optional ? 'optional' : 'prod',
                parentPurl,
                resolvedUrl: typeof obj.resolved === 'string' ? obj.resolved : undefined,
              });
              if (obj.dependencies && typeof obj.dependencies === 'object') {
                walkV1(obj.dependencies as Record<string, unknown>, depth + 1, purl);
              }
            }
          }
        };
        walkV1(parsed.dependencies as Record<string, unknown>, 1);
        return deps;
      }
    } catch {
      // Fallback: extract name@version pairs from yarn/pnpm text lockfiles
      const deps: ParsedDependency[] = [];
      const lines = trimmed.split(/\r?\n/);
      for (const line of lines) {
        const match = line.match(/^["']?(@?[a-zA-Z0-9._/-]+)@[\^~]?([0-9]+\.[0-9]+\.[0-9a-zA-Z.-]+)/);
        if (match) {
          const [, name, version] = match;
          deps.push({
            purl: buildPurl('npm', name, version),
            name,
            version,
            ecosystem: 'npm',
            integrityHash: 'sha512-text-lockfile',
            depth: 1,
            scope: 'prod',
          });
        }
      }
      return deps;
    }
  }

  if (ecosystem === 'pypi') {
    const deps: ParsedDependency[] = [];
    const lines = trimmed.split(/\r?\n/);

    // Check poetry.lock [[package]] blocks
    if (trimmed.includes('[[package]]')) {
      let currentName = '';
      let currentVersion = '';
      let currentHash = 'sha256-unpinned';
      for (const line of lines) {
        const nameMatch = line.match(/^name\s*=\s*"([^"]+)"/);
        const verMatch = line.match(/^version\s*=\s*"([^"]+)"/);
        const hashMatch = line.match(/sha256:([a-f0-9]{16,64})/);
        if (nameMatch) {
          if (currentName && currentVersion) {
            deps.push({
              purl: buildPurl('pypi', currentName, currentVersion),
              name: normalizePypiName(currentName),
              version: currentVersion,
              ecosystem: 'pypi',
              integrityHash: currentHash,
              depth: 1,
              scope: 'prod',
            });
          }
          currentName = nameMatch[1];
          currentVersion = '';
          currentHash = 'sha256-unpinned';
        }
        if (verMatch) currentVersion = verMatch[1];
        if (hashMatch) currentHash = `sha256:${hashMatch[1]}`;
      }
      if (currentName && currentVersion) {
        deps.push({
          purl: buildPurl('pypi', currentName, currentVersion),
          name: normalizePypiName(currentName),
          version: currentVersion,
          ecosystem: 'pypi',
          integrityHash: currentHash,
          depth: 1,
          scope: 'prod',
        });
      }
      return deps;
    }

    // Standard requirements.txt (with optional --hash=sha256:...)
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#') || raw.startsWith('-r')) continue;
      const reqMatch = raw.match(/^([a-zA-Z0-9._-]+)\s*==\s*([a-zA-Z0-9._+-]+)/);
      if (reqMatch) {
        const [, rawName, version] = reqMatch;
        const hashMatch = raw.match(/--hash=(sha256:[a-f0-9]+)/i);
        const nextLineHash =
          !hashMatch && lines[i + 1] ? lines[i + 1].match(/--hash=(sha256:[a-f0-9]+)/i) : null;
        const integrity = hashMatch?.[1] ?? nextLineHash?.[1] ?? 'sha256-unpinned';
        const name = normalizePypiName(rawName);
        deps.push({
          purl: buildPurl('pypi', name, version),
          name,
          version,
          ecosystem: 'pypi',
          integrityHash: integrity,
          depth: 1,
          scope: 'prod',
        });
      }
    }
    return deps;
  }

  return [];
}

export function diffLockfiles(
  baseDeps: ParsedDependency[],
  headDeps: ParsedDependency[]
): LockfileDiffEntry[] {
  const baseByName = new Map<string, ParsedDependency>();
  for (const dep of baseDeps) {
    baseByName.set(dep.name, dep);
  }

  const results: LockfileDiffEntry[] = [];
  const seen = new Set<string>();

  for (const head of headDeps) {
    seen.add(head.name);
    const prev = baseByName.get(head.name);
    if (!prev) {
      results.push({
        dependency: head,
        changeType: 'added',
        integrityMismatchUnchangedVersion: false,
      });
    } else if (prev.version !== head.version) {
      results.push({
        dependency: head,
        changeType: 'updated',
        previousVersion: prev.version,
        integrityMismatchUnchangedVersion: false,
      });
    } else {
      const hashChanged =
        prev.integrityHash !== head.integrityHash &&
        !prev.integrityHash.includes('unpinned') &&
        !head.integrityHash.includes('unpinned');
      results.push({
        dependency: head,
        changeType: 'unchanged',
        previousVersion: prev.version,
        integrityMismatchUnchangedVersion: hashChanged,
      });
    }
  }

  for (const base of baseDeps) {
    if (!seen.has(base.name)) {
      results.push({
        dependency: base,
        changeType: 'removed',
        previousVersion: base.version,
        integrityMismatchUnchangedVersion: false,
      });
    }
  }

  return results;
}

interface CapabilityPattern {
  tag: CapabilityTag;
  severity: RiskBand;
  ruleId: string;
  title: string;
  attackTechnique: string;
  description: string;
  remediation: string;
  regex: RegExp;
}

const CAPABILITY_PATTERNS: CapabilityPattern[] = [
  {
    tag: 'NET_IN_INSTALL',
    severity: 'CRITICAL',
    ruleId: 'ST-HOOK-001',
    title: 'Network or command execution in package install hook',
    attackTechnique: 'T1195.002',
    description:
      'Lifecycle hook (preinstall/postinstall/setup.py) invokes outbound network transfer or shell execution during installation.',
    remediation:
      'Pin to the last known-good version without install hooks or disable lifecycle scripts via --ignore-scripts.',
    regex: /"(preinstall|install|postinstall|prepare)"\s*:\s*"[^"]*(curl|wget|node\s+-e|python|bash|sh\s+-c|powershell|http)/i,
  },
  {
    tag: 'ENCODED_PAYLOAD',
    severity: 'CRITICAL',
    ruleId: 'ST-OBF-001',
    title: 'Encoded payload decoded and passed to dynamic execution',
    attackTechnique: 'T1027',
    description:
      'High-entropy base64 or hex buffer is decoded at runtime and executed via eval, Function, or exec.',
    remediation:
      'Remove the compromised version immediately and audit build hosts that installed this artifact.',
    regex: /(Buffer\.from\([^)]{16,},\s*['"](base64|hex)['"]\)|atob\([^)]{16,}\)|base64\.b64decode\([^)]{12,}\))/i,
  },
  {
    tag: 'FS_SENSITIVE_READ',
    severity: 'CRITICAL',
    ruleId: 'ST-CRED-001',
    title: 'Read access to sensitive credential files',
    attackTechnique: 'T1552.001',
    description:
      'Code references SSH keys, cloud credentials, .npmrc tokens, .env secrets, or browser credential stores.',
    remediation:
      'Rotate exposed developer/CI credentials immediately and block this package release.',
    regex: /(\.ssh\/id_|id_rsa|\.aws\/credentials|\.npmrc|\.pypirc|\.kube\/config|\.env['"`]|\.gitconfig)/i,
  },
  {
    tag: 'ENV_BULK_READ',
    severity: 'HIGH',
    ruleId: 'ST-CRED-002',
    title: 'Bulk environment variable harvesting',
    attackTechnique: 'T1552.001',
    description:
      'Code serializes or iterates over the full process environment (process.env / os.environ), common in CI secret exfiltration.',
    remediation:
      'Verify whether full environment access is justified; restrict CI job secrets to minimal scope.',
    regex: /(JSON\.stringify\(\s*process\.env\s*\)|Object\.(keys|entries|values)\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.items\(\))/i,
  },
  {
    tag: 'PROC_EXEC',
    severity: 'HIGH',
    ruleId: 'ST-EXEC-001',
    title: 'Operating system subprocess or shell execution',
    attackTechnique: 'T1059',
    description:
      'Spawns a shell or native OS process via child_process, subprocess, or os.system.',
    remediation:
      'Audit whether this library legitimately requires subprocess execution; compare against previous releases.',
    regex: /(child_process|execSync|spawnSync|\bos\.system\s*\(|\bsubprocess\.(Popen|run|check_output|call)\s*\()/i,
  },
  {
    tag: 'DYN_EVAL',
    severity: 'HIGH',
    ruleId: 'ST-EXEC-002',
    title: 'Dynamic code evaluation (eval / Function / exec)',
    attackTechnique: 'T1059.007',
    description:
      'Evaluates dynamically constructed code strings at runtime, bypassing static review.',
    remediation:
      'Replace dynamic code evaluation with static imports or downgrade to a verified release.',
    regex: /(\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(\s*compile\s*\(|\b__import__\s*\()/i,
  },
  {
    tag: 'NET_CONNECT',
    severity: 'MEDIUM',
    ruleId: 'ST-NET-001',
    title: 'Unauthorized outbound socket or HTTP connection',
    attackTechnique: 'T1041',
    description:
      'Initiates outbound TCP/UDP/HTTP network requests to external hosts or IP literals.',
    remediation:
      'Inspect destination endpoints and confirm outbound connectivity matches the package purpose.',
    regex: /(\bfetch\s*\(\s*['"]https?:|https?\.request\s*\(|net\.connect\s*\(|socket\.create_connection|urllib\.request\.urlopen|requests\.(post|get)\s*\()/i,
  },
  {
    tag: 'PERSISTENCE',
    severity: 'CRITICAL',
    ruleId: 'ST-PERS-001',
    title: 'Host or interpreter persistence mechanism',
    attackTechnique: 'T1546',
    description:
      'Writes to shell startup profiles, crontab, Python .pth files, or sitecustomize hooks.',
    remediation:
      'Block merge and inspect build runners for unauthorized startup hooks or .pth entries.',
    regex: /(\.bashrc|\.zshrc|crontab|sitecustomize\.py|\.pth['"`]|\/etc\/cron)/i,
  },
  {
    tag: 'NATIVE_LOAD',
    severity: 'MEDIUM',
    ruleId: 'ST-NAT-001',
    title: 'Dynamic native binary library loading',
    attackTechnique: 'T1106',
    description:
      'Loads compiled native shared objects (.node, .so, .dll) via process.dlopen or ctypes.CDLL.',
    remediation:
      'Confirm native binaries are built reproducibly from audited source with provenance.',
    regex: /(process\.dlopen|ctypes\.CDLL|ctypes\.WinDLL|\.node['"`])/i,
  },
];

export function computeObfuscationMetrics(code: string): ObfuscationMetrics {
  const lines = code.split(/\r?\n/);
  const nonEmptyLines = lines.filter((l) => l.trim().length > 0);

  // Extract string literals safely (bounded length)
  const stringLiterals = code.match(/['"][^'"\n]{6,200}['"]/g) ?? [];
  const concatStrings = stringLiterals.map((s) => s.slice(1, -1)).join('');
  const stringEntropy = concatStrings.length > 0 ? shannonEntropy(concatStrings) : shannonEntropy(code.slice(0, 2000));

  // Extract identifiers
  const identifiers = code.match(/\b[a-zA-Z_$][a-zA-Z0-9_$]{1,40}\b/g) ?? [];
  const idSample = identifiers.slice(0, 300).join('');
  const identifierEntropy = idSample.length > 0 ? shannonEntropy(idSample) : 0;
  const avgIdentifierLength =
    identifiers.length > 0
      ? Number(
          (
            identifiers.slice(0, 300).reduce((acc, id) => acc + id.length, 0) /
            Math.min(identifiers.length, 300)
          ).toFixed(2)
        )
      : 0;

  // Hex & unicode escape density
  const escapes = code.match(/(\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})/g) ?? [];
  const hexUnicodeEscapeRatio = Number(
    Math.min(1, (escapes.length * 4) / Math.max(code.length, 1)).toFixed(3)
  );

  // Packed/minified lines (> 240 chars)
  const longLines = nonEmptyLines.filter((l) => l.length > 240).length;
  const packedLineRatio = Number(
    (longLines / Math.max(nonEmptyLines.length, 1)).toFixed(3)
  );

  // String-array rotation signatures (_0x4a2f style)
  const stringArrayRotation = /_0x[0-9a-f]{3,6}/i.test(code);

  // Eval/exec over decoded strings
  const evalOverDecoded =
    /(eval|Function|exec)\s*\([^)]*(atob|fromCharCode|base64|b64decode|Buffer\.from)/i.test(code);

  // Approximate max brace/paren nesting depth
  let depth = 0;
  let maxDepth = 0;
  const limit = Math.min(code.length, 20000);
  for (let i = 0; i < limit; i++) {
    const ch = code[i];
    if (ch === '{' || ch === '(') {
      depth++;
      if (depth > maxDepth) maxDepth = depth;
    } else if (ch === '}' || ch === ')') {
      depth = Math.max(0, depth - 1);
    }
  }

  let score = 0;
  if (stringEntropy > 4.6) score += Math.min(0.28, (stringEntropy - 4.4) * 0.18);
  if (hexUnicodeEscapeRatio > 0.04) score += Math.min(0.25, hexUnicodeEscapeRatio * 2.4);
  if (packedLineRatio > 0.25) score += Math.min(0.18, packedLineRatio * 0.35);
  if (stringArrayRotation) score += 0.24;
  if (evalOverDecoded) score += 0.3;
  if (maxDepth > 12) score += Math.min(0.14, (maxDepth - 12) * 0.02);

  return {
    score: Number(Math.min(1, Math.max(0, score)).toFixed(3)),
    stringEntropy,
    identifierEntropy,
    hexUnicodeEscapeRatio,
    packedLineRatio,
    stringArrayRotation,
    evalOverDecoded,
    abnormalAstDepth: maxDepth,
    avgIdentifierLength,
  };
}

export function analyzeSourceCode(
  code: string,
  filename: string,
  ecosystem: Ecosystem
): {
  capabilities: CapabilityHit[];
  ruleHits: RuleHit[];
  obfuscation: ObfuscationMetrics;
  coverage: FileCoverageEntry;
} {
  const lines = code.split(/\r?\n/);
  const capabilities: CapabilityHit[] = [];
  const ruleHits: RuleHit[] = [];
  const seenTags = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].slice(0, 1200); // guard against ReDoS on ultra-long lines
    for (const pat of CAPABILITY_PATTERNS) {
      if (pat.regex.test(line)) {
        const key = `${pat.tag}:${i}`;
        if (seenTags.has(key)) continue;
        seenTags.add(key);

        const evidence = buildEvidence(filename, lines, i);
        capabilities.push({
          tag: pat.tag,
          severity: pat.severity,
          description: pat.description,
          evidence,
        });
        ruleHits.push({
          ruleId: pat.ruleId,
          title: pat.title,
          severity: pat.severity,
          ecosystem,
          attackTechnique: pat.attackTechnique,
          description: pat.description,
          remediation: pat.remediation,
          evidence,
        });
      }
    }
  }

  // Python setup.py install hook cross-check
  if (
    (filename.endsWith('setup.py') || code.includes('setuptools.setup') || code.includes('cmdclass')) &&
    capabilities.some((c) => c.tag === 'NET_CONNECT' || c.tag === 'PROC_EXEC') &&
    !capabilities.some((c) => c.tag === 'NET_IN_INSTALL')
  ) {
    const lineIdx = Math.max(
      0,
      lines.findIndex((l) => /setup\s*\(|cmdclass|install/i.test(l))
    );
    const evidence = buildEvidence(filename, lines, lineIdx);
    capabilities.push({
      tag: 'NET_IN_INSTALL',
      severity: 'CRITICAL',
      description: 'Python setup.py combines package installation hooks with network or subprocess execution.',
      evidence,
    });
    ruleHits.push({
      ruleId: 'ST-HOOK-002',
      title: 'Python setup.py install-time network/exec chain',
      severity: 'CRITICAL',
      ecosystem: 'pypi',
      attackTechnique: 'T1195.002',
      description: 'Detected outbound network or shell invocation reachable during pip/setuptools installation.',
      remediation: 'Reject source distribution without verified wheels and PEP 740 attestations.',
      evidence,
    });
  }

  const obfuscation = computeObfuscationMetrics(code);
  if (obfuscation.score >= 0.55) {
    const highestLineIdx = lines.reduce(
      (bestIdx, line, idx) => (line.length > lines[bestIdx].length ? idx : bestIdx),
      0
    );
    ruleHits.push({
      ruleId: 'ST-OBF-002',
      title: 'High obfuscation score detected in source module',
      severity: obfuscation.score >= 0.75 ? 'CRITICAL' : 'HIGH',
      ecosystem,
      attackTechnique: 'T1027.002',
      description: `Obfuscation score ${(obfuscation.score * 100).toFixed(0)}% (string entropy ${obfuscation.stringEntropy}, escape density ${(obfuscation.hexUnicodeEscapeRatio * 100).toFixed(1)}%).`,
      remediation: 'Inspect de-obfuscated source against the upstream git tag to check for source-to-artifact drift.',
      evidence: buildEvidence(filename, lines, highestLineIdx),
    });
  }

  const language = filename.endsWith('.py')
    ? 'Python'
    : filename.endsWith('.yml') || filename.endsWith('.yaml')
      ? 'YAML'
      : filename.endsWith('.json')
        ? 'JSON'
        : 'JavaScript/TypeScript';

  return {
    capabilities,
    ruleHits,
    obfuscation,
    coverage: {
      path: filename,
      language,
      status: 'parsed',
      lines: lines.length,
    },
  };
}

/**
 * GitHub Actions CI/CD Workflow Analyzer (SHOULD tier implemented).
 */
export function analyzeGitHubWorkflow(
  yamlContent: string,
  filename = '.github/workflows/ci.yml'
): {
  capabilities: CapabilityHit[];
  ruleHits: RuleHit[];
  obfuscation: ObfuscationMetrics;
  coverage: FileCoverageEntry;
} {
  const lines = yamlContent.split(/\r?\n/);
  const capabilities: CapabilityHit[] = [];
  const ruleHits: RuleHit[] = [];

  let hasPullRequestTarget = false;
  let inRunBlock = false;
  let runIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const indent = line.search(/\S/);

    if (indent !== -1 && inRunBlock && indent <= runIndent) {
      inRunBlock = false;
      runIndent = -1;
    }

    const runLineMatch = line.match(/^(\s*)(?:-\s*)?run:\s*(.*)$/);
    const isInlineRun = Boolean(runLineMatch);
    if (runLineMatch) {
      const rest = runLineMatch[2].trim();
      if (rest === '|' || rest === '>' || rest === '|-' || rest === '>-') {
        inRunBlock = true;
        runIndent = indent;
      }
    }

    if (/pull_request_target/.test(line)) {
      hasPullRequestTarget = true;
    }

    // 1. Unpinned third-party action (uses: owner/repo@vX instead of 40-hex commit SHA)
    const usesMatch = line.match(/uses:\s*([a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+)@([^\s#]+)/);
    if (usesMatch) {
      const ref = usesMatch[2];
      if (!/^[a-f0-9]{40}$/i.test(ref)) {
        const evidence = buildEvidence(filename, lines, i);
        ruleHits.push({
          ruleId: 'ST-CI-001',
          title: 'GitHub Action not pinned to full 40-character commit SHA',
          severity: 'MEDIUM',
          ecosystem: 'github-actions',
          attackTechnique: 'T1195.002',
          description: `Action ${usesMatch[1]}@${ref} uses a mutable tag or branch ref, enabling tag-retargeting attacks.`,
          remediation: `Pin ${usesMatch[1]} to its immutable 40-character commit SHA and enable Dependabot updates.`,
          evidence,
        });
      }
    }

    // 2. pull_request_target + untrusted PR head checkout
    if (
      hasPullRequestTarget &&
      /github\.event\.pull_request\.head\.(sha|ref)/.test(line)
    ) {
      const evidence = buildEvidence(filename, lines, i);
      capabilities.push({
        tag: 'PROC_EXEC',
        severity: 'CRITICAL',
        description: 'Workflow checks out untrusted pull request head under privileged pull_request_target trigger.',
        evidence,
      });
      ruleHits.push({
        ruleId: 'ST-CI-002',
        title: 'Privileged pull_request_target with untrusted PR head checkout',
        severity: 'CRITICAL',
        ecosystem: 'github-actions',
        attackTechnique: 'T1195.001',
        description:
          'Checking out attacker-controlled PR code inside pull_request_target grants untrusted code access to repository secrets and write tokens.',
        remediation:
          'Switch trigger to pull_request or separate untrusted build steps from privileged comment/label workflows.',
        evidence,
      });
    }

    // 3. Over-broad permissions
    if (/permissions:\s*write-all/i.test(line)) {
      const evidence = buildEvidence(filename, lines, i);
      ruleHits.push({
        ruleId: 'ST-CI-003',
        title: 'Over-broad GITHUB_TOKEN permissions (write-all)',
        severity: 'HIGH',
        ecosystem: 'github-actions',
        attackTechnique: 'T1078',
        description: 'Workflow grants write-all permissions to GITHUB_TOKEN across all scopes.',
        remediation: 'Declare least-privilege permissions (e.g., contents: read) at the workflow or job level.',
        evidence,
      });
    }

    // 4. Script injection via untrusted event fields directly inside run: steps (safe env: bindings excluded)
    if (
      (isInlineRun || inRunBlock) &&
      /\$\{\{\s*github\.event\.(pull_request\.(title|body|head\.ref)|issue\.(title|body)|comment\.body|head_commit\.message)/.test(
        line
      )
    ) {
      const evidence = buildEvidence(filename, lines, i);
      capabilities.push({
        tag: 'DYN_EVAL',
        severity: 'HIGH',
        description: 'Untrusted GitHub event field interpolated directly into shell command.',
        evidence,
      });
      ruleHits.push({
        ruleId: 'ST-CI-004',
        title: 'Shell script injection from untrusted GitHub event expression',
        severity: 'HIGH',
        ecosystem: 'github-actions',
        attackTechnique: 'T1059.004',
        description:
          'Interpolating PR title/body or branch name inside a run: block allows arbitrary shell command execution.',
        remediation:
          'Pass the expression through an intermediate env: variable and quote "$VAR" in the shell script.',
        evidence,
      });
    }

    // 5. curl | sh or wget | bash
    if (/(curl|wget)[^|\n]+\|\s*(ba)?sh/i.test(line)) {
      const evidence = buildEvidence(filename, lines, i);
      capabilities.push({
        tag: 'NET_IN_INSTALL',
        severity: 'CRITICAL',
        description: 'Workflow downloads remote script and pipes directly into shell.',
        evidence,
      });
      ruleHits.push({
        ruleId: 'ST-CI-005',
        title: 'Unverified remote script piped directly to shell (curl | sh)',
        severity: 'CRITICAL',
        ecosystem: 'github-actions',
        attackTechnique: 'T1105',
        description: 'Executing remote scripts without SHA-256 verification creates an immediate remote-code-execution vector.',
        remediation: 'Download pinned release artifacts, verify their SHA-256 checksum, then execute.',
        evidence,
      });
    }
  }

  return {
    capabilities,
    ruleHits,
    obfuscation: computeObfuscationMetrics(yamlContent),
    coverage: {
      path: filename,
      language: 'GitHub Actions YAML',
      status: 'parsed',
      lines: lines.length,
    },
  };
}
