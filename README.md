# ShadowTrace — AI-Powered Software Supply-Chain Attack Detector

**Zeal College of Engineering & Research (Group C8 · AY 2026–27)**

ShadowTrace is a full-stack DevSecOps security workbench and pre-merge CI/CD supply-chain gate that inspects npm, PyPI, and GitHub Actions changes statically (zero execution of untrusted code), scores risk with a Platt-calibrated hybrid ML + rule stacker, computes reverse-traversal blast-radius impact, and seals every gate verdict into a tamper-evident SHA-256 hash chain.

## Architecture & Capabilities

1. **Ingestion & Diff Pipeline (`src/engine/analyzer.ts`)**
   - Parses `package-lock.json` (v1–v3), `package.json`, `requirements.txt`, `poetry.lock`, and GitHub Actions YAML workflows into normalized Package URLs (`purl`).
   - Detects base-vs-head integrity hash tampering on unchanged versions (`ST-LOCK-001`), blocks SSRF tarball hosts (`ST-SSRF-001`), flags Damerau-Levenshtein typosquatting (`ST-NAME-001`), and prevents internal namespace dependency confusion (`ST-NAME-002`).
   - Extracts 9 normalized behavioral capabilities (`NET_IN_INSTALL`, `ENCODED_PAYLOAD`, `FS_SENSITIVE_READ`, `ENV_BULK_READ`, `PROC_EXEC`, `DYN_EVAL`, `NET_CONNECT`, `PERSISTENCE`, `NATIVE_LOAD`) with exact `file:line` context snippets and Shannon entropy obfuscation sub-features.

2. **Hybrid Calibrated Risk Scorer (`src/engine/ml.ts`)**
   - Fuses declarative rule signals, supervised behavioral weights, and novelty anomaly scores via Platt calibration into a calibrated probability `P(malicious)` with 95% confidence bounds and SHAP-style log-odds feature attributions.

3. **Blast-Radius Dependency Graph (`src/engine/graph.ts`)**
   - Performs cycle-safe reverse traversal from flagged package versions to affected modules, projects, and CI workflows.
   - Weights exposure by criticality (1–5), internet-facing status, and secret-handling flags to compute composite risk (`P × I`) and human-readable attack-path narratives.

4. **Policy-as-Code Gate, Exports & Audit Ledger (`src/engine/reports.ts`, `server.ts`)**
   - Enforces configurable `shadowtrace.yml` thresholds, time-bounded allowlist exceptions (expired entries fail the gate), and deterministic POSIX exit codes (`0` ALLOW, `10` WARN, `20` BLOCK, `30` ERROR).
   - Exports CycloneDX 1.5 JSON SBOM, SARIF 2.1.0, GitHub PR Markdown comments, `shadowtrace.yml`, and SHA-pinned GitHub Actions workflows.
   - Persists scans, policy revisions, and the append-only SHA-256 audit chain atomically to `.shadowtrace-data/state.json`.

5. **Evaluation & Verification Lab (`src/engine/eval.ts`)**
   - Runs reproducible evaluation over a 24-fixture inert corpus (strictly RFC 5737 test IPs and `.invalid` domains), 4-way model ablations, adversarial evasion stress tests, cold/warm verdict cache latency benchmarks, 1k/5k synthetic DAG benchmarks, and 16/16 positive/negative rule fixture self-tests.

## Quick Start

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. Press `⌘K` / `Ctrl+K` anywhere in the workbench to jump between scans, packages, and actions.

## REST API Surface (`server.ts`)

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/healthz`, `/readyz` | Service liveness & SHA-256 audit chain readiness probes |
| `GET / POST` | `/v1/scans` | List scans or run the live static + ML + blast-radius pipeline |
| `GET / DELETE` | `/v1/scans/:id` | Inspect or archive a scan record |
| `POST` | `/v1/scans/:id/reevaluate` | Re-evaluate a scan under the active policy & allowlist |
| `POST` | `/v1/scans/reevaluate-all` | Batch re-evaluate all scans after policy edits |
| `GET` | `/v1/scans/:id/exports/:format` | Export `cyclonedx`, `sarif`, or `pr-comment` |
| `GET` | `/v1/packages` & `/v1/packages/:purl/risk` | Indexed Package URL risk directory & per-PURL lookup |
| `GET / PUT` | `/v1/policy` | Read or update active gate thresholds & namespaces |
| `POST / DELETE` | `/v1/policy/allowlist` | Add or revoke time-bounded allowlist exceptions |
| `GET` | `/v1/integrations/policy-yaml`, `/v1/integrations/github-action` | Generate live `shadowtrace.yml` and GitHub Action workflow |
| `GET / POST` | `/v1/audit`, `/v1/audit/verify`, `/v1/audit/tamper-demo`, `/v1/audit/restore-demo` | Hash-chained audit trail & live tamper verification |
| `GET / POST` | `/v1/eval/latest`, `/v1/eval/run`, `/v1/rules`, `/v1/rules/test` | Benchmark suite & 16-rule fixture self-tests |
