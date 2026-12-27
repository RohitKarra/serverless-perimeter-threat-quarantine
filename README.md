# serverless-perimeter-threat-quarantine

[![CI](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/ci.yml/badge.svg)](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/ci.yml)
[![CodeQL](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/codeql.yml/badge.svg)](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/codeql.yml)
[![Security Scan](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/security-scan.yml/badge.svg)](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Event-driven, serverless perimeter pipeline that scans untrusted file uploads with **YARA heuristics + ClamAV signatures** at the public ingress edge and isolates threats *before* they ever reach internal microservices — without forcing users to wait on synchronous scans.

> **Local-first reference implementation:** Develop, test, and benchmark the full state machine completely offline against local directories with zero AWS credentials. `terraform/` provisions the production AWS topology.

---

## Table of Contents

- [Why Decouple Upload Acceptance from Inspection?](#why-decouple-upload-acceptance-from-inspection)
- [Architecture](#architecture)
- [Component Reference](#component-reference)
- [Reference Benchmarks](#reference-benchmarks)
- [Quickstart (Local, Zero AWS Credentials)](#quickstart-local-zero-aws-credentials)
- [Running with Docker & Real ClamAV](#running-with-docker--real-clamav)
- [Deploying to AWS with Terraform](#deploying-to-aws-with-terraform)
- [Security Design & Threat Model](#security-design--threat-model)
- [CI/CD & Security Automation](#cicd--security-automation)
- [Roadmap & Contributing](#roadmap--contributing)
- [Security & License](#security--license)

---

## Why Decouple Upload Acceptance from Inspection?

| Traditional Pattern | Trade-off |
| --- | --- |
| Synchronous scan inside upload request | Adds seconds of latency, causes gateway timeouts, stalls users |
| Trust uploads & batch scan overnight | Malicious files sit inside internal storage for hours |
| Hard-block broad file extensions | Breaks legitimate enterprise workflows (archives, documents) |

`serverless-perimeter-threat-quarantine` lands untrusted uploads in an isolated staging bucket via presigned URLs, fans out through SQS to dual-engine YARA + ClamAV scanners, and enforces a strict state machine:

`STAGED → SCANNING → CLEAN | QUARANTINED`

- **Clean** → Promoted to the internal bucket with **HMAC-SHA256** signed metadata tags (`sptq-verdict`, `sptq-sha256`, `sptq-signature`) verified in constant time by downstream microservices.
- **Flagged** → Moved to a deny-all quarantine bucket (analyst-only IAM), staging object purged, and a structured JSON security alert (`file.quarantined`) published for SIEM/SOAR ingestion.

---

## Architecture

```mermaid
flowchart LR
    U[User / Public Ingress] -->|presigned upload| S3S[(Staging Bucket\nuntrusted · KMS)]
    S3S -->|ObjectCreated| SQS[SQS Scan Queue\n+ DLQ]
    SQS --> L[Lambda / Worker Pool\nYARA + ClamAV]
    L -->|clean| S3C[(Internal Bucket\nHMAC-signed tags)]
    L -->|flagged| S3Q[(Quarantine Bucket\ndeny-all · analyst only)]
    L -->|flagged| SNS[SNS Alert Topic]
    SNS --> SIEM[SIEM / PagerDuty]
    S3C --> M[Internal Microservices\nverify HMAC tags]
    S3Q --> A[Security Analyst Review]
```

---

## Component Reference

| Component | Path | Responsibility |
| --- | --- | --- |
| Dual-engine scanner | `src/scanner.py` | Runs YARA + ClamAV and explicitly labels which engine executed |
| Pure-Python YARA fallback | `src/yara_fallback.py` | Evaluates `rules/*.yar` in dev/CI environments without `libyara` |
| YARA detection rules | `rules/` | EICAR test signature, suspicious PE, double extension, packers, PowerShell cradles, reverse shells, Office macros |
| State machine | `src/state_machine.py` | Atomic promote/quarantine transitions with local filesystem S3 simulation |
| Cryptographic signing | `src/signing.py` | HMAC-SHA256 promotion tags + constant-time verification |
| Structured alerts | `src/alerts.py` | Versioned JSON alert payloads (`file.quarantined`) |
| Lambda handler | `src/lambda_handler.py` | Storage-agnostic SQS consumer unit-tested offline |
| Worker pool | `worker/worker.py` | Parallel containerized worker with per-thread atomic claiming |
| Infrastructure as Code | `terraform/` | 3 KMS-encrypted S3 buckets, SQS + DLQ, SNS alerts, Lambda + least-privilege IAM |

### Honest Engine Telemetry

Verdicts always record the exact engines that ran — a fallback is never misreported as a full daemon:
- **YARA:** Uses `yara-python` (`libyara`) when available; otherwise labels `yara_engine: "pure-python-fallback"`.
- **ClamAV:** Uses `clamdscan` / `clamscan` when present; otherwise uses a clearly labelled `clamav_engine: "signature-fallback"` (EICAR test signature only).

---

## Reference Benchmarks

Reproduce on your own hardware via `python scripts/benchmark.py --files 50 --size-kb 4`. Baseline profile (Python 3.12, `yara-python` + labelled ClamAV fallback, 51 × 4 KiB files including EICAR):

| Metric | Value |
| --- | --- |
| Mean / median scan latency | **0.09 ms** / **0.07 ms** |
| p95 / max scan latency | 0.18 ms / 0.43 ms |
| EICAR detection rate | **1 / 1 (100%)** |
| Single-worker end-to-end throughput | **2,596 files/sec** |

*Note: Real `clamd` scanning on multi-MB binaries adds tens of milliseconds per file; throughput scales horizontally via worker replicas or Lambda concurrency.*

---

## Quickstart (Local, Zero AWS Credentials)

```bash
git clone https://github.com/RohitKarra/serverless-perimeter-threat-quarantine.git
cd serverless-perimeter-threat-quarantine
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest -v
```

Scan individual files (exit `0` = clean, `2` = flagged) or run the full local bucket pipeline:

```bash
python -m src.local_runner scan tests/eicar_test_file.txt
python -m src.local_runner scan tests/clean_sample.txt

mkdir -p local-buckets/staging
cp tests/eicar_test_file.txt local-buckets/staging/eicar.txt
cp tests/clean_sample.txt local-buckets/staging/report.txt

SPTQ_SIGNING_KEY=local-dev-only-key \
  python -m src.local_runner run --base-dir ./local-buckets
```

Run the multi-threaded worker pool:

```bash
python -m worker.worker --queue-dir ./local-buckets/staging \
  --base-dir ./local-buckets --workers 4 --once
```

---

## Running with Docker & Real ClamAV

```bash
docker compose up --build
docker compose up --scale worker=3
docker compose exec worker clamdscan --version
docker compose exec worker freshclam
```

---

## Deploying to AWS with Terraform

```bash
cd terraform
terraform init
terraform plan -var alert_email=security@example.com
terraform apply
```

Configure a remote S3 + DynamoDB state backend in `terraform/versions.tf` before deploying to shared environments.

---

## Security Design & Threat Model

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the full threat model. Key controls:
- All three S3 buckets enforce Block Public Access and KMS encryption; staging accepts uploads strictly via short-lived presigned URLs and expires abandoned objects after 7 days.
- Quarantined objects are isolated in a deny-all bucket accessible only to the dedicated security-analyst IAM role.
- Downstream services verify `sptq-signature` (`HMAC-SHA256` over `<sha256>:clean`) in constant time (`src/signing.py:verify_file_record`).
- Integration tests exclusively use the harmless standard **EICAR** test string — no real malware is ever committed.

---

## CI/CD & Security Automation

- **CI (`.github/workflows/ci.yml`):** Full ClamAV + libyara pytest/EICAR integration suite, local pipeline smoke test, Terraform fmt/validate, optional SonarQube SAST, and on `main` builds + publishes the worker image with **Sigstore Cosign** keyless OIDC signing & verification.
- **CodeQL (`.github/workflows/codeql.yml`):** Static analysis for Python & GitHub Actions.
- **Security Scan (`.github/workflows/security-scan.yml`):** Trivy vulnerability/Terraform/Dockerfile scanning (SARIF upload), Gitleaks secret detection, and PR Dependency Review.
- **PR Review & Hygiene (`.github/workflows/pr-review.yml`):** Conventional Commit PR titles, automatic path-based labeling (`python`, `security`, `terraform`, `ci`, `documentation`), and PR summary comments.
- **Dependabot (`.github/dependabot.yml`):** Weekly dependency updates across pip, Terraform, Docker, and GitHub Actions.

---

## Roadmap & Contributing

Contributions are welcome! Check [open issues](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues) and [`good first issue`](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) items, including:
- Archive-bomb / zip-slip depth & decompression-ratio protection before scanning
- Prometheus metrics exporter for scan latency, quarantine counts, and signature freshness
- AWS KMS envelope-key integration for `SPTQ_SIGNING_KEY` rotation
- Expanded YARA rulesets (PDF JavaScript, SVG/XXE payloads, polyglot images)

Please review [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a PR.

---

## Security & License

- **Security:** See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
- **License:** MIT — see [LICENSE](LICENSE).
