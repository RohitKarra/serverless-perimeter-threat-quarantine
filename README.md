# serverless-perimeter-threat-quarantine

Event-driven, serverless pipeline that scans untrusted file uploads with
**YARA heuristics + ClamAV signatures** at the public ingress edge and
quarantines threats *before* they reach internal microservices — without
making users wait on a synchronous scan.

> **Status:** local-first reference implementation. The pipeline runs
> fully offline against local directories (see
> [Run it locally](#run-it-locally)); `terraform/` provisions the real AWS
> topology. No AWS credentials are needed to develop or test.

## Problem

Enterprise microservices accept file uploads from the public internet
(resumes, invoices, images, documents). A single zero-day malicious
upload that reaches an internal service can become the entry point for
lateral movement. The classic fixes are all bad trade-offs:

| Approach | Problem |
|---|---|
| Scan synchronously in the upload request | Adds seconds of latency; uploads time out; one slow scan stalls users |
| Trust uploads, scan later in batch | Malicious files sit in internal storage for hours before detection |
| Block whole file types | Breaks legitimate business workflows (macros, installers, archives) |

## Solution

Decouple **acceptance** from **inspection**. Uploads land in an isolated
staging bucket and return immediately. An S3 event fans out to a scan
queue; a worker pool (Lambda in AWS, containers locally) runs YARA +
ClamAV in parallel and a state machine promotes or quarantines the file:

- **Clean** → copied to the internal bucket with HMAC-signed metadata
  tags (`sptq-verdict`, `sptq-sha256`, `sptq-signature`) so downstream
  services can verify the file was scanned and untampered.
- **Flagged** → moved to an isolated quarantine bucket, permissions
  revoked, and a structured JSON security alert emitted (SIEM/SOAR-ready).

```mermaid
flowchart LR
    U[User / public ingress] -->|presigned upload| S3S[(Staging bucket\nuntrusted)]
    S3S -->|ObjectCreated| SQS[SQS scan queue\n+ DLQ]
    SQS --> L[Lambda scanner\nYARA + ClamAV]
    L -->|clean| S3C[(Internal bucket\nsigned tags)]
    L -->|flagged| S3Q[(Quarantine bucket\ndeny-all, analyst only)]
    L -->|flagged| SNS[SNS alert topic]
    SNS --> SIEM[SIEM / PagerDuty]
    S3C --> M[Internal microservices\nverify HMAC tags]
    S3Q --> A[Security analyst review]
```

State machine: `STAGED → SCANNING → CLEAN | QUARANTINED`.

## Architecture

| Component | File | Role |
|---|---|---|
| YARA + ClamAV scanner | `src/scanner.py` | Dual-engine verdict; reports which engine actually ran |
| Pure-Python YARA fallback | `src/yara_fallback.py` | Evaluates the same `rules/*.yar` when libyara is absent (dev/CI fallback, clearly labelled) |
| YARA rules | `rules/` | EICAR test signature, suspicious PE, double-extension, packer, PowerShell cradle, reverse-shell, Office macro rules |
| State machine | `src/state_machine.py` | Promote (signed tags) / quarantine (revoke + alert); local-directory backend simulates S3 |
| HMAC signing | `src/signing.py` | HMAC-SHA256 tags for promoted files; constant-time verify |
| Structured alerts | `src/alerts.py` | Versioned JSON alert schema (`file.quarantined`) |
| Lambda handler | `src/lambda_handler.py` | SQS consumer; storage-agnostic, unit-testable without AWS |
| Worker pool | `worker/worker.py` | Containerized, parallel pool; atomic claim via per-thread staging dirs |
| Infrastructure | `terraform/` | 3 KMS-encrypted S3 buckets (public access blocked), SQS + DLQ, SNS alerts, Lambda + least-privilege IAM |
| CI/CD | `.github/workflows/ci.yml` | pytest, Terraform fmt/validate, SonarQube SAST, Cosign keyless image signing, EICAR integration tests |

### Detection engines — honest labelling

The verdict records exactly which engines ran, because a fallback must
never be mistaken for the real thing:

- **YARA:** `yara-python` (real libyara) when installed; otherwise the
  pure-Python matcher in `src/yara_fallback.py` (`yara_engine:
  "pure-python-fallback"`). Both evaluate the same rule files.
- **ClamAV:** `clamdscan`/`clamscan` when a daemon or binary is present.
  When it is not, a **clearly-labelled `signature-fallback`** checks only
  the harmless EICAR test signature (`clamav_engine:
  "signature-fallback"`). It is not ClamAV and is never reported as such.

## Benchmarks

Measured in this VM (Python 3.12, real `yara-python`, ClamAV **not**
installed → labelled signature fallback), 51 files at 4 KiB each
(50 clean + 1 EICAR):

| Metric | Value |
|---|---|
| Mean scan latency (both engines) | **0.09 ms** |
| Median scan latency | 0.07 ms |
| p95 scan latency | 0.18 ms |
| Max scan latency | 0.43 ms |
| Flagged | 1 / 51 (the EICAR file, by both engines) |
| End-to-end throughput, single worker | **2,596 files/sec** (51 files in 0.02 s) |

Caveats, stated plainly: these are small-file, local numbers with the
ClamAV fallback, not a production load test. A real `clamd` scan of a
multi-MB file typically costs tens of milliseconds; re-run
`python scripts/benchmark.py` on your own hardware and with the real
daemon (see [On a Mac with Docker](#on-a-mac-with-docker)) before
quoting numbers. Throughput scales horizontally — add worker replicas
or Lambda concurrency; the queue, not the scanner, is the bottleneck.

Reproduce: `python scripts/benchmark.py --files 50 --size-kb 4`

## Run it locally

No AWS credentials, no Docker needed:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest -v                                  # 19 tests, must all pass

# Scan one file (exit 0 = clean, 2 = flagged)
python -m src.local_runner scan tests/eicar_test_file.txt
python -m src.local_runner scan tests/clean_sample.txt

# Run the whole pipeline against local "buckets"
mkdir -p local-buckets/staging
cp tests/eicar_test_file.txt local-buckets/staging/eicar.txt
cp tests/clean_sample.txt  local-buckets/staging/report.txt
SPTQ_SIGNING_KEY=local-dev-only-key \
  python -m src.local_runner run --base-dir ./local-buckets
# -> local-buckets/clean/report.txt (+ .tags.json, HMAC-signed)
# -> local-buckets/quarantine/eicar.txt (mode 000 + .quarantine manifest)
# -> local-buckets/alerts/<uuid>.json

# Worker pool (parallel, 4 workers by default)
python -m worker.worker --queue-dir ./local-buckets/staging \
  --base-dir ./local-buckets --workers 4 --once
```

Set `SPTQ_SIGNING_KEY` to a real secret in production (KMS / Secrets
Manager); the local default is dev-only.

## On a Mac with Docker

Docker is installed on the Mac — this is where the real ClamAV daemon
and the container image are exercised (Docker is **not** available in
the Linux VM used to develop this repo, so these steps were not run
here):

```bash
docker compose up --build
# Drop files into ./local-buckets/staging; watch clean/ vs quarantine/.
docker compose up --scale worker=3        # scale the pool
docker compose exec worker clamdscan --version   # confirm real ClamAV
docker compose exec worker freshclam      # refresh signatures manually
docker build -t sptq-worker .             # build the image standalone
```

## Deploy to AWS

```bash
cd terraform
terraform init
terraform plan -var alert_email=security@example.com
terraform apply
```

Creates the staging / quarantine / clean buckets (KMS-encrypted,
versioned, public access blocked, quarantine deny-all except the
analyst role), the SQS queue + DLQ, the SNS alert topic, and the
scanner Lambda with least-privilege IAM. Configure remote state
(S3 + DynamoDB) before applying in a shared environment — the backend
block is intentionally left commented in `terraform/versions.tf`.

## Tests

```bash
pytest -v
```

19 tests: EICAR flagged by both engines, clean file promoted with
verifiable HMAC tags, flagged file quarantined with permissions revoked
(mode `000`) and a structured alert, mixed-batch processing, the Lambda
handler against a fake S3/SNS backend, the worker pool draining a queue,
and the pure-Python YARA fallback (including `$mz at 0` semantics).
Integration tests use only the harmless EICAR test signature — no real
malware is ever handled.

CI (`.github/workflows/ci.yml`) additionally runs Terraform
fmt/validate, a SonarQube SAST scan, and — on `main` — builds the
worker image and signs it with Cosign (keyless, GitHub OIDC), then
verifies the signature.

## Security notes

- All three buckets block public access; "public staging" means
  *reachable via presigned upload URLs from the ingress edge*, never a
  public ACL or bucket policy.
- Quarantined objects are deny-all except the security-analyst role;
  staging leftovers expire after 7 days (lifecycle rule) so the edge
  bucket can never become a dead-drop.
- Promoted files carry HMAC tags; downstream services should verify
  `sptq-signature` over `<sha256>:clean` before trusting a file
  (see `src/signing.py:verify_file_record`).
- YARA rules are heuristics: a match quarantines for analyst review, it
  is not by itself proof of malware. Tune `rules/` for your threat model.

## License

MIT — see [LICENSE](LICENSE).
