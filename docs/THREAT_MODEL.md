# Threat model (summary)

## Assets
- Internal microservices and the data they process.
- The clean/internal bucket: only scanned, signed files may enter.
- The HMAC signing key: whoever holds it can forge "clean" tags.

## Adversaries
- An external uploader submitting a malicious file (malware, weaponised
  document, polyglot) through the public ingress edge.
- A compromised or careless uploader account flooding the pipeline.

## Trust boundaries
1. **Public edge → staging bucket.** Nothing in staging is trusted.
   Uploads are accepted via presigned URLs only; no public ACLs.
2. **Staging → scan.** The scanner runs with least privilege: read
   staging, write clean/quarantine, publish to SNS. It cannot modify
   IAM, KMS, or bucket policies.
3. **Scan → clean bucket.** Only files with a `clean` verdict and a
   valid HMAC tag enter. Downstream services verify the tag before use.
4. **Quarantine bucket.** Deny-all except the security-analyst role.
   Even the scanner Lambda cannot read objects back out of quarantine
   after moving them (write-only by design in the bucket policy).

## What this does NOT defend against
- **Evasion of both engines.** A zero-day that neither YARA rules nor
  ClamAV signatures recognise will be promoted. Mitigation: keep rules
  and ClamAV signatures updated, add sandbox detonation for high-risk
  file types, and layer defence-in-depth downstream.
- **Insider with the signing key.** Key compromise forges clean tags.
  Mitigation: KMS-backed key, rotation, no key in source control.
- **Availability / flooding.** A flood of uploads can exhaust Lambda
  concurrency or queue depth. Mitigation: SQS DLQ + alarms, per-uploader
  rate limits at the edge, staging lifecycle expiry (7 days).
- **YARA rule false positives.** Heuristic rules quarantine legitimate
  files (e.g. installers, scripts). Mitigation: analyst review queue,
  rule tuning, allow-listing by hash for known-good artefacts.
