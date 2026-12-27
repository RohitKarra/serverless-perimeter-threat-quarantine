# Contributing to `serverless-perimeter-threat-quarantine`

Thank you for considering contributing to **serverless-perimeter-threat-quarantine**! Bug reports, documentation improvements, new checks/policies, test coverage, and architectural enhancements are all welcome.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to Contribute

- **Good First Issues:** Check issues labelled [`good first issue`](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues?q=is%3Aopen+is%3Aissue+label%3A%22help+wanted%22).
- **Bug Reports:** Open a [Bug Report](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues/new?template=bug_report.yml) with reproducible steps.
- **Feature Proposals:** Open a [Feature Request](https://github.com/RohitKarra/serverless-perimeter-threat-quarantine/issues/new?template=feature_request.yml) before starting large architectural changes.
- **Pull Requests:** Fork the repository, create a feature branch, and submit a PR against `main`.

## Local Development Setup

```bash
git clone https://github.com/<your-username>/serverless-perimeter-threat-quarantine.git
cd serverless-perimeter-threat-quarantine
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
```

## Key Codebase Areas

- `src/scanner.py` & `src/yara_fallback.py` — dual YARA + ClamAV scanner with honest engine reporting
- `rules/` — YARA detection rules (EICAR, suspicious PE, double extension, scripts, macros)
- `src/state_machine.py` & `src/signing.py` — `STAGED -> SCANNING -> CLEAN | QUARANTINED` transitions & HMAC-SHA256 tags
- `src/alerts.py` & `src/lambda_handler.py` — structured SIEM alerts & AWS Lambda SQS consumer
- `worker/worker.py` — parallel containerized worker pool
- `terraform/` — KMS-encrypted S3 staging/clean/quarantine buckets, SQS + DLQ, SNS, Lambda IAM

## Running Tests & Quality Checks

Before opening a pull request, run the full local validation suite:

```bash
python -m compileall -q src worker tests scripts
pytest -v
terraform fmt -check -recursive terraform/
```

## Pull Request Guidelines

1. **Branch naming:** Use descriptive names such as `feat/add-azure-provider`, `fix/opa-pdb-match`, or `docs/update-quickstart`.
2. **Conventional PR titles:** PR titles are automatically validated against [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat:` — new feature, check, provider, or policy
   - `fix:` — bug fix
   - `docs:` — documentation or README updates
   - `test:` — new or improved tests
   - `ci:` — GitHub Actions or automation changes
   - `refactor:` / `chore:` — internal cleanup or maintenance
3. **Keep changes focused:** One logical change per PR with accompanying unit/integration tests.
4. **Never commit credentials or real account IDs:** All fixtures, examples, and Terraform variables must use generic placeholder values. Secret scanning (`Gitleaks`) and IaC scanning (`Trivy`) run automatically on every PR.
5. **All CI checks must pass:** Unit/integration tests, CodeQL, Trivy, Gitleaks, and PR title validation run automatically.

## Questions?

Open a GitHub issue or reach out to `@RohitKarra`.
