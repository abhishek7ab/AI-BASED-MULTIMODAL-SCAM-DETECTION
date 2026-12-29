# Security and privacy

This is a collaborative research prototype, not a production security product. Its verdicts are probabilistic signals; never interpret SAFE as a guarantee. Audio and screenshot analysis have documented limitations.

## Responsible disclosure

If you find a vulnerability, contact the repository owner privately through a verified existing contact channel. Include a minimal sanitized reproduction, impacted component, and suggested remediation if known. Do not disclose credentials, victims' personal data, live exploit details, or private files in public pull requests. There is no dedicated security-response team or guaranteed response time.

## Running safely

- Use synthetic or consented, redacted inputs. Never enter passwords, OTPs, bank identifiers, or private recordings.
- Prefer deterministic explanations and disable live domain intelligence for local testing. External explanation providers may receive detector evidence; domain intelligence may send network queries to external services.
- Do not visit suspicious URLs merely because the model gives a low risk score.
- Keep API keys in environment variables or a local ignored `.env` file.
- Load model serialization files only from trusted sources; pickle/joblib files may execute code when loaded.

## Deployment limitations

Run on localhost for development. Before public deployment, add authentication, restrictive CORS and network egress controls, upstream request-body limits, rate limits, dependency review, and resource isolation. The API's per-file size checks occur after multipart parsing and do not prevent every denial-of-service scenario. Temporary files are deleted after analysis, but model outputs may still include sensitive data and should not be logged or retained unnecessarily.

See [known limitations](docs/KNOWN_LIMITATIONS.md) for model evaluation caveats.
