# SecretSweep

An offline scanner that finds secrets left in source files: cloud keys, tokens, private keys, passwords in URLs and random-looking values assigned to names like `secret` or `token`.

This is a learning project, built with AI help by a cybersecurity learner (ISC2 CC). It is tested on synthetic files only. It is a set of simple heuristics, not a replacement for tools like gitleaks or trufflehog.

Project 7 of #100ProjectsOfCybersecurity.

## What it detects

| Rule | Finds | Points |
|------|-------|--------|
| SS001 | AWS access key ID (AKIA/ASIA) | 40 |
| SS002 | GitHub tokens | 40 |
| SS003 | Private key blocks | 50 |
| SS004 | Slack tokens | 35 |
| SS005 | JSON Web Tokens | 20 |
| SS006 | Passwords inside URLs | 35 |
| SS007 | Hardcoded `password = "..."` style values | 25 |
| SS008 | High-entropy values assigned to secret-like names | 20 |

All rules map to MITRE ATT&CK T1552.001 (Unsecured Credentials: Credentials In Files). Each file gets a 0-100 score (points added, capped at 100) and every finding says why it matters.

Secrets are always masked in output (first and last two characters only).

## Use

```bash
python -m secretsweep path/to/project
python -m secretsweep path/to/project --format json
python -m secretsweep path/to/project --format sarif > results.sarif
python -m secretsweep path/to/project --min-score 40
```

Exit code is 1 when something is found, 0 when clean, so it can gate a CI job.

Add `secretsweep:ignore` in a comment on a line to skip it. Binary files, files over 1 MB, and `.git`, `node_modules`, `venv` folders are skipped.

## Try it on fake data

```bash
python samples/make_samples.py samples/generated
python -m secretsweep samples/generated
```

The sample generator builds fake secrets at runtime, so no credential-looking text is stored in this repo.

## Tests

```bash
python -m unittest discover -s tests
```

## Limits

- Regex and entropy heuristics: expect false positives and misses.
- Scans the current files only, not git history.
- Does not check whether a found secret is still valid.
- Python 3.8+, standard library only.
