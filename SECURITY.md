# Security policy

## Reporting a vulnerability

Report a suspected vulnerability privately through GitHub's private vulnerability
reporting: on the repository's **Security** tab, choose **Report a vulnerability**
(<https://github.com/Arshiaghaffari/runfoil/security/advisories/new>). Only the maintainers can see the report and the discussion that follows. Do not
describe a suspected vulnerability in a public issue, discussion or pull request.

When reporting, include the Runfoil version (`runfoil version`), the command you ran, and a
minimal benign input that reproduces the problem. Do not include real credentials, real
host traces or personal data.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Scope

Runfoil parses untrusted trace text and untrusted evidence files, writes output files, and
(for `capture`) launches a tracer and the requested program as the invoking user. Issues in
these areas are in scope: crashes, hangs or unbounded resource use (CPU, memory, disk) on
input, misattributed evidence, verification bypasses, unsafe file writes (symbolic links,
permissions, races), secret leakage into persisted or rendered outputs,
terminal/Markdown/HTML injection, and process cleanup failures.

Out of scope: weaknesses of the traced program itself; the trust you place in a baseline you
created; attacks by someone who can replace both an evidence file and its manifest (see
[`docs/INTEGRITY.md`](docs/INTEGRITY.md) — unkeyed digests do not establish origin).

## Security documentation

- Threat model: [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md)
- Security review of this release: [`docs/security/SECURITY_REVIEW.md`](docs/security/SECURITY_REVIEW.md)
- Privacy and redaction: [`docs/PRIVACY.md`](docs/PRIVACY.md)
- Known limitations and residual risks: [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md)
