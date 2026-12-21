# Security Policy

## Security Model

`entra-ai-identity-auditor` is designed with a strict offline-first, read-only architecture:

- **Offline analysis by default**: Both `entra-ai-audit --demo` and `entra-ai-audit scan --input <path>` perform zero network requests. All identity snapshot parsing, graph traversal, threat detection, and report generation execute locally on your workstation or CI runner.
- **No tenant mutations in Stage 1**: The Stage 1 auditor never modifies Microsoft Entra ID objects, credentials, or OAuth consent grants.
- **Zero-JavaScript HTML reports**: Generated HTML Executive Evidence Reports enforce a strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;`) with zero embedded JavaScript and zero external CDN or asset loads.
- **Synthetic public-safe fixtures**: All bundled demo data uses fictional organisations (`Severn Valley Logistics Ltd` and `Cymru Cloud Widgets Ltd`) on RFC 2606 `.example` domains. Never commit real tenant snapshots, secrets, or personal data to source control.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (Stage 1 MVP) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in this project (for example, an HTML/SVG escaping issue, a CSP bypass, or a dependency vulnerability), please report it responsibly via GitHub Security Advisories or private repository contact through https://github.com/rhysjwales.

Please do not disclose unpatched security vulnerabilities in public issues. Include:

1. A concise description of the issue and affected component.
2. Minimal reproduction steps using synthetic `.example` fixture data.
3. The observed behaviour and expected secure behaviour.
