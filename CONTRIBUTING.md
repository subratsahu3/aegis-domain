# Contributing to AegisDomain

Thank you for helping improve AegisDomain!

## Development Setup

```bash
npm install
npm run typecheck
npm test
npm run dev
```

## Pull Request Checklist

- All TypeScript checks pass (`npm run typecheck` and `npm run build`).
- All unit & integration tests pass (`npm test`).
- No inline `<script>` or `<style>` in `public/` (must satisfy strict CSP).
- Any new DNS record types or verification paths include SSRF & validation test coverage.
- Sensitive values (tokens, passwords, API keys) are never logged or stored in plaintext.
