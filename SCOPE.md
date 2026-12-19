# ScopeWeave — Authorization & Scope Policy

- Only scan targets with explicit written authorization or an active bug bounty program scope.
- Respect `--include` and `--exclude` rules enforced by `ScopeManager`.
- Keep rate limits and concurrency aligned with `config.yaml` profiles (`stealth`, `normal`, `fast`).
- Never commit raw HAR captures containing session cookies, tokens, or PII.
