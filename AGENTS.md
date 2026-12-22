# security-check
- Minimize tokens/tool calls. Use git status, targeted rg,
  relevant excerpts. Reuse context; avoid repeated reads,
  full dumps, verbose plans/replies.
- Batch commands; limit output. No agents/web research
  unless necessary. Ask only when blocked.
- Minimal scoped changes; preserve user edits.
  No speculative refactoring/dependencies.
- Debian/Ubuntu/Mint; prefer core Perl.
  Preserve CLI, config, exit codes, timers, baselines
  unless requested otherwise.
- Read-only scanner; write own state/reports only.
  Never alter monitored data, stop services,
  delete evidence or auto-approve baselines.
- Untrusted inputs; no shell injection, secrets
  or broad exclusions.
- Regression tests on fixtures; focused first,
  full suite for security/cross-cutting changes.
  Report actual results.
- English code/docs; Dutch replies.
  Update docs for behavior changes only.
  No commits/push/releases without authorization.
- Bump the patch version once per completed code change
  in security-check.sh and README.md unless the user
  requests a different version.
