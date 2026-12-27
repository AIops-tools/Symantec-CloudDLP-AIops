# Changelog

## Unreleased

- Add layered PR/push CI, weekly full/compatibility runs, and full release checks with verified wheel artifacts.

## v0.1.2 — 2026-12-27

- Fixed execution failures and unknown outcomes being returned with a successful MCP envelope. Governance completes on the original result before one SDK conversion; the operation executes once.
- Explicit legacy list/text failure carriers preserve JSON shapes while recording truthful error/unknown audit summaries and avoiding false undo records. Ordinary business lists, nested item errors and literal text remain successful.
- Added direct and actual stdio regressions for outcome flags, audit results, a single durable intent, one execution, success boundaries and raw value compatibility. Authorization, durable-intent enforcement, budgets and undo policy are unchanged.

## v0.1.1 — 2026-11-14

- Explain Cloud DLP profile, incident and index query parameters and unverified response shapes in the MCP schema.

## v0.1.0 — initial read-only preview

- Stream login and resource responses; abort and close the response at the 16 MiB decoded-body limit.
- 14 governed MCP/CLI read operations for Symantec Cloud DLP.
- Bounded authentication retry, TLS validation, input and response checks, audit and budget harness.
- Official API contract review and local mock tests; live environment remains unverified.
