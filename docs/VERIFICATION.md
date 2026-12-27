# Verification

## Official API contracts reviewed

- [clouddlp_auth](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/clouddlp_auth.md)
- [casb_incidents](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/casb_incidents.md)
- [casb_profiles](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/casb_profiles.md)
- [casb_custom_groups](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/casb_custom_groups.md)
- [casb_data_identifiers](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/casb_data_identifiers.md)

The auth scheme, listed paths, query bounds and response examples informed the read-only implementation. An official schema example is not a substitute for a live response.

## Local validation

- Contract-shaped HTTP mock tests and inherited governance tests passed (40 pytest tests). Ruff passed; Bandit found 0 Medium+ issues. The 0.1.0 wheel installed in an external virtual environment and its MCP server imported from site-packages. All five handbook gates passed over 36 tools.
- The vendored governance harness uses the same path for MCP and CLI. Query-only POST routes are explicitly allowlisted.

## Not yet verified

- No live Symantec Cloud DLP tenant/appliance or test credentials have been supplied. Authentication, privileges, response shape, pagination and real operational behavior remain unverified against a server.
- No write or undo workflow is exposed. Any write additions require live result, audit and rollback proof before release.

Cloud DLP incident responses include a `searchAfterValue`, but the official example does not prove that its presence means another page exists. The tool exposes the cursor and reports `truncated: null` / `completionKnown: false` until live behavior establishes end-of-results semantics.

## Expanded coverage review

The [operations catalog](OPERATIONS.md) lists every implemented tool, source API topic and excluded operation. New read paths have contract-shaped HTTP tests. Public API examples may differ from a real tenant; all added paths remain live-unverified.

Successful login and resource responses are read as a stream with a 16 MiB decoded-body limit. The client closes the stream and raises an explicit error as soon as the limit is exceeded, before JSON parsing. Local mock-stream regression tests verify that unread chunks are not consumed, including during login. This does not replace server-side pagination; unpaged endpoints report measured output truncation.


## MCP execution outcome consistency — 2026-12-27

The shared adapter now executes the SDK tool callable once without result
conversion, waits for the original governed value to complete audit/undo,
then uses SDK metadata conversion and projects explicit execution errors or
outcomeUnknown into isError=true. Ordinary business lists or strings are not
classified by searching their content. Legacy list/text failures have internal
carriers; JSON shapes are retained. Unknown list failures add outcomeUnknown
and the existing verify-before-retry note to their error item. Audit keeps
summary-only error/unknown metadata and does not record false failure undo.
This corrects implementation of the existing outcome contract; no authorization
switch, approval gate, audit bypass or automatic retry was introduced.

The new test_mcp_execution_outcomes.py regressions fail against this repository's
pre-fix HEAD. They cover explicit unknown without an error field, null and
nested item-error successes, raw value compatibility and real stdio sessions.
A synthetic mutation checks durable pending intent before its one execution,
final audit status and no undo on failure. Synthetic failures use this tool's
own existing exception classification; no production requests or faults are
involved. Read-only previews have no uncertain-exception handler and skip that
specific case while still testing explicit unknown result projection. These
are local protocol tests, not newly claimed live platform acceptance.

Release validation for 0.1.2: 50 passed, 2 skipped in 17.94s. Ruff, Bandit (zero Medium+)
and all five root gates passed. Fresh outside-checkout wheel installation with
site-packages imports and the resolved MCP SDK passed the outcome suite;
additional declared-return-schema regressions passed in source and installed
environments. This is local protocol evidence, not new live platform testing.
