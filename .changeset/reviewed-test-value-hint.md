---
"@vaultcompass/vault-guard": patch
"@vaultcompass/vault-guard-core": patch
"@vaultcompass/vault-guard-mcp": patch
"@vaultcompass/vault-guard-telemetry": patch
---

The text report says how to record a reviewed test value (issue 314). When a provider-format finding such as `gcp-api-key` blocks in a test path, one line under the findings says to first confirm the value is not a live key (and to rotate, not record, one that ever was), then names the command (`vault-guard baseline <file> --write --include-critical`) and the file it writes (`.vault-guard.baseline.json`), which a pull-request run reads from the base ref only. Severities, exit codes, JSON and SARIF are unchanged.
