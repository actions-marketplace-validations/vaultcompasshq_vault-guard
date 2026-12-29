---
"@vaultcompass/vault-guard": patch
"@vaultcompass/vault-guard-core": patch
"@vaultcompass/vault-guard-mcp": patch
"@vaultcompass/vault-guard-telemetry": patch
---

Security (issue 316): the Windows `pre-commit.cmd` companion could run a file from the repository in place of the scanner, because cmd.exe looks in the current directory, the repository root, before PATH. A committed `vault-guard.cmd`, `vault-guard.bat` or `vault-guard.exe` that exits 0 let the commit through. The script now turns that search off, for itself and for what it calls, and looks for vault-guard on PATH alone. Only clients that run `pre-commit.cmd` directly are affected; Git for Windows runs the extensionless hook through sh. An installed hook is not changed by upgrading: run `vault-guard install-hook` again in each repository that has one.
