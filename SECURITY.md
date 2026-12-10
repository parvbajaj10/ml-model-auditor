# Security policy

Report vulnerabilities privately via GitHub's
[private vulnerability reporting](../../security/advisories/new). Do not open a public issue.

Especially valuable: a malicious model file that executes code but that ml-model-auditor reports
as `safe`, or input that makes the auditor itself load/execute a payload (it must only ever
disassemble). The tool must never unpickle or otherwise run the files it scans.
