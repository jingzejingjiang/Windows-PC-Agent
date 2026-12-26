# Security and deployment

This service can run programs and interact with a desktop under the signed-in OS account. Give access only to trusted clients. Treat any enabled shell, GUI, browser or external MCP capability as privileged. The path filter and command denylist do not provide an OS sandbox.

- Keep the dashboard and MCP listener on loopback. Use a dedicated, unprivileged user or a disposable VM for sensitive workflows. Never forward the dashboard.
- Use separate, randomly generated MCP and dashboard tokens. Prefer the Authorization header. Legacy query and path credentials can appear in logs, history and proxies. Rotate any exposed credential. Never send a token in a bug report.
- Start with one project directory and explicit read-only tools. Review the effect of approvals, external server configuration and scheduled tasks before enabling them. A batch requires permission for both the batch and the underlying item.
- Keep the installation directory private. Anyone able to change local scripts, helper binaries, startup files or configuration can alter what runs under this account. Keep local secrets, job logs, screenshots, clipboard history and undo data out of source control.
- On Windows, use `.\new-token.ps1 -Force` for MCP credentials and `.\new-token.ps1 -Admin -Force` for dashboard credentials. Stop the agent, rotate the affected token, update your client, then start again. On a shared machine, validate file permissions before use.
- Do not enable a public tunnel for untrusted clients. A healthy tunnel alone does not establish that the agent is responsive or that authentication works. Check the local endpoint, authenticated tool discovery and the intended remote route separately.

## Reporting

Use GitHub private vulnerability reporting if available. Otherwise open an issue requesting a private contact channel without including sensitive details. Share only redacted diagnostics and synthetic examples. Do not include live addresses, credentials or customer data.
