# Raktrix Customer-Side Security Agent

The Raktrix Agent runs inside customer infrastructure to perform local repository scanning, secret redaction, and telemetry collection while keeping raw source code, database credentials, and private keys strictly local.

## Security Guarantees

- **Single-use revocable enrollment**: Onboards with a short-lived `rk_enr_...` token and receives a revocable `rk_agt_...` agent credential.
- **Signed configuration enforcement**: Verifies Ed25519 signatures on all configuration updates before applying. Unsigned or tampered configs are rejected.
- **Local sanitization**: Redacts API keys, GitHub tokens, AWS keys, PEM private keys, and DB passwords locally prior to outbound transmission.
- **Resilient spooling**: Buffers unsent sanitized batches locally during network interruptions (`pending_findings.jsonl`) and rotates local logs.
- **No remote shell / no source upload**: Rejects configurations attempting to enable `upload_source_code` or `allow_remote_shell`.
