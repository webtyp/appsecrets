# Secret Lifecycle

```mermaid
flowchart LR
    Admin["Admin UI (write-only)"] -->|Create / Update value| Rule["Create/Update Rule"]
    Rule -->|Generate 32B DEK| Encrypt["aesgcm.Encrypt(value, DEK)"]
    Rule -->|MasterKey.Wrap| Wrap["wrapped_dek"]
    Encrypt --> DB[("app_secret (ciphertext, wrapped_dek)")]
    Wrap --> DB
    Rule -->|Clear plaintext + audit secret.write| Auditor["Auditor (access)"]
    Server["Server handler / caller"] -->|ReadSecret(ctx, name)| Unwrap["MasterKey.Unwrap + aesgcm.Decrypt"]
    DB --> Unwrap
    Unwrap -->|Audit secret.read| Auditor
    Unwrap -->|Plaintext (server-only)| Server
```
