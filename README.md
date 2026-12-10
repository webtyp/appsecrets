# appsecrets
<img src="docs/img/badges.svg">

Server-side encrypted client secrets module for `webtyp` applications.

## Purpose

Stores third-party credentials (payment keys, SMTP passwords, SMS tokens, webhook secrets) per tenant using envelope encryption (AES-256-GCM DEK per secret wrapped by a `MasterKey`), with a write-only admin UI and audited server-side reads (`ReadSecret`). Plaintext values and encrypted material never return to the browser.

## Integration

```go
mk, err := appsecrets.AESMasterKey(masterKeyBytes) // 32 bytes from deployment secrets
mod, err := appsecrets.New(appsecrets.Deps{
    DB:        d.DB,
    IDs:       d.IDs,
    TenantID:  d.TenantID,
    MasterKey: mk,
    Auditor:   accessMod,
})
```

- **Migrations:** `migrate.Migrate(conn, compiler)`
- **Screens:** `ui.Screens(d)`
- **Demo:** `seed.Demo()`
- **Server-side read:** `val, err := mod.ReadSecret(ctx, "transbank.apikey")` (never exposed via RPC)

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Secret Lifecycle](docs/diagrams/SECRET_LIFECYCLE.md)
- [Tests](docs/TESTS.md)
