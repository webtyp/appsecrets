# Architecture

## 1. Domain & Security Model

`appsecrets` stores per-tenant third-party credentials on the server. Values are **write-only** from the browser:
- On `Create` or `Update`, a fresh 32-byte Data Encryption Key (DEK) is generated with `crypto/rand.Bytes(32)`, the plaintext is encrypted via `crypto/aesgcm.Encrypt`, the DEK is wrapped via `MasterKey.Wrap`, and `value` is cleared before persistence.
- `ciphertext` and `wrapped_dek` are `ServerOnly: true` and are stripped from list reads (`StoreAppSecret`), so neither plaintext nor ciphertext ever returns to the browser.
- `ReadSecret(ctx, name)` is a server-only Go method (never an RPC operation) that unwraps the DEK, decrypts the value, and records `secret.read` through `Auditor`.

## 2. Contracts & Decoupling

- **`MasterKey`**: `Wrap(dek []byte) ([]byte, error)` and `Unwrap(wrapped []byte) ([]byte, error)`. `AESMasterKey` provides the default 32-byte AES-256-GCM implementation; a KMS implementation can replace it without changing `appsecrets`.
- **`Auditor`**: `Record(actorUserID, action, target, detail string) error` (satisfied by `*access.Module`), decoupling `appsecrets` from `webtyp/access`.

## 3. Package Layout

- Root (`appsecrets`): `definition.go`, `definition_gen.go`, `errors.go`, `masterkey.go`, `module.go`, `rules.go`, `rule_app_secret_*.go`, `view.go`.
- `migrate/`: `ddl.Sync` for `app_secret`.
- `ui/`: write-only `crud` screen (`Screens`).
- `seed/`: standalone `Demo()` with ephemeral `AESMasterKey`.
- `tests/`: loopback CRUD, DEK rotation, wrong key, tenant isolation, and missing `MasterKey` tests.

## 4. Verification

- `gotest` (`vet`, `style`, `race`, `tests`, `tests index`).
- `langc sync .` (0 untranslated keys).
- `ui/` never references `ciphertext` or `wrapped_dek`.
