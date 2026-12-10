---
PLAN: "feat: módulo webtyp/appsecrets para secretos de clientes en servidor (S-F4 / S5)"
---

> Read AGENTS.md at the repo root before any change.
> Termina por tu cuenta: ejecuta todas las etapas en orden, corre el delivery check al final y no pauses para pedir permiso ni reportar avances intermedios. Haz commit tras cada etapa y nunca uses `git reset`, `git restore`, `git checkout -- <file>` ni `git stash` sobre tu propio trabajo.
> Prerrequisito antes de Etapa 1: crear el repo con `gonew appsecrets "Server-side encrypted client secrets module for webtyp apps" --owner webtyp` (solo `gonew`, nunca `git init` manual) y mover este plan a `webtyp/appsecrets/docs/PLAN.md`.

## Tools
```bash
go install webtyp.com/devflow/cmd/gotest@latest
go install webtyp.com/definitionc/cmd/definitionc@latest
go install webtyp.com/lang/cmd/langc@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```
Entorno: `GOPRIVATE=webtyp.com/*,github.com/veltylabs/*`, `GOFLAGS=-mod=mod`.

## APIs used (verificadas en código local)
| Símbolo | Firma exacta | Archivo |
|---|---|---|
| `aesgcm.Encrypt` | `func Encrypt(plaintext, key []byte) (ciphertext []byte, err error)` | `webtyp/crypto/aesgcm/aesgcm.go:18` |
| `aesgcm.Decrypt` | `func Decrypt(ciphertext, key []byte) (plaintext []byte, err error)` | `webtyp/crypto/aesgcm/aesgcm.go:43` |
| `rand.Bytes` | `func Bytes(n int) ([]byte, error)` | `webtyp/crypto/rand/secret.go:11` |
| `(*access.Module).Record` | `func (m *Module) Record(actorUserID, action, target, detail string) error` | `webtyp/access/audit.go:24` |

Si una firma real difiere de esta tabla, detente y repórtalo; nunca la adaptes adivinando.

## Ecosystem search
Se buscó en `~/Dev/Project/webtyp` (`ls` y `grep` por `secret|vault|key|cred|crypt|cipher`):
- `webtyp/keyring`: secretos personales/dev del usuario y `browser.Sealer` (en el dispositivo). No guarda credenciales de terceros de un cliente en la base del servidor.
- `webtyp/columncipher`: decorador de `storage.Conn` para cifrado local en dispositivo. No es un módulo de administración con UI write-only ni auditoría.
- `webtyp/crypto/aesgcm` y `webtyp/crypto/rand`: **reusar** para cifrado en sobre (DEK 32 bytes AES-GCM).
- `webtyp/access`: **reusar** vía interfaz estrecha `Auditor` (que `*access.Module` ya satisface con `Record`).
- Decisión: **nuevo repo `webtyp/appsecrets`** (`gonew appsecrets ... --owner webtyp`), módulo `crud` estándar consumible desde cualquier app `webtyp`.

## Design gate (`api-design`)
1. **Prior art:**
   - GitHub Actions [Repository Secrets](https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions): secretos de solo escritura en UI (solo muestran nombre y fecha de actualización, nunca el valor).
   - AWS KMS [Envelope Encryption](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#enveloping): una clave de datos (DEK) por secreto/tenant envuelta por una clave maestra (KEK/MasterKey) intercambiable por KMS.
   - HashiCorp Vault [KV Secrets Engine + Audit Devices](https://developer.hashicorp.com/vault/docs/audit): toda lectura en servidor queda auditada con actor y recurso.
2. **Novice-name test:**
   - Repo `webtyp/appsecrets`: dice en dos palabras qué guarda (secretos de la app/cliente en servidor).
   - `MasterKey` (`Wrap(dek []byte) ([]byte, error)`, `Unwrap(wrapped []byte) ([]byte, error)`): contrato claro para clave maestra o KMS.
   - `AESMasterKey(key []byte) (MasterKey, error)`: implementación por defecto desde secreto de despliegue (32 bytes).
   - `Auditor` (`Record(actorUserID, action, target, detail string) error`): contrato estrecho sin acoplar a `webtyp/access`.
   - `ReadSecret(ctx router.Context, name string) (string, error)`: lectura exclusiva en servidor (nunca operación RPC al navegador) que audita cada lectura.
3. **Complexity ledger:**
   ```
   Conceptos que aprende el dev       +1 (módulo appsecrets para credenciales de terceros del cliente)
   Archivos a tocar en una app        +1 (registrar appsecrets en config/app.go, backend.go y browser.go)
   Líneas en el sitio de llamada      +1 (secrets.ReadSecret(ctx, "transbank.api_key"))
   Formas de hacer lo mismo           +0 / −0 (hoy no existe mecanismo en servidor para secretos de clientes)
   ```
4. **Where it belongs:**
   - **Acoplamiento:** `appsecrets` no importa `access` ni `env`; recibe `MasterKey` y `Auditor` en `Deps` (inyectados por la app en `config/services/backend.go`).
   - **DRY:** cifrado en sobre, UI write-only y auditoría de lectura se escriben una vez para toda app `webtyp` (Transbank, SMTP, SMS, webhooks).
   - **Cero deuda:** los campos cifrados son `ServerOnly: true` y jamás viajan al navegador; no hay secretos en `.env` ni en texto plano en la BD.
5. **What does this change delete?**
   - Capacidad nueva (no existía almacén de secretos de clientes en servidor).

## Etapas

### Etapa 1 — Definición, modelo y migración (`definition.go`, `errors.go`, `migrate/`)
1. En `definition.go`, declarar `AppSecretModel` (`Name: "app_secret"`, `Allow: model.Create | model.Read | model.Update | model.Delete`, `Rules` con `AddMyBusinessRule` en Create/Update/Delete y `HaveNoBusinessRule` en Read):
   - `id` (`PK: true`, `model.Text()`, `OmitEmpty: true`)
   - `tenant_id` (`model.Text()`, `NotNull: true`, `ServerOnly: true`)
   - `name` (`input.Text()`, `Label: "Name"`, `NotNull: true`, `Item: model.ItemLabel`, único por tenant)
   - `value` (`input.Password()`, `Label: "Secret value"`, `OmitEmpty: true`, `Transient` / nunca persistido en claro ni devuelto en Read: la regla de Create/Update lo cifra en `ciphertext`+`wrapped_dek` y limpia `value = ""` antes de devolver)
   - `ciphertext` (`model.Blob()`, `ServerOnly: true`)
   - `wrapped_dek` (`model.Blob()`, `ServerOnly: true`)
   - `updated_at` (`model.UnixTime()`, `ServerOnly: true`, `Item: model.ItemBadge`)
   - `updated_by` (`model.Text()`, `ServerOnly: true`, `Item: model.ItemDescription`)
2. Correr `definitionc .` para generar `definition_gen.go`.
3. Declarar errores tipados con `fmt.Err` en `errors.go` (`ErrEmptyValue`, `ErrDuplicateName`, `ErrNotFound`, `ErrInvalidMasterKey`, `ErrMasterKeyRequired`).
4. Crear `migrate/migrate.go` con `ddl.Sync` sobre `AppSecretModel`.

### Etapa 2 — Cifrado en sobre, módulo y lectura auditada (`masterkey.go`, `module.go`, `rules.go`)
1. `masterkey.go`:
   - `type MasterKey interface { Wrap(dek []byte) ([]byte, error); Unwrap(wrapped []byte) ([]byte, error) }`
   - `func AESMasterKey(key []byte) (MasterKey, error)`: valida `len(key) == 32` (`ErrInvalidMasterKey`), usa `aesgcm.Encrypt`/`aesgcm.Decrypt`.
2. `module.go`:
   - `type Auditor interface { Record(actorUserID, action, target, detail string) error }`
   - Constantes de auditoría: `AuditSecretWrite = "secret.write"`, `AuditSecretRead = "secret.read"`, `AuditSecretDelete = "secret.delete"`.
   - `type Deps struct { DB *orm.DB; IDs model.IDGenerator; MasterKey MasterKey; Auditor Auditor }`
   - `func New(d Deps) (*Module, error)`: falla con `ErrMasterKeyRequired` si `d.MasterKey == nil`.
   - `func (m *Module) ReadSecret(ctx router.Context, name string) (string, error)`: busca por `(tenant_id, name)`, desenvuelve DEK con `MasterKey.Unwrap`, descifra con `aesgcm.Decrypt`, llama `m.auditor.Record(ctx.UserID(), AuditSecretRead, name, "")` (si `m.auditor != nil`) y devuelve el texto en claro. Nunca se expone como operación RPC.
3. `rules.go`:
   - `Create`/`Update`: exige `value != ""` (en Create), genera DEK de 32 bytes con `rand.Bytes(32)`, cifra `value` con `aesgcm.Encrypt`, envuelve DEK con `MasterKey.Wrap`, fija `updated_at = time.NowUnix()`, `updated_by = ctx.UserID()`, limpia `value = ""` y audita `AuditSecretWrite`.
   - `Read` / listado: garantiza que `value`, `ciphertext` y `wrapped_dek` nunca se devuelven al cliente (solo `id`, `name`, `updated_at`, `updated_by`).
   - `Delete`: audita `AuditSecretDelete`.

### Etapa 3 — Pantalla write-only (`ui/`) y `seed/`
1. En `ui/screens.go`: pantalla `crudview` estándar de `AppSecretModel` donde cada fila muestra `name` y `••••` con la fecha de carga (`updated_at`), y el formulario permite crear o reemplazar el valor sin mostrar nunca el valor anterior.
2. En `seed/demo.go`: demo standalone con `AESMasterKey` efímera generada con `rand.Bytes(32)` (nunca una clave fija).

### Etapa 4 — Tests (`tests/`), traducciones (`lang.json`) y documentación
1. En `tests/appsecrets_test.go` (y `docs/TESTS.md` + `docs/diagrams/SECRET_LIFECYCLE.md`):
   - `TestAppSecrets_CreateAndReadDecryptsAndAudits` (crea vía `crud.LoopbackActingAs`, verifica que la respuesta CRUD NO contiene el valor ni `ciphertext`, que `ReadSecret` devuelve el texto original y que `Auditor.Record` registró `secret.write` y `secret.read`).
   - `TestAppSecrets_RotateReplacesCiphertextWithFreshDEK` (reemplazar genera nuevo `wrapped_dek` y `ciphertext`, y `ReadSecret` devuelve el nuevo valor).
   - `TestAppSecrets_WrongMasterKeyFailsToDecrypt` (otra `MasterKey` falla al leer).
   - `TestAppSecrets_TenantIsolation` (tenant A no puede leer ni sobreescribir secretos de tenant B).
   - `TestAppSecrets_RejectsMissingMasterKey` (`New` sin `MasterKey` falla con `ErrMasterKeyRequired`).
2. Correr `langc sync .` y completar todas las traducciones en `lang.json` (0 claves faltantes, 0 avisos de reutilización).
3. Escribir `README.md` (≤150 líneas, 4 secciones obligatorias) y `docs/ARCHITECTURE.md` (4 secciones obligatorias); agregar `appsecrets` a `webtyp/devskills/skills/framework-map/SKILL.md` (fila `configuration` o `sign-in and permissions`).

## Delivery check
- `gotest` en `webtyp/appsecrets` ✅ (`vet`, `style`, `race`, `tests`, `tests index`, `sides = 0`).
- `langc sync .` en `webtyp/appsecrets` reporta 0 claves sin traducir y 0 avisos de reutilización.
- `grep -rn 'ciphertext\|wrapped_dek' ui/` → vacío (nunca expuestos en UI).

| Etapa | Qué | Estado |
|---|---|---|
| 1 | `definition.go`, `errors.go`, `definitionc`, `migrate/` | ✅ |
| 2 | `MasterKey`, `AESMasterKey`, `Module`, `ReadSecret` auditado, reglas CRUD | ✅ |
| 3 | `ui/` write-only y `seed/demo.go` | ✅ |
| 4 | Tests + diagrama, `langc sync .`, docs y `framework-map` | ✅ |
