package appsecrets

import (
	"webtyp.com/crud"
	"webtyp.com/crypto/aesgcm"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
)

const (
	AuditSecretWrite  = "secret.write"
	AuditSecretRead   = "secret.read"
	AuditSecretDelete = "secret.delete"
)

// Auditor records server-side secret access and mutations (satisfied by *access.Module).
type Auditor interface {
	Record(actorUserID, action, target, detail string) error
}

// Deps are the dependencies needed to build the appsecrets module.
type Deps struct {
	DB        *orm.DB
	IDs       model.IDGenerator
	TenantID  string
	MasterKey MasterKey
	Auditor   Auditor
}

// Module manages client secrets encrypted on the server.
type Module struct {
	db        *orm.DB
	ids       model.IDGenerator
	tenantID  string
	masterKey MasterKey
	auditor   Auditor
}

// New constructs the appsecrets module. MasterKey is required.
func New(d Deps) (*Module, error) {
	if d.MasterKey == nil {
		return nil, ErrMasterKeyRequired
	}
	return &Module{
		db:        d.DB,
		ids:       d.IDs,
		tenantID:  d.TenantID,
		masterKey: d.MasterKey,
		auditor:   d.Auditor,
	}, nil
}

// StoreAppSecret returns the ORM-backed crud.Store for AppSecret, stripping secret material on list reads.
func (m *Module) StoreAppSecret() crud.Store {
	return secretStore{Store: orm.TenantStore(m.db, m.tenantID, m.ids)}
}

type secretStore struct {
	crud.Store
}

func (s secretStore) ReadAll(newRow func() model.Model, q crud.Query, onRow func(model.Model)) error {
	return s.Store.ReadAll(newRow, q, func(row model.Model) {
		if sec, ok := row.(*AppSecret); ok {
			sec.Value = ""
			sec.Ciphertext = nil
			sec.WrappedDek = nil
		}
		onRow(row)
	})
}

// ReadSecret decrypts and returns the secret named name for this tenant, auditing the read.
// Never exposed as an RPC operation to the browser.
func (m *Module) ReadSecret(ctx router.Context, name string) (string, error) {
	var row AppSecret
	err := m.db.Query(&row).
		Where(AppSecret_.TenantId).Eq(m.tenantID).
		Where(AppSecret_.Name).Eq(name).
		ReadOne()
	if err != nil {
		return "", ErrNotFound
	}
	dek, err := m.masterKey.Unwrap(row.WrappedDek)
	if err != nil {
		return "", err
	}
	plain, err := aesgcm.Decrypt(row.Ciphertext, dek)
	if err != nil {
		return "", err
	}
	actor := ""
	if ctx != nil {
		actor = ctx.UserID()
	}
	m.audit(actor, AuditSecretRead, name, "")
	return string(plain), nil
}

func (m *Module) audit(actorUserID, action, target, detail string) {
	if m.auditor != nil {
		_ = m.auditor.Record(actorUserID, action, target, detail)
	}
}
