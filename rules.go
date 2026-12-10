package appsecrets

import (
	"webtyp.com/crud"
	"webtyp.com/crypto/aesgcm"
	"webtyp.com/crypto/rand"
	"webtyp.com/model"
	wtime "webtyp.com/time"
)

const dekBytes = 32

// AppSecretCreateRule encrypts the plaintext value into ciphertext + wrapped_dek and clears value.
func (m *Module) AppSecretCreateRule(u crud.CurrentUser, tx crud.Tx, row *AppSecret) (crud.RuleAnswer, error) {
	if row.Value == "" {
		return crud.RuleAnswer{}, ErrEmptyValue
	}
	if err := m.ensureUniqueName(tx, row.Name, ""); err != nil {
		return crud.RuleAnswer{}, err
	}
	if err := m.sealInto(row, row.Value, u.UserID); err != nil {
		return crud.RuleAnswer{}, err
	}
	row.TenantId = m.tenantID
	row.Value = ""
	m.audit(u.UserID, AuditSecretWrite, row.Name, "")
	return crud.ApplyAndPublish(), nil
}

// AppSecretUpdateRule rotates the DEK and ciphertext when a new value is provided, or preserves the existing ciphertext.
func (m *Module) AppSecretUpdateRule(u crud.CurrentUser, tx crud.Tx, old, next *AppSecret, fields []string) (crud.RuleAnswer, error) {
	if next.Name != old.Name {
		if err := m.ensureUniqueName(tx, next.Name, old.Id); err != nil {
			return crud.RuleAnswer{}, err
		}
	}
	next.TenantId = old.TenantId
	if next.Value != "" {
		if err := m.sealInto(next, next.Value, u.UserID); err != nil {
			return crud.RuleAnswer{}, err
		}
		next.Value = ""
		if err := tx.UpdateFields(next, old.Id, []string{
			AppSecret_.Ciphertext,
			AppSecret_.WrappedDek,
			AppSecret_.UpdatedAt,
			AppSecret_.UpdatedBy,
		}); err != nil {
			return crud.RuleAnswer{}, err
		}
		m.audit(u.UserID, AuditSecretWrite, next.Name, "")
	} else {
		next.Ciphertext = old.Ciphertext
		next.WrappedDek = old.WrappedDek
		next.UpdatedAt = old.UpdatedAt
		next.UpdatedBy = old.UpdatedBy
	}
	return crud.ApplyAndPublish(), nil
}

// AppSecretDeleteRule audits secret deletion.
func (m *Module) AppSecretDeleteRule(u crud.CurrentUser, tx crud.Tx, row *AppSecret) (crud.RuleAnswer, error) {
	m.audit(u.UserID, AuditSecretDelete, row.Name, "")
	return crud.ApplyAndPublish(), nil
}

func (m *Module) sealInto(row *AppSecret, plaintext, actorUserID string) error {
	dek, err := rand.Bytes(dekBytes)
	if err != nil {
		return err
	}
	ct, err := aesgcm.Encrypt([]byte(plaintext), dek)
	if err != nil {
		return err
	}
	wrapped, err := m.masterKey.Wrap(dek)
	if err != nil {
		return err
	}
	row.Ciphertext = ct
	row.WrappedDek = wrapped
	row.UpdatedAt = wtime.NowUnix()
	row.UpdatedBy = actorUserID
	return nil
}

func (m *Module) ensureUniqueName(tx crud.Tx, name, excludeID string) error {
	var dup error
	err := tx.ReadAll(func() model.Model { return &AppSecret{} }, crud.Query{}, func(row model.Model) {
		s := row.(*AppSecret)
		if s.TenantId == m.tenantID && s.Name == name && s.Id != excludeID {
			dup = ErrDuplicateName
		}
	})
	if err != nil {
		return err
	}
	return dup
}
