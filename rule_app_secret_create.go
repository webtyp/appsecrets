package appsecrets

import "webtyp.com/crud"

// Create validates and encrypts the new secret into ciphertext + wrapped_dek.
func (p *AppSecret) Create(a crud.CurrentUser, tx crud.Tx, m *Module) (crud.RuleAnswer, error) {
	return m.AppSecretCreateRule(a, tx, p)
}
