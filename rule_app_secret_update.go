package appsecrets

import "webtyp.com/crud"

// Update rotates the DEK and ciphertext when a new value is provided, or preserves the existing ciphertext.
func (next *AppSecret) Update(a crud.CurrentUser, tx crud.Tx, old *AppSecret, fields []string, m *Module) (crud.RuleAnswer, error) {
	return m.AppSecretUpdateRule(a, tx, old, next, fields)
}
