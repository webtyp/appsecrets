package appsecrets

import "webtyp.com/crud"

// Delete audits secret deletion.
func (p *AppSecret) Delete(a crud.CurrentUser, tx crud.Tx, m *Module) (crud.RuleAnswer, error) {
	return m.AppSecretDeleteRule(a, tx, p)
}
