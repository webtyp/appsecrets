// Package appsecrets stores client third-party credentials encrypted on the server (envelope AES-GCM) with
// write-only UI and audited server-side reads.
package appsecrets

import (
	"webtyp.com/input"
	"webtyp.com/model"
)

// AppSecretModel is a client secret stored encrypted on the server. The plaintext value is write-only: it is
// encrypted into ciphertext and wrapped_dek on Create/Update and never returned to the browser.
var AppSecretModel = model.Definition{
	Name:  "app_secret",
	Allow: model.Create | model.Read | model.Update | model.Delete,
	Rules: model.Rules{
		Create: model.AddMyBusinessRule,
		Read:   model.HaveNoBusinessRule,
		Update: model.AddMyBusinessRule,
		Delete: model.AddMyBusinessRule,
	},
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}, OmitEmpty: true},
		{Name: "tenant_id", Type: model.Text(), NotNull: true, ServerOnly: true},
		{Name: "name", Type: input.Text(), Label: "Name", NotNull: true, Item: model.ItemLabel},
		{Name: "value", Type: input.Password(), Label: "Secret value", OmitEmpty: true},
		{Name: "ciphertext", Type: model.Blob(), ServerOnly: true},
		{Name: "wrapped_dek", Type: model.Blob(), ServerOnly: true},
		{Name: "updated_at", Type: model.UnixTime(), OmitEmpty: true, ServerOnly: true, Item: model.ItemBadge},
		{Name: "updated_by", Type: model.Text(), ServerOnly: true, Item: model.ItemDescription},
	},
}

// Definition is the module declaration of appsecrets for appkit.
var Definition = model.ModuleDefinition{
	Name:     "appsecrets",
	Entities: []model.Definition{AppSecretModel},
}
