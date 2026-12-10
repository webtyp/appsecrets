// Package ui provides the browser screens for managing server-side client secrets.
package ui

import (
	"webtyp.com/appsecrets"
	"webtyp.com/lang"
	"webtyp.com/model"
	"webtyp.com/view"
)

const (
	// ID is the module identifier for navigation and RBAC.
	ID = "appsecrets"
	// SecretsID is the screen identifier for the client secrets list and form.
	SecretsID = ID + ".secrets"
	// Label is the navigation menu label.
	Label = "Secrets"
)

const descSecrets lang.Text = "Third-party credentials encrypted on the server. Values are write-only: enter a new value to create or replace a secret; stored values are never shown again."

// Screens returns the browser screens for appsecrets.
func Screens(d view.BrowserDeps) []view.Screen {
	return []view.Screen{{
		ID:         SecretsID,
		Label:      Label,
		Permission: model.ResourceOf(&appsecrets.AppSecretModel),
		Presenter:  appsecrets.NewView(d.Caller, view.WithDescription(descSecrets)),
	}}
}
