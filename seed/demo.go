// Package seed provides a runnable standalone demo for appsecrets.
package seed

import (
	"webtyp.com/appsecrets"
	"webtyp.com/appsecrets/migrate"
	"webtyp.com/appsecrets/ui"
	"webtyp.com/crud"
	"webtyp.com/crypto/rand"
	"webtyp.com/ddl"
	"webtyp.com/orm"
	"webtyp.com/storage/mem"
	"webtyp.com/unixid"
	"webtyp.com/view"
)

const demoTenantID = "tenant-1"

// Demo returns a runnable demo of appsecrets backed by an in-memory database and an ephemeral MasterKey.
func Demo() (view.Demo, error) {
	keyBytes, err := rand.Bytes(32)
	if err != nil {
		return view.Demo{}, err
	}
	masterKey, err := appsecrets.AESMasterKey(keyBytes)
	if err != nil {
		return view.Demo{}, err
	}
	db := orm.New(mem.New())
	ids, err := unixid.NewUnixID()
	if err != nil {
		return view.Demo{}, err
	}
	mod, err := appsecrets.New(appsecrets.Deps{
		DB:        db,
		IDs:       ids,
		TenantID:  demoTenantID,
		MasterKey: masterKey,
	})
	if err != nil {
		return view.Demo{}, err
	}
	return view.Demo{
		Label:      ui.Label,
		Timezone:   "UTC",
		Cases:      []view.DemoCase{{Name: "Admin", ActingAs: "admin-1"}},
		Modules:    []crud.Module{mod},
		Migrations: []ddl.Step{{Name: appsecrets.ModelName, Run: migrate.Migrate}},
		Screens:    ui.Screens,
	}, nil
}
