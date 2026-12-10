// Package migrate creates and synchronizes the appsecrets database table.
package migrate

import (
	"webtyp.com/appsecrets"
	"webtyp.com/ddl"
)

// Migrate creates or updates the app_secret table.
func Migrate(conn ddl.Execer, compiler ddl.Compiler) error {
	return ddl.New(conn, compiler).Sync(&appsecrets.AppSecret{})
}
