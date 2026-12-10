package appsecrets

import (
	"webtyp.com/fmt"
	"webtyp.com/model"
)

const (
	ErrEmptyValue    model.Invalid  = "secret value is required"
	ErrDuplicateName model.Conflict = "a secret with this name already exists"
	ErrNotFound      model.NotFound = "secret not found"
)

var (
	ErrInvalidMasterKey  = fmt.Err("appsecrets: master key must be 32 bytes")
	ErrMasterKeyRequired = fmt.Err("appsecrets: MasterKey is required")
)
