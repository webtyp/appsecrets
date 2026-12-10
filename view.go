package appsecrets

import (
	"webtyp.com/model"
	"webtyp.com/router"
	"webtyp.com/view"
)

const titleSecrets = "Secrets"

// NewView builds the write-only CRUD presenter for client secrets.
func NewView(caller router.Caller, opts ...view.Option) view.Presenter {
	b := view.NewCallerLister(view.NewRecords().Caller(caller),
		view.Ops{Module: ModelName, Page: view.Page{First: view.All}},
		func() model.TableSlice { return &AppSecretList{} })
	allOpts := append([]view.Option{view.WithTitle(titleSecrets)}, opts...)
	return view.New(b, &AppSecret{}, allOpts...)
}
