package tests

import (
	"bytes"
	"errors"
	"testing"

	"webtyp.com/appsecrets"
	"webtyp.com/crud"
	"webtyp.com/crypto/rand"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/router/backend/mock"
	"webtyp.com/storage/mem"
	"webtyp.com/unixid"
)

type auditEvent struct {
	actor  string
	action string
	target string
	detail string
}

type fakeAuditor struct {
	events []auditEvent
}

func (a *fakeAuditor) Record(actorUserID, action, target, detail string) error {
	a.events = append(a.events, auditEvent{actor: actorUserID, action: action, target: target, detail: detail})
	return nil
}

func newTestModule(t *testing.T, db *orm.DB, tenantID string, mk appsecrets.MasterKey, aud appsecrets.Auditor) *appsecrets.Module {
	t.Helper()
	ids, err := unixid.NewUnixID()
	if err != nil {
		t.Fatalf("NewUnixID: %v", err)
	}
	mod, err := appsecrets.New(appsecrets.Deps{
		DB:        db,
		IDs:       ids,
		TenantID:  tenantID,
		MasterKey: mk,
		Auditor:   aud,
	})
	if err != nil {
		t.Fatalf("appsecrets.New: %v", err)
	}
	return mod
}

func mustMasterKey(t *testing.T) appsecrets.MasterKey {
	t.Helper()
	raw, err := rand.Bytes(32)
	if err != nil {
		t.Fatalf("rand.Bytes: %v", err)
	}
	mk, err := appsecrets.AESMasterKey(raw)
	if err != nil {
		t.Fatalf("AESMasterKey: %v", err)
	}
	return mk
}

func callSync(t *testing.T, caller router.Caller, action model.Action, args model.Encodable, into model.Decodable) error {
	t.Helper()
	var out error
	done := false
	caller.Call(
		router.Operation{Module: appsecrets.ModelName, Entity: appsecrets.AppSecretModel.Name, Action: action},
		args,
		into,
		func(err error) { out, done = err, true },
	)
	if !done {
		t.Fatal("loopback call did not complete synchronously")
	}
	return out
}

func TestAppSecrets_CreateAndReadDecryptsAndAudits(t *testing.T) {
	db := orm.New(mem.New())
	mk := mustMasterKey(t)
	aud := &fakeAuditor{}
	mod := newTestModule(t, db, "clinic-a", mk, aud)
	caller := crud.LoopbackActingAs(nil, "admin-1", mod)

	err := callSync(t, caller, model.Create, &crud.CreateArgs{
		Records: []model.Model{&appsecrets.AppSecret{Name: "transbank.apikey", Value: "tbk-live-123"}},
	}, nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	var rows appsecrets.AppSecretList
	if err := callSync(t, caller, model.Read, &crud.ReadArgs{}, &rows); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("Read len = %d, want 1", len(rows))
	}
	got := rows[0]
	if got.Value != "" || len(got.Ciphertext) != 0 || len(got.WrappedDek) != 0 {
		t.Fatalf("Read leaked secret material: value=%q ct=%d dek=%d", got.Value, len(got.Ciphertext), len(got.WrappedDek))
	}
	if got.Name != "transbank.apikey" || got.UpdatedBy != "admin-1" || got.UpdatedAt == 0 {
		t.Fatalf("Read metadata = %+v", got)
	}

	ctx := &mock.Context{}
	ctx.SetUserID("worker-1")
	plain, err := mod.ReadSecret(ctx, "transbank.apikey")
	if err != nil {
		t.Fatalf("ReadSecret: %v", err)
	}
	if plain != "tbk-live-123" {
		t.Fatalf("ReadSecret = %q, want %q", plain, "tbk-live-123")
	}
	if len(aud.events) != 2 || aud.events[0].action != appsecrets.AuditSecretWrite || aud.events[1].action != appsecrets.AuditSecretRead || aud.events[1].actor != "worker-1" {
		t.Fatalf("audit events = %+v, want write then read by worker-1", aud.events)
	}
}

func TestAppSecrets_RotateReplacesCiphertextWithFreshDEK(t *testing.T) {
	db := orm.New(mem.New())
	mk := mustMasterKey(t)
	mod := newTestModule(t, db, "clinic-a", mk, nil)
	caller := crud.LoopbackActingAs(nil, "admin-1", mod)

	if err := callSync(t, caller, model.Create, &crud.CreateArgs{
		Records: []model.Model{&appsecrets.AppSecret{Name: "smtp.pass", Value: "value-1"}},
	}, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}

	var before appsecrets.AppSecret
	if err := db.Query(&before).Where(appsecrets.AppSecret_.Name).Eq("smtp.pass").ReadOne(); err != nil {
		t.Fatalf("Query before: %v", err)
	}

	if err := callSync(t, caller, model.Update, &crud.UpdateArgs{
		IDs:    []string{before.Id},
		Record: &appsecrets.AppSecret{Id: before.Id, Name: "smtp.pass", Value: "value-2"},
		Fields: []string{appsecrets.AppSecret_.Name, appsecrets.AppSecret_.Value},
	}, nil); err != nil {
		t.Fatalf("Update: %v", err)
	}

	var after appsecrets.AppSecret
	if err := db.Query(&after).Where(appsecrets.AppSecret_.Name).Eq("smtp.pass").ReadOne(); err != nil {
		t.Fatalf("Query after: %v", err)
	}
	if bytes.Equal(before.WrappedDek, after.WrappedDek) || bytes.Equal(before.Ciphertext, after.Ciphertext) {
		t.Fatal("Update must rotate both wrapped_dek and ciphertext")
	}

	plain, err := mod.ReadSecret(nil, "smtp.pass")
	if err != nil || plain != "value-2" {
		t.Fatalf("ReadSecret after rotate = %q, %v; want value-2, nil", plain, err)
	}
}

func TestAppSecrets_WrongMasterKeyFailsToDecrypt(t *testing.T) {
	db := orm.New(mem.New())
	modA := newTestModule(t, db, "clinic-a", mustMasterKey(t), nil)
	caller := crud.LoopbackActingAs(nil, "admin-1", modA)

	if err := callSync(t, caller, model.Create, &crud.CreateArgs{
		Records: []model.Model{&appsecrets.AppSecret{Name: "sms.token", Value: "secret-abc"}},
	}, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}

	modWrong := newTestModule(t, db, "clinic-a", mustMasterKey(t), nil)
	if _, err := modWrong.ReadSecret(nil, "sms.token"); err == nil {
		t.Fatal("ReadSecret with wrong MasterKey must fail")
	}
}

func TestAppSecrets_TenantIsolation(t *testing.T) {
	db := orm.New(mem.New())
	mk := mustMasterKey(t)
	modA := newTestModule(t, db, "clinic-a", mk, nil)
	modB := newTestModule(t, db, "clinic-b", mk, nil)

	callerA := crud.LoopbackActingAs(nil, "admin-a", modA)
	callerB := crud.LoopbackActingAs(nil, "admin-b", modB)

	if err := callSync(t, callerA, model.Create, &crud.CreateArgs{
		Records: []model.Model{&appsecrets.AppSecret{Name: "webhook.key", Value: "val-a"}},
	}, nil); err != nil {
		t.Fatalf("Create A: %v", err)
	}
	if err := callSync(t, callerB, model.Create, &crud.CreateArgs{
		Records: []model.Model{&appsecrets.AppSecret{Name: "webhook.key", Value: "val-b"}},
	}, nil); err != nil {
		t.Fatalf("Create B with same name must succeed: %v", err)
	}

	gotA, err := modA.ReadSecret(nil, "webhook.key")
	if err != nil || gotA != "val-a" {
		t.Fatalf("ReadSecret A = %q, %v", gotA, err)
	}
	gotB, err := modB.ReadSecret(nil, "webhook.key")
	if err != nil || gotB != "val-b" {
		t.Fatalf("ReadSecret B = %q, %v", gotB, err)
	}
	if _, err := modB.ReadSecret(nil, "only-in-a"); !errors.Is(err, appsecrets.ErrNotFound) {
		t.Fatalf("ReadSecret missing = %v, want ErrNotFound", err)
	}
}

func TestAppSecrets_RejectsMissingMasterKey(t *testing.T) {
	_, err := appsecrets.New(appsecrets.Deps{DB: orm.New(mem.New()), TenantID: "t1"})
	if !errors.Is(err, appsecrets.ErrMasterKeyRequired) {
		t.Fatalf("New without MasterKey = %v, want ErrMasterKeyRequired", err)
	}
	if _, err := appsecrets.AESMasterKey([]byte("short")); !errors.Is(err, appsecrets.ErrInvalidMasterKey) {
		t.Fatalf("AESMasterKey short = %v, want ErrInvalidMasterKey", err)
	}
}
