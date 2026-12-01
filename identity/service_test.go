package identity

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeStore struct {
	ident    db.Identity
	setName  string
	setLive  bool
	setCalls int
}

func (f *fakeStore) Identity(taskID int64, name string) (db.Identity, error) {
	return f.ident, nil
}

func (f *fakeStore) SetIdentityLive(taskID int64, name string, live bool) error {
	f.setName, f.setLive, f.setCalls = name, live, f.setCalls+1
	return nil
}

type fakeSender struct {
	resp Response
	last Request
}

func (f *fakeSender) SendAs(_ context.Context, _ db.Identity, req Request) (Response, error) {
	f.last = req
	return f.resp, nil
}

func TestServiceCheck(t *testing.T) {
	// auth_check present, response matches → live=true recorded.
	store := &fakeStore{ident: db.Identity{
		Name:      "owner",
		AuthCheck: &db.AuthCheck{URL: "https://api.example.com/me", Status: 200},
		Live:      false,
	}}
	sender := &fakeSender{resp: Response{Status: 200, Body: "ok"}}
	svc := &Service{Store: store, Sender: sender}

	live, err := svc.Check(context.Background(), 1, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if !live || !store.setLive || store.setCalls != 1 {
		t.Fatalf("expected live recorded true once; live=%v setLive=%v calls=%d", live, store.setLive, store.setCalls)
	}
	if sender.last.Method != "GET" || sender.last.URL != "https://api.example.com/me" {
		t.Errorf("check should GET the auth_check URL, got %s %s", sender.last.Method, sender.last.URL)
	}

	// Response no longer matches → live=false recorded.
	sender.resp = Response{Status: 302}
	live, err = svc.Check(context.Background(), 1, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if live || store.setLive {
		t.Errorf("expected live=false on 302, got live=%v setLive=%v", live, store.setLive)
	}

	// No auth_check → left as-is, no SetIdentityLive call.
	store2 := &fakeStore{ident: db.Identity{Name: "anon", Live: true}}
	svc2 := &Service{Store: store2, Sender: &fakeSender{}}
	live, err = svc2.Check(context.Background(), 1, "anon")
	if err != nil {
		t.Fatal(err)
	}
	if !live || store2.setCalls != 0 {
		t.Errorf("no auth_check: want live kept, no set; got live=%v calls=%d", live, store2.setCalls)
	}
}
