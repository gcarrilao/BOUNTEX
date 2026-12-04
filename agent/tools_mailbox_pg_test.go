package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mailbox"
	actool "github.com/Autumn-27/norma/tool"
)

// mailbox_read only ever reads mail sent to the calling task's accounts or
// to the aliases minted for it; another task's account is refused, and the
// IMAP search terms never include it.
func TestMailboxToolsIsolationPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	var tasks []*db.Task
	for _, name := range []string{"mailbox-a", "mailbox-b"} {
		task, err := d.CreateTaskWithOptions(name, name+".example.com", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		tasks = append(tasks, task)
	}
	a, b := tasks[0], tasks[1]
	if _, err := d.UpsertTaskCredential(a.ID, db.TaskCredentialInput{Domain: "a.example.com", Username: "Me+Shop@wearehackerone.com", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(b.ID, db.TaskCredentialInput{Domain: "b.example.com", Username: "me+other@wearehackerone.com", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	old := mailboxConfig
	t.Cleanup(func() { mailboxConfig = old })
	SetMailboxConfig(mailbox.Config{User: "me@gmail.com", Password: "pw", Alias: "me@wearehackerone.com"})

	var gotQ mailbox.Query
	oldSearch := mailboxSearch
	t.Cleanup(func() { mailboxSearch = oldSearch })
	mailboxSearch = func(_ context.Context, _ mailbox.Config, q mailbox.Query) ([]mailbox.Message, error) {
		gotQ = q
		return []mailbox.Message{{Subject: "code", Codes: []string{"123456"}}}, nil
	}

	tsx := NewToolSet(d.Exploration(a.ExplorationID), "worker-1")
	tsx.SetTaskID(a.ID)
	call := func(tool actool.CoreTool, in map[string]any) (string, bool) {
		raw, _ := json.Marshal(in)
		res, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	out, isErr := call(tsx.mailboxAddress(), map[string]any{"role": "Victim"})
	want := fmt.Sprintf("me+t%d-victim@wearehackerone.com", a.ID)
	if isErr || !strings.Contains(out, want) {
		t.Fatalf("mailbox_address: %s", out)
	}

	out, isErr = call(tsx.mailboxRead(), map[string]any{})
	if isErr || !strings.Contains(out, "123456") {
		t.Fatalf("mailbox_read: %s", out)
	}
	for _, term := range gotQ.Search {
		if strings.Contains(term, "other") {
			t.Fatalf("search includes another task's account: %v", gotQ.Search)
		}
	}
	for addr, ok := range map[string]bool{
		"me+shop@wearehackerone.com": true,
		want:                         true,
		fmt.Sprintf("me+t%d-x@wearehackerone.com", b.ID): false,
		"me+other@wearehackerone.com":                    false,
		"me@wearehackerone.com":                          false,
		fmt.Sprintf("me+t%d-victim@evil.example", a.ID):  false,
	} {
		if gotQ.Allow(addr) != ok {
			t.Errorf("allow(%s) = %v, want %v", addr, !ok, ok)
		}
	}
	if out, isErr = call(tsx.mailboxRead(), map[string]any{"to": "me+other@wearehackerone.com"}); !isErr {
		t.Fatalf("read of another task's account allowed: %s", out)
	}
}
