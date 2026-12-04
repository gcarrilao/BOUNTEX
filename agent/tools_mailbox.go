package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/mailbox"
	actool "github.com/Autumn-27/norma/tool"
)

// mailboxConfig is set from the environment by server.New, before the secret
// scrub (not at package init: the sealed re-exec restores the environment only
// once main runs). Zero value = no mailbox.
var mailboxConfig mailbox.Config

// SetMailboxConfig replaces the mailbox configuration (startup / tests).
func SetMailboxConfig(c mailbox.Config) { mailboxConfig = c }

// mailboxSearch is the IMAP search; tests replace it.
var mailboxSearch = func(ctx context.Context, c mailbox.Config, q mailbox.Query) ([]mailbox.Message, error) {
	return c.Search(ctx, q)
}

// taskAliasPrefix is the alias local part every address minted for this task
// starts with: "<user>+t<task>-". Mails to such an address belong to the task.
func taskAliasPrefix(taskID int64) string {
	full := mailboxConfig.TaggedAlias("t" + strconv.FormatInt(taskID, 10) + "-x")
	local, _, _ := strings.Cut(full, "@")
	return strings.TrimSuffix(local, "x")
}

// mailboxAllowed is what a task may read: mails to its own test accounts, and
// to the aliases minted for it. Never another task's accounts or the whole box.
func (t *ToolSet) mailboxAllowed(taskID int64) (search []string, allow func(string) bool, err error) {
	accounts := map[string]bool{}
	creds, err := t.ts.TaskCredentials(taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range creds {
		if a := mailbox.NormalizeAddr(c.Username); a != "" && !accounts[a] {
			accounts[a] = true
			search = append(search, a)
		}
	}
	prefix := strings.ToLower(taskAliasPrefix(taskID))
	_, domain, _ := strings.Cut(strings.ToLower(mailboxConfig.Alias), "@")
	if prefix != "" && domain != "" {
		search = append(search, prefix)
	}
	allow = func(addr string) bool {
		if accounts[addr] {
			return true
		}
		local, dom, _ := strings.Cut(addr, "@")
		return prefix != "" && dom == domain && strings.HasPrefix(local, prefix)
	}
	return search, allow, nil
}

func (t *ToolSet) mailboxTaskID() (int64, string) {
	if t.ts == nil {
		return 0, "the mailbox is only available inside a task"
	}
	if t.taskID <= 0 {
		id, err := t.ts.TaskID()
		if err != nil || id <= 0 {
			return 0, "the mailbox is only available inside a task"
		}
		t.taskID = id
	}
	if !mailboxConfig.Enabled() {
		return 0, "the operator mailbox is not configured; ask the operator for the mail (ask_operator)"
	}
	return t.taskID, ""
}

// mailboxAddress mints the email address to register a test account with, so
// its verification mail can be read back with mailbox_read.
func (t *ToolSet) mailboxAddress() actool.CoreTool {
	return readTool("mailbox_address",
		"Get the email address to sign up a test account with (e.g. role attacker / victim / admin). Mail sent to it (verification links, OTP codes, invitations, password resets) can be read with mailbox_read. After registering, record the account with save_task_credential using this exact address. If the site rejects '+' in emails, use plain_alias instead (record it the same way).",
		obj(map[string]any{"role": str("role or short tag, e.g. attacker, victim, admin2")}, "role"),
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, problem := t.mailboxTaskID()
			if problem != "" {
				return actool.Errorf(problem), nil
			}
			var in struct {
				Role string `json:"role"`
			}
			_ = json.Unmarshal(raw, &in)
			role := strings.TrimSpace(in.Role)
			if role == "" {
				role = "user"
			}
			return jsonResult(map[string]any{
				"email":       mailboxConfig.TaggedAlias("t" + strconv.FormatInt(taskID, 10) + "-" + role),
				"plain_alias": mailboxConfig.TaggedAlias(""),
			})
		})
}

// mailboxRead returns the recent mails sent to this task's test accounts,
// waiting up to wait_seconds for one to arrive.
func (t *ToolSet) mailboxRead() actool.CoreTool {
	return readTool("mailbox_read",
		"Read the mails sent to this task's test accounts (sign-up verification, OTP / 2FA codes, magic links, invitations, password resets). Returns the newest mails with candidate codes and links extracted; you decide which one the page needs. Call it right after triggering the mail, with wait_seconds so it waits for the mail to arrive. Only addresses of this task's accounts (list_task_credentials) or minted by mailbox_address are readable.",
		obj(map[string]any{
			"to":            str("only mails to this address (default: all of this task's accounts)"),
			"since_minutes": intp("how far back to look, default 30"),
			"match":         str("only mails whose subject or sender contains this text"),
			"wait_seconds":  intp("wait up to this long (max 120) for a matching mail, default 0"),
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, problem := t.mailboxTaskID()
			if problem != "" {
				return actool.Errorf(problem), nil
			}
			var in struct {
				To      string `json:"to"`
				Since   int    `json:"since_minutes"`
				Match   string `json:"match"`
				WaitSec int    `json:"wait_seconds"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			search, allow, err := t.mailboxAllowed(taskID)
			if err != nil {
				return actool.Errorf("mailbox: " + err.Error()), nil
			}
			if to := mailbox.NormalizeAddr(in.To); to != "" {
				if !allow(to) {
					return actool.Errorf(to + " is not one of this task's accounts: record it with save_task_credential first, or use an address from mailbox_address"), nil
				}
				search, allow = []string{to}, func(a string) bool { return a == to }
			}
			if len(search) == 0 {
				return actool.Errorf("this task has no email test accounts yet: get one with mailbox_address"), nil
			}
			if in.Since <= 0 {
				in.Since = 30
			}
			in.WaitSec = min(max(in.WaitSec, 0), 120)
			q := mailbox.Query{Search: search, Allow: allow, Match: in.Match,
				Since: time.Now().Add(-time.Duration(in.Since) * time.Minute)}
			deadline := time.Now().Add(time.Duration(in.WaitSec) * time.Second)
			for {
				msgs, err := mailboxSearch(ctx, mailboxConfig, q)
				if err != nil {
					return actool.Errorf("mailbox: " + err.Error()), nil
				}
				if len(msgs) > 0 || !time.Now().Before(deadline) {
					return jsonResult(map[string]any{"mails": msgs, "count": len(msgs)})
				}
				select {
				case <-ctx.Done():
					return actool.Errorf("mailbox: " + ctx.Err().Error()), nil
				case <-time.After(5 * time.Second):
				}
			}
		})
}
