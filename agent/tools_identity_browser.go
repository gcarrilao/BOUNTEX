package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// browserBridge is the narrow slice of the shared browser the identity bridge
// tools need: read/write the live session's cookies for a host (as a Cookie
// header string). *server.sharedBrowser satisfies it; nil when the browser is
// off. This bridges P1a: the browser is a scratchpad you log a role into, and
// the identity is the per-role cookie store you harvest into / seed from.
type browserBridge interface {
	GetCookies(ctx context.Context, host string) (string, error)
	SetCookies(ctx context.Context, host, cookie string) error
}

// SetBrowser wires the shared-browser cookie bridge used by browser_harvest /
// browser_seed.
func (t *ToolSet) SetBrowser(b browserBridge) { t.browser = b }

// identityInputFrom round-trips an identity back into an upsert input, so a
// partial update (e.g. refreshing only the cookie) preserves bearer, headers,
// principal, auth_check and the credential link.
func identityInputFrom(id db.Identity) db.IdentityInput {
	return db.IdentityInput{
		Name:          id.Name,
		Host:          id.Host,
		Parts:         id.Parts,
		PrincipalKind: id.PrincipalKind,
		PrincipalKey:  id.PrincipalKey,
		AuthCheck:     id.AuthCheck,
		CredentialID:  id.CredentialID,
		Source:        id.Source,
		Note:          id.Note,
	}
}

// browserHarvest pulls the current browser session's cookies for an identity's
// host into that identity's sealed parts — call it after logging in as the role
// in the browser.
func (t *ToolSet) browserHarvest() actool.CoreTool {
	return t.writeExpTool("browser_harvest", "Harvest the current browser session's cookies for an identity's host into that identity's stored session (use after you have logged in as the role in the browser).", obj(map[string]any{"as": str("identity handle to harvest the logged-in session into")}, "as"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As string `json:"as"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.browser == nil {
				return actool.Errorf("browser_harvest needs the shared browser, which is off for this task"), nil
			}
			ident, err := t.ts.Identity(t.taskID, in.As)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cookie, err := t.browser.GetCookies(ctx, ident.Host)
			if err != nil {
				return actool.Errorf("read browser cookies: " + err.Error()), nil
			}
			if cookie == "" {
				return actool.Errorf("no cookies for " + ident.Host + " in the current browser session; log in as this role first"), nil
			}
			ident.Parts.Cookie = cookie
			updated, err := t.ts.UpsertIdentity(t.taskID, identityInputFrom(ident))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(maskIdentity(updated))
		})
}

// browserSeed injects an identity's stored cookies into the current browser
// session, resuming a role's session without re-login.
func (t *ToolSet) browserSeed() actool.CoreTool {
	return t.writeExpTool("browser_seed", "Inject an identity's stored cookies into the current browser session (resume a role's session without re-login).", obj(map[string]any{"as": str("identity handle whose cookies to load into the browser")}, "as"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As string `json:"as"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.browser == nil {
				return actool.Errorf("browser_seed needs the shared browser, which is off for this task"), nil
			}
			ident, err := t.ts.Identity(t.taskID, in.As)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if ident.Parts.Cookie == "" {
				return actool.Errorf("identity " + in.As + " has no stored cookies to seed"), nil
			}
			if err := t.browser.SetCookies(ctx, ident.Host, ident.Parts.Cookie); err != nil {
				return actool.Errorf("set browser cookies: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"seeded": in.As, "host": ident.Host})
		})
}
