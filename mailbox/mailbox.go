// Package mailbox reads verification mails (sign-up confirmations, OTP codes,
// password resets, invitations) for the agents' test accounts over IMAP.
//
// One operator mailbox receives every test account's mail: HackerOne aliases
// (<user>[+tag]@wearehackerone.com) forward to the hunter's own inbox. The
// caller says which recipient addresses it may read (a task's own accounts),
// and only mails sent to one of them come back. The code fetches, decodes and
// extracts candidate codes and links; the agent decides which one to use.
package mailbox

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	// Registers the non-UTF-8 charsets (ISO-8859-1, Windows-1252...).
	_ "github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/mail"
)

// Config is the operator mailbox. Alias is the address test accounts are
// registered with ("user@wearehackerone.com"); its local part takes +tags.
type Config struct {
	Addr     string // host:port, implicit TLS
	User     string
	Password string
	Alias    string
	Folder   string
}

// ConfigFromEnv reads ARTEX_MAILBOX_*: USER and PASSWORD (an app password)
// are required, IMAP defaults to imap.gmail.com:993, ALIAS to USER.
func ConfigFromEnv() Config {
	c := Config{
		Addr:     strings.TrimSpace(os.Getenv("ARTEX_MAILBOX_IMAP")),
		User:     strings.TrimSpace(os.Getenv("ARTEX_MAILBOX_USER")),
		Password: strings.ReplaceAll(strings.TrimSpace(os.Getenv("ARTEX_MAILBOX_PASSWORD")), " ", ""),
		Alias:    strings.TrimSpace(os.Getenv("ARTEX_MAILBOX_ALIAS")),
		Folder:   strings.TrimSpace(os.Getenv("ARTEX_MAILBOX_FOLDER")),
	}
	if c.Addr == "" {
		c.Addr = "imap.gmail.com:993"
	}
	if c.Alias == "" {
		c.Alias = c.User
	}
	if c.Folder == "" {
		c.Folder = "INBOX"
	}
	return c
}

// Enabled reports whether the mailbox can be read.
func (c Config) Enabled() bool { return c.User != "" && c.Password != "" }

// Message is one mail, decoded, with what the agent usually needs from it.
type Message struct {
	Date    time.Time `json:"date"`
	From    string    `json:"from"`
	To      []string  `json:"to"`
	Subject string    `json:"subject"`
	Codes   []string  `json:"codes,omitempty"`
	Links   []string  `json:"links,omitempty"`
	Text    string    `json:"text"`
}

// Query selects mails received at or after Since whose recipients include an
// address Allow accepts. Search is what the server-side IMAP TO search looks
// for (substrings: full addresses, or an alias prefix such as "u+t12-");
// Allow is the exact check on the decoded recipients. Match optionally keeps
// mails whose subject or sender contains it.
type Query struct {
	Search []string
	Allow  func(addr string) bool
	Since  time.Time
	Match  string
	Limit  int
}

const maxText = 4000

// Search returns the matching mails, newest first.
func (c Config) Search(ctx context.Context, q Query) ([]Message, error) {
	if !c.Enabled() {
		return nil, errors.New("mailbox not configured (ARTEX_MAILBOX_USER / ARTEX_MAILBOX_PASSWORD)")
	}
	if len(q.Search) == 0 || q.Allow == nil {
		return nil, errors.New("no recipient address to read")
	}
	if q.Limit <= 0 || q.Limit > 20 {
		q.Limit = 5
	}
	cl, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer cl.Logout()
	if _, err := cl.Select(c.Folder, true); err != nil {
		return nil, fmt.Errorf("select %s: %w", c.Folder, err)
	}
	// IMAP SINCE has day granularity: search a day back, filter exactly below.
	crit := imap.NewSearchCriteria()
	crit.Since = q.Since.Add(-24 * time.Hour)
	var uids []uint32
	seen := map[uint32]bool{}
	for _, term := range q.Search {
		crit.Header = map[string][]string{"To": {term}}
		ids, err := cl.UidSearch(crit)
		if err != nil {
			return nil, fmt.Errorf("search: %w", err)
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				uids = append(uids, id)
			}
		}
	}
	if len(uids) == 0 {
		return nil, nil
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] > uids[j] })
	if len(uids) > 50 {
		uids = uids[:50]
	}
	set := new(imap.SeqSet)
	set.AddNum(uids...)
	section := &imap.BodySectionName{Peek: true}
	ch := make(chan *imap.Message, len(uids))
	done := make(chan error, 1)
	go func() { done <- cl.UidFetch(set, []imap.FetchItem{imap.FetchInternalDate, section.FetchItem()}, ch) }()
	var out []Message
	for m := range ch {
		if m.InternalDate.Before(q.Since) {
			continue
		}
		body := m.GetBody(section)
		if body == nil {
			continue
		}
		msg, err := Parse(body)
		if err != nil {
			continue
		}
		if msg.Date.IsZero() {
			msg.Date = m.InternalDate
		}
		if !sentToAny(msg.To, q.Allow) {
			continue // the IMAP TO search is a substring match
		}
		if q.Match != "" {
			needle := strings.ToLower(q.Match)
			if !strings.Contains(strings.ToLower(msg.Subject), needle) && !strings.Contains(strings.ToLower(msg.From), needle) {
				continue
			}
		}
		out = append(out, msg)
	}
	if err := <-done; err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date.After(out[j].Date) })
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func (c Config) dial(ctx context.Context) (*client.Client, error) {
	host, _, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return nil, fmt.Errorf("mailbox address %q: %w", c.Addr, err)
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", c.Addr, &tls.Config{ServerName: host})
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", c.Addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	}
	cl, err := client.New(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := cl.Login(c.User, c.Password); err != nil {
		cl.Logout()
		return nil, fmt.Errorf("login: %w", err)
	}
	return cl, nil
}

// NormalizeAddr lowercases an address and strips a display name.
func NormalizeAddr(a string) string {
	a = strings.TrimSpace(a)
	if i := strings.LastIndex(a, "<"); i >= 0 {
		a = strings.TrimSuffix(a[i+1:], ">")
	}
	a = strings.ToLower(strings.TrimSpace(a))
	if !strings.Contains(a, "@") {
		return ""
	}
	return a
}

func sentToAny(to []string, allow func(string) bool) bool {
	for _, a := range to {
		if a = NormalizeAddr(a); a != "" && allow(a) {
			return true
		}
	}
	return false
}

// TaggedAlias is the alias with a +tag on its local part
// ("u@x.com", "t12-victim" -> "u+t12-victim@x.com").
func (c Config) TaggedAlias(tag string) string {
	local, domain, ok := strings.Cut(c.Alias, "@")
	if !ok {
		return ""
	}
	if i := strings.Index(local, "+"); i >= 0 {
		local = local[:i]
	}
	tag = strings.Trim(tagJunk.ReplaceAllString(strings.ToLower(tag), "-"), "-")
	if tag == "" {
		return local + "@" + domain
	}
	return local + "+" + tag + "@" + domain
}

var tagJunk = regexp.MustCompile(`[^a-z0-9-]+`)

// Parse decodes one RFC 822 message: headers, the text (plain preferred,
// else HTML stripped), and the candidate codes and links in it.
func Parse(r io.Reader) (Message, error) {
	mr, err := mail.CreateReader(r)
	if err != nil {
		return Message{}, err
	}
	var m Message
	h := mr.Header
	m.Date, _ = h.Date()
	m.Subject, _ = h.Subject()
	if from, err := h.AddressList("From"); err == nil && len(from) > 0 {
		m.From = from[0].String()
	}
	for _, k := range []string{"To", "Cc", "Delivered-To", "X-Original-To"} {
		if list, err := h.AddressList(k); err == nil {
			for _, a := range list {
				m.To = append(m.To, a.Address)
			}
		}
	}
	var plain, htmlBody string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			if plain == "" && htmlBody == "" {
				return m, err
			}
			break
		}
		ih, ok := p.Header.(*mail.InlineHeader)
		if !ok {
			continue
		}
		ct, _, _ := ih.ContentType()
		b, _ := io.ReadAll(io.LimitReader(p.Body, 1<<20))
		switch {
		case ct == "text/plain" && plain == "":
			plain = string(b)
		case ct == "text/html" && htmlBody == "":
			htmlBody = string(b)
		}
	}
	var links []string
	if htmlBody != "" {
		links = hrefLinks(htmlBody)
	}
	text := plain
	if text == "" {
		text = htmlText(htmlBody)
	}
	text = strings.TrimSpace(spaces.ReplaceAllString(text, "\n"))
	links = append(links, plainLinks(text)...)
	m.Links = usefulLinks(links)
	m.Codes = codes(m.Subject + "\n" + text)
	if len(text) > maxText {
		text = text[:maxText] + "\n... [truncated]"
	}
	m.Text = text
	return m, nil
}

var (
	hrefRe   = regexp.MustCompile(`(?i)href\s*=\s*["']([^"']+)["']`)
	urlRe    = regexp.MustCompile(`https?://[^\s<>"')\]]+`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	styleRe  = regexp.MustCompile(`(?is)<(style|script|head)[^>]*>.*?</(style|script|head)>`)
	spaces   = regexp.MustCompile(`\s*\n\s*(\n\s*)+`)
	codeRe   = regexp.MustCompile(`\b([0-9]{4,8}|[A-Z0-9]{6,8})\b`)
	digitRe  = regexp.MustCompile(`[0-9]`)
	letterRe = regexp.MustCompile(`[A-Z]`)
	noLinkRe = regexp.MustCompile(`(?i)unsubscribe|/privacy|/terms|\.(png|jpe?g|gif|svg|css)(\?|$)|^mailto:|^tel:`)
)

func hrefLinks(h string) []string {
	var out []string
	for _, m := range hrefRe.FindAllStringSubmatch(h, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func plainLinks(s string) []string { return urlRe.FindAllString(s, -1) }

func usefulLinks(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range in {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "http") || noLinkRe.MatchString(l) || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
		if len(out) == 15 {
			break
		}
	}
	return out
}

func htmlText(h string) string {
	h = styleRe.ReplaceAllString(h, " ")
	h = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</div>|</tr>|</h[1-6]>`).ReplaceAllString(h, "\n")
	return html.UnescapeString(tagRe.ReplaceAllString(h, " "))
}

// codes lists the tokens that look like one-time codes: 4-8 digits, or 6-8
// upper-case letters and digits mixing both. Years and long numbers are
// excluded only by length; the agent judges which code the page asks for.
func codes(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range codeRe.FindAllString(s, -1) {
		if !digitRe.MatchString(m) {
			continue
		}
		if letterRe.MatchString(m) && len(m) < 6 {
			continue
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
		if len(out) == 8 {
			break
		}
	}
	return out
}
