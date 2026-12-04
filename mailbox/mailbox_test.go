package mailbox

import (
	"strings"
	"testing"
)

const sample = "From: Zooplus <noreply@zooplus.com>\r\n" +
	"To: c4rrilat0rr+t7-victim@wearehackerone.com\r\n" +
	"Subject: Your verification code\r\n" +
	"Date: Fri, 04 Dec 2026 10:00:00 +0000\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/alternative; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
	"<html><head><style>p{color:red}</style></head><body><p>C=F3digo: <b>482913</b></p>" +
	"<a href=3D\"https://www.zooplus.com/verify?t=3Dabc&amp;u=3D1\">Verify</a>" +
	"<a href=3D\"https://www.zooplus.com/unsubscribe\">x</a><img src=3D\"https://x/p.png\"></body></html>\r\n" +
	"--b--\r\n"

func TestParse(t *testing.T) {
	m, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "Your verification code" || len(m.To) != 1 || m.To[0] != "c4rrilat0rr+t7-victim@wearehackerone.com" {
		t.Fatalf("headers: %+v", m)
	}
	if len(m.Codes) != 1 || m.Codes[0] != "482913" {
		t.Fatalf("codes: %v", m.Codes)
	}
	if len(m.Links) != 1 || m.Links[0] != "https://www.zooplus.com/verify?t=abc&u=1" {
		t.Fatalf("links: %v", m.Links)
	}
	if !strings.Contains(m.Text, "Código") || strings.Contains(m.Text, "color:red") {
		t.Fatalf("text: %q", m.Text)
	}
}

func TestTaggedAlias(t *testing.T) {
	c := Config{Alias: "c4rrilat0rr@wearehackerone.com"}
	if got := c.TaggedAlias("t12-Victim 2"); got != "c4rrilat0rr+t12-victim-2@wearehackerone.com" {
		t.Fatalf("tagged: %s", got)
	}
	if got := c.TaggedAlias(""); got != "c4rrilat0rr@wearehackerone.com" {
		t.Fatalf("plain: %s", got)
	}
	if NormalizeAddr(`"Bob" <Bob@X.io>`) != "bob@x.io" || NormalizeAddr("nope") != "" {
		t.Fatal("normalize")
	}
}
