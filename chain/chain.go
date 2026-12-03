// Package chain holds the shared secrets of the sandbox proxy chain:
//
//	worker → egress proxy (task scope) → recording MITM (artex) → egress proxy → target
//
// The egress proxy of a task authenticates to the recording proxy with a
// per-task token, and the recording proxy authenticates its return hop to that
// same egress proxy with another per-task token. Both are derived from the
// runner token that artex and the runner already share, so no new secret has
// to be configured, and one task's egress proxy cannot speak for another task.
package chain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

const (
	// TaskUserPrefix prefixes the proxy username an egress proxy presents to the
	// recording proxy: "task-<taskID>".
	TaskUserPrefix = "task-"
	// ReturnUser is the proxy username the recording proxy presents on its
	// return hop to a task's egress proxy.
	ReturnUser = "bountex-return"
)

func derive(secret, purpose, taskID string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(purpose + "|" + taskID))
	return hex.EncodeToString(m.Sum(nil))
}

// TaskToken is the password an egress proxy uses toward the recording proxy.
func TaskToken(secret, taskID string) string { return derive(secret, "mitm-task", taskID) }

// ReturnToken is the password the recording proxy uses toward a task's egress proxy.
func ReturnToken(secret, taskID string) string { return derive(secret, "mitm-return", taskID) }

// BasicAuth renders a Proxy-Authorization value.
func BasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// ParseBasic splits a Proxy-Authorization Basic value.
func ParseBasic(h string) (user, pass string, ok bool) {
	const p = "Basic "
	if len(h) < len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(p):]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(b), ":")
	return user, pass, ok
}

// Equal compares tokens in constant time.
func Equal(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
