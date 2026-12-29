// Copyright 2023 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Redaction keeps secrets of a request out of what the WAF writes about
// it: the audit record (through plugintypes.AuditLogFilter, which the
// serial audit log writer calls), the lines of matched rules and the
// plugin's own "WAF rule violation detected" lines.
//
//   - redact_header <name>...: the values of these request and response
//     headers are secrets. Each value, and each part of it of at least
//     minSecretPart characters (the token of "Basic <token>", the value
//     of a cookie; see secretsIn), is replaced by REDACTED wherever it
//     occurs, also where a rule quotes it as matched data.
//   - redact_uri <regexp> <replacement>: every match of the expression is
//     replaced, in the request URI and everywhere else in the same output
//     (a Referer header, the [uri "..."] of a rule line).
//
// In a JSON audit record only the string values are rewritten, each on
// its unescaped text: keys and structure stay as they are, whatever a
// client puts into a secret header (a cookie whose value is "transaction"
// must not rename the record's "transaction" key). Any other record and
// the rule lines are rewritten as text.
//
// A secret that a rule logs after a transformation (lower case, URL
// decoding) is another text and stays.
//
// The access log is Caddy's and is not touched here: use the filter
// encoder there.

// URIRedaction is one redact_uri: a regular expression (RE2) and what
// replaces its matches ($1 and ${name} refer to groups).
type URIRedaction struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
}

const (
	redactedValue = "REDACTED"
	// A shorter part of a header value is not treated as a secret of its
	// own: replacing "1" or "de" everywhere would garble the record.
	minSecretPart = 8
)

type uriRule struct {
	re          *regexp.Regexp
	replacement string
}

type redaction struct {
	headers map[string]struct{} // canonical names
	uris    []uriRule
}

// txRedaction is the redaction of one transaction: the rules of its
// handler and the secrets of its request.
type txRedaction struct {
	*redaction
	secrets []string
}

// txRedactions holds the running transactions of handlers with a
// redaction, by transaction ID. The audit log writer and the error
// callback belong to a WAF, which handlers share (the pool), and learn
// from here which redaction applies.
var txRedactions sync.Map

func init() {
	plugintypes.AuditLogFilter = filterAuditLog
}

func newRedaction(headers []string, uris []URIRedaction) (*redaction, error) {
	if len(headers) == 0 && len(uris) == 0 {
		return nil, nil
	}
	r := &redaction{headers: map[string]struct{}{}}
	for _, name := range headers {
		r.headers[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	for _, u := range uris {
		re, err := regexp.Compile(u.Pattern)
		if err != nil {
			return nil, fmt.Errorf("redact_uri %q: %w", u.Pattern, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("redact_uri %q matches the empty string", u.Pattern)
		}
		r.uris = append(r.uris, uriRule{re: re, replacement: u.Replacement})
	}
	return r, nil
}

func (r *redaction) begin(id string, header http.Header) {
	txRedactions.Store(id, &txRedaction{redaction: r, secrets: r.secretsIn(header)})
}

// addResponseSecrets adds the secrets of the response headers, before the rules of
// the response phases can log them.
func addResponseSecrets(id string, header http.Header) {
	v, ok := txRedactions.Load(id)
	if !ok {
		return
	}
	t := v.(*txRedaction)
	if more := t.secretsIn(header); len(more) > 0 {
		txRedactions.Store(id, &txRedaction{redaction: t.redaction, secrets: longestFirst(append(more, t.secrets...))})
	}
}

func endRedaction(id string) {
	txRedactions.Delete(id)
}

// secretsIn returns the secrets in the given headers: each whole value,
// and those of its parts that have at least minSecretPart characters.
//   - Cookie: the value of each cookie, not its name.
//   - Set-Cookie: the value of the cookie, not its name and not its
//     attributes (a Domain or an Expires time are no secrets, and
//     replacing them everywhere would garble the record).
//   - Any other header: the pieces between spaces, ';' and ','; of a
//     piece name=value only the value, without its quotes. An '=' that
//     only pads the end of a piece (base64) does not split it.
func (r *redaction) secretsIn(header map[string][]string) []string {
	seen := map[string]struct{}{}
	add := func(s string) {
		if s != "" && s != redactedValue {
			seen[s] = struct{}{}
		}
	}
	part := func(piece string, pair bool) {
		piece = strings.TrimSpace(piece)
		if i := strings.IndexByte(piece, '='); i >= 0 && (pair || i < len(strings.TrimRight(piece, "="))) {
			piece = piece[i+1:]
		}
		piece = strings.Trim(piece, `"`)
		if len(piece) >= minSecretPart {
			add(piece)
		}
	}
	for name, values := range header {
		name = http.CanonicalHeaderKey(name)
		if _, ok := r.headers[name]; !ok {
			continue
		}
		for _, value := range values {
			add(value)
			switch name {
			case "Cookie":
				for _, cookie := range strings.Split(value, ";") {
					part(cookie, true)
				}
			case "Set-Cookie":
				cookie, _, _ := strings.Cut(value, ";")
				part(cookie, true)
			default:
				for _, piece := range strings.FieldsFunc(value, func(c rune) bool {
					return c == ' ' || c == '\t' || c == ';' || c == ','
				}) {
					part(piece, false)
				}
			}
		}
	}
	secrets := make([]string, 0, len(seen))
	for s := range seen {
		secrets = append(secrets, s)
	}
	return longestFirst(secrets)
}

// longestFirst sorts secrets so that a value is replaced before its parts.
func longestFirst(secrets []string) []string {
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	return secrets
}

// text returns s without the given secrets and with the URI rules applied.
func (r *redaction) text(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, redactedValue)
	}
	for _, u := range r.uris {
		s = u.re.ReplaceAllString(s, u.replacement)
	}
	return s
}

// redactText returns s as it may be logged for the transaction: unchanged
// if the transaction's handler has no redaction.
func redactText(id, s string) string {
	v, ok := txRedactions.Load(id)
	if !ok {
		return s
	}
	t := v.(*txRedaction)
	return t.text(s, t.secrets)
}

// filterAuditLog redacts a formatted audit record, with the secrets of the
// response headers that are in the record.
func filterAuditLog(al plugintypes.AuditLog, record []byte) []byte {
	if al == nil || al.Transaction() == nil {
		return record
	}
	v, ok := txRedactions.Load(al.Transaction().ID())
	if !ok {
		return record
	}
	t := v.(*txRedaction)
	secrets := t.secrets
	if al.Transaction().HasResponse() {
		if more := t.secretsIn(al.Transaction().Response().Headers()); len(more) > 0 {
			secrets = longestFirst(append(more, t.secrets...))
		}
	}
	rewrite := func(s string) string { return t.text(s, secrets) }
	if trimmed := bytes.TrimSpace(record); len(trimmed) > 0 && trimmed[0] == '{' {
		if out, ok := rewriteJSONValues(record, rewrite); ok {
			return out
		}
	}
	return []byte(rewrite(string(record)))
}

// rewriteJSONValues returns the JSON text with f applied to the text of
// every string that is a value, not a key. Everything else, and a string
// that f leaves alone, is copied byte for byte. It reports false for a
// text it cannot follow (an unterminated or invalid string).
func rewriteJSONValues(in []byte, f func(string) string) ([]byte, bool) {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		if in[i] != '"' {
			out = append(out, in[i])
			i++
			continue
		}
		end := i + 1
		for end < len(in) && in[end] != '"' {
			if in[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(in) {
			return nil, false
		}
		literal := in[i : end+1]
		i = end + 1
		next := i
		for next < len(in) && (in[next] == ' ' || in[next] == '\t' || in[next] == '\n' || in[next] == '\r') {
			next++
		}
		if next < len(in) && in[next] == ':' {
			out = append(out, literal...)
			continue
		}
		var text string
		if err := json.Unmarshal(literal, &text); err != nil {
			return nil, false
		}
		rewritten := f(text)
		if rewritten == text {
			out = append(out, literal...)
			continue
		}
		var quoted bytes.Buffer
		enc := json.NewEncoder(&quoted)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rewritten); err != nil {
			return nil, false
		}
		out = append(out, bytes.TrimRight(quoted.Bytes(), "\n")...)
	}
	return out, true
}
