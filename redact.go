// Copyright 2023 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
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
//     What the server writes itself (the client address, the time, the IDs,
//     the server's name, and the file, message, tags and other metadata of
//     a rule) is no place for a secret and stays, so that a client cannot
//     hide it with a cookie of the same value.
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
	secrets *secretSet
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
	txRedactions.Store(id, &txRedaction{redaction: r, secrets: newSecretSet(r.secretsIn(header))})
}

// addResponseSecrets adds the secrets of the response headers, before the rules of
// the response phases can log them.
func addResponseSecrets(id string, header http.Header) {
	v, ok := txRedactions.Load(id)
	if !ok {
		return
	}
	t := v.(*txRedaction)
	if secrets := t.secrets.add(t.secretsIn(header)); secrets != t.secrets {
		txRedactions.Store(id, &txRedaction{redaction: t.redaction, secrets: secrets})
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
	return secrets
}

// longestFirst sorts secrets so that a value is replaced before its parts.
func longestFirst(secrets []string) []string {
	slices.SortFunc(secrets, compareSecrets)
	return secrets
}

func compareSecrets(a, b string) int {
	if len(a) != len(b) {
		return len(b) - len(a)
	}
	return strings.Compare(a, b)
}

// text returns s without the given secrets and with the URI rules applied.
func (r *redaction) text(s string, secrets *secretSet) string {
	return r.uri(secrets.hide(s))
}

// uri returns s with the URI rules applied.
func (r *redaction) uri(s string) string {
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

// redactMessage is redactText for the message of a rule: one that the rule
// has word for word comes from the server.
func redactMessage(id, msg, rawRule string) string {
	if hasMessage(rawRule, msg) {
		return msg
	}
	return redactText(id, msg)
}

// hasMessage reports whether msg is the message in the text of a rule, and
// not one with the value of a variable in it.
func hasMessage(rawRule, msg string) bool {
	return msg != "" && strings.Contains(rawRule, "msg:'"+msg+"'")
}

// redactRuleLine returns the line of a matched rule (MatchedRule.ErrorLog)
// as it may be logged for the transaction.
func redactRuleLine(id, line, rawRule string) string {
	v, ok := txRedactions.Load(id)
	if !ok {
		return line
	}
	t := v.(*txRedaction)
	return t.ruleLine(line, t.secrets, func(msg string) bool { return hasMessage(rawRule, msg) })
}

// lineServerFields are the fields of a rule line that hold nothing of the
// client's choice.
var lineServerFields = map[string]bool{
	"client": true, "file": true, "line": true, "id": true, "rev": true, "severity": true, "ver": true,
	"maturity": true, "accuracy": true, "tag": true, "hostname": true, "unique_id": true, "matches_omitted": true,
}

// ruleLine redacts a line of the form
//
//	[client "192.0.2.1"] Coraza: Warning. <message> [file "x.conf"] [line "1"] ...
//
// except for the fields of the server and a message that static accepts. The
// message and the values are escaped, so every other quote ends a value. A
// line of another form is redacted as a whole.
func (r *redaction) ruleLine(line string, secrets *secretSet, static func(msg string) bool) string {
	parts := splitQuotes(line)
	if len(parts) < 3 || len(parts)%2 == 0 || parts[0] != "[client " {
		return r.text(line, secrets)
	}
	action, msg, ok := strings.Cut(parts[2], ". ")
	msg, ok2 := strings.CutSuffix(msg, " [file ")
	if !ok || !ok2 || !strings.HasPrefix(action, "] Coraza: ") {
		return r.text(line, secrets)
	}
	for i := 3; i < len(parts); i += 2 {
		name := strings.TrimSpace(parts[i-1][strings.LastIndexByte(parts[i-1], '[')+1:])
		if !lineServerFields[name] && !(name == "msg" && static(parts[i])) {
			parts[i] = secrets.hide(parts[i])
		}
	}
	if !static(msg) {
		msg = secrets.hide(msg)
	}
	parts[2] = action + ". " + msg + " [file "
	return r.uri(strings.Join(parts, `"`))
}

// splitQuotes splits s at the quotes that no backslash escapes.
func splitQuotes(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// recordServerFields are the fields of a JSON audit record that hold nothing
// of the client's choice, except for the host name in server_id, which the
// plugin's own lines show as well. The text of a rule (messages.data.raw)
// is not among them, as a rule may compare a header with a secret.
var recordServerFields = map[string]bool{
	"transaction.timestamp":            true,
	"transaction.id":                   true,
	"transaction.client_ip":            true,
	"transaction.host_ip":              true,
	"transaction.server_id":            true,
	"transaction.highest_severity":     true,
	"transaction.producer.connector":   true,
	"transaction.producer.version":     true,
	"transaction.producer.server":      true,
	"transaction.producer.rule_engine": true,
	"transaction.producer.stopwatch":   true,
	"transaction.producer.rulesets":    true,
	"transaction.producer.sensor_id":   true,
	"transaction.producer.webapp_id":   true,
	"transaction.interruption.action":  true,
	"messages.actionset":               true,
	"messages.data.file":               true,
	"messages.data.rev":                true,
	"messages.data.ver":                true,
	"messages.data.tags":               true,
}

// staticMessages returns the messages in the record that their rule has word
// for word.
func staticMessages(al plugintypes.AuditLog) map[string]bool {
	static := map[string]bool{}
	// Without part K a message has no data.
	if slices.Contains(al.Parts(), types.AuditLogPartRulesMatched) {
		for _, m := range al.Messages() {
			if data := m.Data(); hasMessage(data.Raw(), data.Msg()) {
				static[data.Msg()] = true
			}
		}
	}
	return static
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
		secrets = secrets.add(t.secretsIn(al.Transaction().Response().Headers()))
	}
	if trimmed := bytes.TrimSpace(record); len(trimmed) > 0 && trimmed[0] == '{' {
		static := staticMessages(al)
		isStatic := func(msg string) bool { return static[msg] }
		if out, ok := rewriteJSONValues(record, func(path, s string) string {
			switch {
			case recordServerFields[path], (path == "messages.message" || path == "messages.data.msg") && static[s]:
				return t.uri(s)
			case path == "messages.error_message":
				return t.ruleLine(s, secrets, isStatic)
			}
			return t.text(s, secrets)
		}); ok {
			return out
		}
	}
	return []byte(t.text(string(record), secrets))
}

// rewriteJSONValues returns the JSON text with f applied to the text of
// every string that is a value, not a key. The path that f gets has the keys
// that lead to the value, with dots between them. Everything else, and a
// string that f leaves alone, is copied byte for byte. It reports false for
// a text it cannot follow (an unterminated or invalid string).
func rewriteJSONValues(in []byte, f func(path, text string) string) ([]byte, bool) {
	out := make([]byte, 0, len(in))
	// For each open object and array the path of its values, and before the
	// key's part of it the path of the object.
	type level struct{ parent, path string }
	levels := []level{{}}
	for i := 0; i < len(in); {
		if in[i] != '"' {
			switch in[i] {
			case '{', '[':
				path := levels[len(levels)-1].path
				levels = append(levels, level{path, path})
			case '}', ']':
				if len(levels) == 1 {
					return nil, false
				}
				levels = levels[:len(levels)-1]
			}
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
			last := &levels[len(levels)-1]
			last.path = string(literal[1 : len(literal)-1])
			if last.parent != "" {
				last.path = last.parent + "." + last.path
			}
			out = append(out, literal...)
			continue
		}
		var text string
		if err := json.Unmarshal(literal, &text); err != nil {
			return nil, false
		}
		rewritten := f(levels[len(levels)-1].path, text)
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
