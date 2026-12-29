// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestRedactUnmarshalCaddyfile(t *testing.T) {
	tests := map[string]struct {
		config    string
		headers   []string
		uris      []URIRedaction
		shouldErr bool
	}{
		"headers and uris": {
			config:  "coraza_waf {\n redact_header Cookie Authorization\n redact_header X-Api-Key\n redact_uri `/t/[^/]+` `/t/x`\n}",
			headers: []string{"Cookie", "Authorization", "X-Api-Key"},
			uris:    []URIRedaction{{Pattern: "/t/[^/]+", Replacement: "/t/x"}},
		},
		"redact_header without a name":       {config: "coraza_waf {\n redact_header\n}", shouldErr: true},
		"redact_uri without a replacement":   {config: "coraza_waf {\n redact_uri a\n}", shouldErr: true},
		"redact_uri with too many arguments": {config: "coraza_waf {\n redact_uri a b c\n}", shouldErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			m := &corazaModule{}
			err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.config))
			if tt.shouldErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.headers, m.RedactHeaders)
			require.Equal(t, tt.uris, m.RedactURIs)
		})
	}
}

func TestNewRedactionRejectsPattern(t *testing.T) {
	for _, pattern := range []string{"(", "a*"} {
		_, err := newRedaction(nil, []URIRedaction{{Pattern: pattern}})
		require.Error(t, err, pattern)
	}
}

func TestSecretsIn(t *testing.T) {
	r, err := newRedaction([]string{"cookie", "Set-Cookie", "authorization"}, nil)
	require.NoError(t, err)
	got := r.secretsIn(http.Header{
		"Cookie":        {"lang=de; session=abcdefghij"},
		"Set-Cookie":    {"id=0123456789; Domain=example.com"},
		"Authorization": {"Basic YWRtaW46cGFzcw=="},
		"User-Agent":    {"not a secret"},
	})
	require.ElementsMatch(t, []string{
		"lang=de; session=abcdefghij", "abcdefghij",
		"id=0123456789; Domain=example.com", "0123456789",
		"Basic YWRtaW46cGFzcw==", "YWRtaW46cGFzcw==",
	}, got)
}

func TestRewriteJSONValues(t *testing.T) {
	var paths []string
	upper := func(path, s string) string {
		paths = append(paths, path)
		if s == "secret" {
			return `"<x>"`
		}
		return s
	}
	out, ok := rewriteJSONValues([]byte(`{"secret" : ["secret","a\"b",1],"b":"secret"}`), upper)
	require.True(t, ok)
	require.Equal(t, `{"secret" : ["\"<x>\"","a\"b",1],"b":"\"<x>\""}`, string(out))

	paths = nil
	_, ok = rewriteJSONValues([]byte(`{"a":{"b":["1",{"c":"2"},"3"],"d":"4"},"e":"5","f.g":[["6"]]}`), upper)
	require.True(t, ok)
	require.Equal(t, []string{"a.b", "a.b.c", "a.b", "a.d", "e", "f.g"}, paths)

	for _, in := range []string{`{"a":"open`, `{"a":"b"}}`} {
		_, ok = rewriteJSONValues([]byte(in), upper)
		require.False(t, ok, in)
	}
}

// TestRedaction sends a request with secrets through a handler and reads
// the audit record and the log lines.
func TestRedaction(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	m := &corazaModule{
		Directives: `SecRuleEngine On
SecAuditEngine On
SecAuditLogFormat json
SecAuditLogParts ABFHKZ
SecAuditLog ` + audit + `
SecRule REQUEST_COOKIES:session "@rx .+" "id:1,phase:1,log,pass,msg:'cookie',logdata:'%{MATCHED_VAR}'"
SecRule REQUEST_URI "@beginsWith /token/" "id:2,phase:1,log,deny,status:403"`,
		RedactHeaders: []string{"Cookie"},
		RedactURIs:    []URIRedaction{{Pattern: `/token/[^/?#"\s]+`, Replacement: "/token/REDACTED"}},
	}
	require.NoError(t, m.Provision(ctx))
	t.Cleanup(func() { require.NoError(t, m.Cleanup()) })
	core, logs := observer.New(zapcore.DebugLevel)
	m.logger = zap.New(core)

	req := httptest.NewRequest(http.MethodGet, "/token/URISECRET/page", nil)
	req.Header.Set("Cookie", "a=transaction; session=COOKIESECRET")
	reqCtx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
	reqCtx = context.WithValue(reqCtx, caddyhttp.ServerCtxKey, &caddyhttp.Server{})
	req = req.WithContext(reqCtx)
	err := m.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
	require.Error(t, err)

	violations := logs.FilterMessage("WAF rule violation detected").All()
	require.Len(t, violations, 1)
	require.Equal(t, "/token/REDACTED/page", violations[0].ContextMap()["uri"])

	record, err := os.ReadFile(audit)
	require.NoError(t, err)
	require.NotContains(t, string(record), "URISECRET")
	require.NotContains(t, string(record), "COOKIESECRET")
	var parsed struct {
		Transaction struct {
			Request struct {
				URI     string              `json:"uri"`
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		} `json:"transaction"`
		Messages []json.RawMessage `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(record, &parsed))
	require.Equal(t, "/token/REDACTED/page", parsed.Transaction.Request.URI)
	require.Equal(t, []string{"REDACTED"}, parsed.Transaction.Request.Headers["cookie"])
	require.Len(t, parsed.Messages, 2)

	count := 0
	txRedactions.Range(func(any, any) bool { count++; return true })
	require.Zero(t, count, "the transaction's secrets are kept after it ended")
}

// TestRedactionResponseHeaders lets rules of the response phases quote a header that
// the origin sets.
func TestRedactionResponseHeaders(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	m := &corazaModule{
		Directives: `SecRuleEngine On
SecRule RESPONSE_HEADERS:Set-Cookie "@rx .+" "id:3,phase:3,log,pass,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'"
SecRule RESPONSE_HEADERS:Set-Cookie "@rx session=(\w+)" "id:5,phase:5,log,pass,capture,logdata:'%{TX.1}'"`,
		RedactHeaders: []string{"Set-Cookie"},
		logger:        zap.New(core),
	}
	redaction, err := newRedaction(m.RedactHeaders, nil)
	require.NoError(t, err)
	m.redaction = redaction
	m.waf, _, err = m.buildWAF()
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	reqCtx := context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	reqCtx = context.WithValue(reqCtx, caddyhttp.ServerCtxKey, &caddyhttp.Server{})
	w := httptest.NewRecorder()
	require.NoError(t, m.ServeHTTP(w, req.WithContext(reqCtx), caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Add("Set-Cookie", "session=RESPONSESECRET; Path=/")
		_, err := w.Write([]byte("ok"))
		return err
	})))
	require.Equal(t, "session=RESPONSESECRET; Path=/", w.Header().Get("Set-Cookie"))

	require.Equal(t, 2, logs.Len())
	for _, entry := range logs.All() {
		line := fmt.Sprint(entry.Message, entry.ContextMap())
		require.NotContains(t, line, "RESPONSESECRET")
		require.Contains(t, line, "REDACTED")
	}
}

// TestRedactionHandlerError does the same with a header that a handler sets before it
// returns an error.
func TestRedactionHandlerError(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	m := &corazaModule{
		Directives: `SecRuleEngine On
SecRule RESPONSE_HEADERS:Set-Cookie "@rx .+" "id:3,phase:3,log,pass,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'"`,
		RedactHeaders:        []string{"Set-Cookie"},
		InspectHandlerErrors: true,
		logger:               zap.New(core),
	}
	var err error
	m.redaction, err = newRedaction(m.RedactHeaders, nil)
	require.NoError(t, err)
	m.waf, _, err = m.buildWAF()
	require.NoError(t, err)

	reqCtx := context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	reqCtx = context.WithValue(reqCtx, caddyhttp.ServerCtxKey, &caddyhttp.Server{})
	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(reqCtx)
	failed := caddyhttp.Error(http.StatusBadGateway, errors.New("upstream is down"))
	require.Equal(t, failed, m.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Set-Cookie", "session=RESPONSESECRET; Path=/")
		return failed
	})))

	require.Equal(t, 1, logs.Len())
	line := fmt.Sprint(logs.All()[0].Message, logs.All()[0].ContextMap())
	require.NotContains(t, line, "RESPONSESECRET")
	require.Contains(t, line, "REDACTED")
}

func TestRuleLine(t *testing.T) {
	r, err := newRedaction(nil, []URIRedaction{{Pattern: `\[uri "/token/[^/"]+`, Replacement: `[uri "/token/x`}})
	require.NoError(t, err)
	set := newSecretSet([]string{"SECRET-VALUE", "192.0.2.1", "rules.conf", " [file ", "Coraza"})
	static := func(msg string) bool { return msg == "for 192.0.2.1" }
	for in, want := range map[string]string{
		`[client "192.0.2.1"] Coraza: Warning. for 192.0.2.1 [file "rules.conf"] [msg "for 192.0.2.1"] [uri "/token/abc/192.0.2.1"]`: `[client "192.0.2.1"] Coraza: Warning. for 192.0.2.1 [file "rules.conf"] [msg "for 192.0.2.1"] [uri "/token/x/REDACTED"]`,
		// Text of the client that looks like the end of a value or a field.
		`[client "192.0.2.1"] Coraza: Warning. a. \" [file \"SECRET-VALUE [file "rules.conf"] [data "\"] [file \"SECRET-VALUE\\"] [data_match_1 "SECRET-VALUE"]`: `[client "192.0.2.1"] Coraza: Warning. a. \"REDACTED\"REDACTED [file "rules.conf"] [data "\"]REDACTED\"REDACTED\\"] [data_match_1 "REDACTED"]`,
		// Other forms.
		`[client "192.0.2.1"] Coraza: Warning. SECRET-VALUE`:              `[client "REDACTED"] REDACTED: Warning. REDACTED`,
		`[client "192.0.2.1"] Coraza: Warning. a [file "SECRET-VALUE`:     `[client "REDACTED"] REDACTED: Warning. aREDACTED"REDACTED`,
		`Failed to write audit log: open /SECRET-VALUE/[client "Coraza"]`: `Failed to write audit log: open /REDACTED/[client "REDACTED"]`,
	} {
		require.Equal(t, want, r.ruleLine(in, set, static))
	}
}

// TestRedactionServerFields sends cookies that equal what the server writes
// about the request. Only what comes from the client may be hidden.
func TestRedactionServerFields(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	core, logs := observer.New(zapcore.DebugLevel)
	m := &corazaModule{
		Directives: `SecRuleEngine On
SecAuditEngine On
SecAuditLogFormat json
SecAuditLogParts ABFHKZ
SecAuditLog ` + audit + `
SecComponentSignature "ruleset/1.0"
SecRule REQUEST_COOKIES:session "@rx .+" "id:12345678,phase:1,log,pass,msg:'A static message',logdata:'%{MATCHED_VAR}',severity:CRITICAL,ver:'version/1',rev:'revision',tag:'attack-generic'"
SecRule REQUEST_COOKIES:session "@rx .+" "id:2,phase:1,log,deny,status:403,msg:'with %{MATCHED_VAR}'"`,
		RedactHeaders: []string{"Cookie"},
		TxIDReqHeader: "X-Request-Id",
		logger:        zap.New(core),
	}
	var err error
	m.redaction, err = newRedaction(m.RedactHeaders, nil)
	require.NoError(t, err)
	m.waf, _, err = m.buildWAF()
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/COOKIESECRET/page", nil)
	req.Host = "shop.example.com"
	req.RemoteAddr = "192.0.2.123:1234"
	req.Header.Set("X-Request-Id", "transaction-id")
	req.Header.Set("client_ip", "COOKIESECRET")
	names := []string{
		"192.0.2.123", "shop.example.com", "transaction-id", time.Now().Format("2006/01/"),
		"_inline_", "12345678", "critical", "CRITICAL", "version/1", "revision", "attack-generic", "ruleset/1.0",
		"A static message", "Coraza: Access denied (phase 1).", "Coraza: Warning.", "unique_id", `"] [severity "critical`,
	}
	req.Header["Cookie"] = append([]string{"session=COOKIESECRET; a=" + strings.Join(names, "; a=")}, "de", "On")
	reqCtx := context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	reqCtx = context.WithValue(reqCtx, caddyhttp.ServerCtxKey, &caddyhttp.Server{})
	require.Error(t, m.ServeHTTP(httptest.NewRecorder(), req.WithContext(reqCtx), caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })))

	record, err := os.ReadFile(audit)
	require.NoError(t, err)
	require.NotContains(t, string(record), "COOKIESECRET")
	var parsed struct {
		Transaction struct {
			Timestamp       string `json:"timestamp"`
			ID              string `json:"id"`
			ClientIP        string `json:"client_ip"`
			ServerID        string `json:"server_id"`
			HighestSeverity string `json:"highest_severity"`
			Request         struct {
				URI     string              `json:"uri"`
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
			Producer struct {
				RuleEngine string   `json:"rule_engine"`
				Rulesets   []string `json:"rulesets"`
			} `json:"producer"`
		} `json:"transaction"`
		Messages []struct {
			ErrorMessage string `json:"error_message"`
			Message      string `json:"message"`
			Data         struct {
				File string   `json:"file"`
				Rev  string   `json:"rev"`
				Msg  string   `json:"msg"`
				Data string   `json:"data"`
				Ver  string   `json:"ver"`
				Tags []string `json:"tags"`
			} `json:"data"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(record, &parsed))
	tx := parsed.Transaction
	require.NotContains(t, tx.Timestamp, "REDACTED")
	require.Equal(t, "transaction-id", tx.ID)
	require.Equal(t, "192.0.2.123", tx.ClientIP)
	require.Equal(t, "shop.example.com", tx.ServerID)
	require.Equal(t, "On", tx.Producer.RuleEngine)
	require.Equal(t, []string{"ruleset/1.0"}, tx.Producer.Rulesets)
	require.Equal(t, "/REDACTED/page", tx.Request.URI)
	require.Equal(t, []string{"REDACTED"}, tx.Request.Headers["client_ip"], "a header with the name of a field")
	require.Len(t, parsed.Messages, 2)
	static, dynamic := parsed.Messages[0], parsed.Messages[1]
	require.Equal(t, "_inline_", static.Data.File)
	require.Equal(t, "revision", static.Data.Rev)
	require.Equal(t, "version/1", static.Data.Ver)
	require.Equal(t, []string{"attack-generic"}, static.Data.Tags)
	require.Equal(t, "A static message", static.Data.Msg)
	require.Equal(t, "A static message", static.Message)
	require.Equal(t, "REDACTED", static.Data.Data)
	require.Equal(t, "with REDACTED", dynamic.Data.Msg)
	require.Equal(t, "with REDACTED", dynamic.Message)

	lines := []string{
		`[client "192.0.2.123"] Coraza: Warning. A static message [file "_inline_"] [line "7"] [id "12345678"] [rev "revision"] [msg "A static message"] [data "REDACTED"] [severity "critical"] [ver "version/1"] [maturity "0"] [accuracy "0"] [tag "attack-generic"] [hostname ""] [uri "/REDACTED/page"] [unique_id "transaction-id"]`,
		`[client "192.0.2.123"] Coraza: Access denied (phase 1). with REDACTED [file "_inline_"] [line "8"] [id "2"] [rev ""] [msg "with REDACTED"] [data ""] [severity "unknown"] [ver ""] [maturity "0"] [accuracy "0"] [hostname ""] [uri "/REDACTED/page"] [unique_id "transaction-id"]`,
	}
	require.Equal(t, lines[0], static.ErrorMessage)
	require.Equal(t, lines[1], dynamic.ErrorMessage)
	require.Equal(t, lines[0], logs.All()[0].Message)
	require.Equal(t, "A static message", logs.All()[0].ContextMap()["rule_msg"])
	require.Equal(t, "REDACTED", logs.All()[0].ContextMap()["rule_data"])
	require.Equal(t, lines[1], logs.All()[1].Message)
	require.Equal(t, "with REDACTED", logs.All()[1].ContextMap()["rule_msg"])
}
