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
	"testing"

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
	upper := func(s string) string {
		if s == "secret" {
			return `"<x>"`
		}
		return s
	}
	out, ok := rewriteJSONValues([]byte(`{"secret" : ["secret","a\"b",1],"b":"secret"}`), upper)
	require.True(t, ok)
	require.Equal(t, `{"secret" : ["\"<x>\"","a\"b",1],"b":"\"<x>\""}`, string(out))

	_, ok = rewriteJSONValues([]byte(`{"a":"open`), upper)
	require.False(t, ok)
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
