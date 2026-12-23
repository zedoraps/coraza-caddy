// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
	"github.com/stretchr/testify/require"
)

// loginRules are the rules for failed logins of Coraza's guide to persistent
// collections, with a shorter block.
const loginRules = `
SecRule REMOTE_ADDR "@unconditionalMatch" "id:100000,phase:1,pass,nolog,t:none,t:ipv6Net64,initcol:ip=%{MATCHED_VAR}"
SecRule IP:login_block "@eq 1" "id:100010,phase:1,deny,status:429,nolog,chain"
	SecRule &REQUEST_HEADERS:Authorization "@ge 1" "t:none"
SecRule RESPONSE_STATUS "@streq 401" "id:100011,phase:3,pass,nolog,chain"
	SecRule &REQUEST_HEADERS:Authorization "@ge 1" "t:none,setvar:ip.login_failures=+1"
SecRule &IP:login_failures "@eq 1" "id:100012,phase:3,pass,nolog,chain"
	SecRule &IP:__expire_login_failures "@eq 0" "t:none,expirevar:ip.login_failures=600"
SecRule IP:login_failures "@ge 5" "id:100013,phase:3,pass,nolog,setvar:ip.login_block=1,expirevar:ip.login_block=BLOCK,setvar:!ip.login_failures"
`

const (
	stateClient  = "192.0.2.1"
	stateClient2 = "198.51.100.1"
	// caddyBcryptRight is the hash of the password "right".
	caddyBcryptRight = "$2y$04$yOJ0Peuc4s3RUFxGrGCVQe9OznxyM8/5Sf1bY9NAOspmXuBgIZl3G"
)

// stateServer runs Caddy in this process. Its origin answers 200 to the password
// "right" and 401 to anything else.
type stateServer struct {
	t       *testing.T
	addr    string
	origin  *httptest.Server
	arrived atomic.Int64
	client  *http.Client
}

func newStateServer(t *testing.T) *stateServer {
	t.Helper()
	s := &stateServer{t: t}
	s.origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.arrived.Add(1)
		if _, password, _ := r.BasicAuth(); password != "right" {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	// Each reload leaves the idle connections of its reverse_proxy to their timeout.
	s.origin.Config.SetKeepAlivesEnabled(false)
	t.Cleanup(s.origin.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s.addr = ln.Addr().String()
	ln.Close()
	s.client = interruptionClient(false)
	t.Cleanup(func() { require.NoError(t, caddy.Stop()) })
	return s
}

// site returns a site block with the WAF in front of the origin.
func (s *stateServer) site(host, waf, handlers string) string {
	return fmt.Sprintf(`
http://%s:%s {
	coraza_waf {
		%s
	}
	%s
	reverse_proxy %s
}`, host, s.addr[strings.LastIndex(s.addr, ":")+1:], waf, handlers, s.origin.Listener.Addr())
}

func (s *stateServer) load(sites ...string) error {
	s.t.Helper()
	caddyfile := `{
	admin off
	persist_config off
	auto_https off
	order coraza_waf first
	servers {
		protocols h1 h2c
		trusted_proxies static private_ranges
	}
}` + strings.Join(sites, "")
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), nil)
	require.NoError(s.t, err)
	return caddy.Load(cfg, true)
}

func (s *stateServer) do(host, clientIP, password string) (int, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+s.addr+"/", nil)
	if err != nil {
		return 0, err
	}
	req.Host = host + s.addr[strings.LastIndex(s.addr, ":"):]
	req.Header.Set("X-Forwarded-For", clientIP)
	if password != "" {
		req.SetBasicAuth("user", password)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, res.Body)
	return res.StatusCode, err
}

func (s *stateServer) want(status int, host, clientIP, password string) {
	s.t.Helper()
	got, err := s.do(host, clientIP, password)
	require.NoError(s.t, err)
	require.Equal(s.t, status, got)
}

// stateOf returns the store with a name, or nil.
func stateOf(name string) *persistence.MemoryStore {
	var res *persistence.MemoryStore
	statePool.Range(func(key, value any) bool {
		if key == name {
			res = value.(pooledState).MemoryStore
		}
		return true
	})
	return res
}

func stateValue(name, key, variable string) string {
	store := stateOf(name)
	if store == nil {
		return ""
	}
	v, _ := store.Get(persistence.ID{Collection: "IP", Key: key}, variable)
	return v.Value
}

func wafWithState(state, rules string, blockSeconds int) string {
	return "directives `" + strings.ReplaceAll(rules, "BLOCK", strconv.Itoa(blockSeconds)) + "`\n" + state
}

func TestStateFailedLogins(t *testing.T) {
	for name, tc := range map[string]struct {
		h2c      bool
		options  string
		handlers string
	}{
		"HTTP/1.1 origin": {options: "state a"},
		"HTTP/2 origin":   {options: "state a", h2c: true},
		"basic_auth": {
			options:  "state a\ninspect_handler_errors",
			handlers: "basic_auth {\n user " + caddyBcryptRight + "\n}",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStateServer(t)
			s.client = interruptionClient(tc.h2c)
			require.NoError(t, s.load(s.site("a.test", wafWithState(tc.options, loginRules, 3), tc.handlers)))
			for range 10 {
				s.want(401, "a.test", stateClient, "")
			}
			for range 5 {
				s.want(401, "a.test", stateClient, "wrong")
			}
			blocked := time.Now()
			s.want(429, "a.test", stateClient, "wrong")
			s.want(429, "a.test", stateClient, "right")
			s.want(401, "a.test", stateClient, "")
			s.want(200, "a.test", stateClient2, "right")
			// Other rules, so another WAF
			require.NoError(t, s.load(s.site("a.test", wafWithState(tc.options, loginRules+"SecAction \"id:1,pass,nolog\"\n", 3), tc.handlers)))
			s.want(429, "a.test", stateClient, "right")
			time.Sleep(time.Until(blocked.Add(3 * time.Second)))
			s.want(200, "a.test", stateClient, "right")
		})
	}
	t.Run("basic_auth without inspect_handler_errors isn't seen", func(t *testing.T) {
		s := newStateServer(t)
		require.NoError(t, s.load(s.site("a.test", wafWithState("state a", loginRules, 3), "basic_auth {\n user "+caddyBcryptRight+"\n}")))
		for range 7 {
			s.want(401, "a.test", stateClient, "wrong")
		}
	})
	t.Run("DetectionOnly", func(t *testing.T) {
		s := newStateServer(t)
		require.NoError(t, s.load(s.site("a.test", wafWithState("state a", loginRules+"SecRuleEngine DetectionOnly\n", 60), "")))
		for range 7 {
			s.want(401, "a.test", stateClient, "wrong")
		}
		require.Equal(t, "1", stateValue("a", stateClient, "login_block"))
	})
}

func TestStateCounts(t *testing.T) {
	const counting = `
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.phase1=+1"
SecRule REMOTE_ADDR "@streq 198.51.100.1" "id:2,phase:1,deny,status:403,nolog"
SecRule REMOTE_ADDR "@streq 203.0.113.1" "id:3,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecAction "id:4,phase:5,pass,nolog,setvar:ip.phase5=+1"
`
	for _, h2c := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2c=%v", h2c), func(t *testing.T) {
			s := newStateServer(t)
			s.client = interruptionClient(h2c)
			require.NoError(t, s.load(s.site("a.test", wafWithState("state a", counting, 0), "")))
			var wg sync.WaitGroup
			for i := range 300 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ip := []string{stateClient, stateClient2, "203.0.113.1"}[i%3]
					want := []int{200, 403, 200}[i%3]
					if got, err := s.do("a.test", ip, "right"); err != nil || got != want {
						t.Errorf("%s: got %d, %v", ip, got, err)
					}
				}()
			}
			wg.Wait()
			// Phase 5 runs after the response has been sent.
			require.Eventually(t, func() bool { return stateValue("a", stateClient, "phase5") == "100" }, 5*time.Second, 10*time.Millisecond)
			require.Eventually(t, func() bool { return stateValue("a", stateClient2, "phase5") == "100" }, 5*time.Second, 10*time.Millisecond)
			for _, ip := range []string{stateClient, stateClient2, "203.0.113.1"} {
				require.Equal(t, "100", stateValue("a", ip, "phase1"), ip)
			}
			require.Empty(t, stateValue("a", "203.0.113.1", "phase5"), "a rule ran after ctl:ruleEngine=Off")
		})
	}
}

func TestStateSites(t *testing.T) {
	s := newStateServer(t)
	site := func(host, state string) string {
		return s.site(host, wafWithState(state, loginRules, 60), "")
	}
	// a and b have the same rules. b and c share a state on purpose.
	require.NoError(t, s.load(site("a.test", "state a"), site("b.test", "state shared"), site("c.test", "state shared")))
	for range 5 {
		s.want(401, "a.test", stateClient, "wrong")
	}
	s.want(429, "a.test", stateClient, "right")
	s.want(200, "b.test", stateClient, "right")
	for range 5 {
		s.want(401, "b.test", stateClient2, "wrong")
	}
	s.want(429, "c.test", stateClient2, "right")

	// Neither rules that don't parse nor a missing name change what runs.
	require.Error(t, s.load(s.site("a.test", wafWithState("state a", "SecRule nonsense\n", 60), "")))
	require.ErrorContains(t, s.load(site("a.test", "")), errStateRequired.Error())
	s.want(429, "a.test", stateClient, "right")
	refs, _ := statePool.References("a")
	require.Equal(t, 1, refs)

	// A site that goes away takes its state along.
	require.NoError(t, s.load(site("b.test", "state shared")))
	require.Nil(t, stateOf("a"))
	s.want(429, "b.test", stateClient2, "right")
	require.NoError(t, s.load(site("a.test", "state a"), site("b.test", "state shared")))
	s.want(200, "a.test", stateClient, "right")

	// Rules that only initialize a collection, as those of CRS, need no name.
	require.NoError(t, s.load(s.site("a.test", wafWithState("", "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}\"\n", 0), "")))
	require.Nil(t, stateOf("shared"))
}

func TestStateReloadUnderLoad(t *testing.T) {
	s := newStateServer(t)
	load := func(i int) {
		t.Helper()
		rules := fmt.Sprintf(`
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%%{REMOTE_ADDR},setvar:ip.requests=+1"
SecAction "id:2,phase:1,pass,nolog,setvar:tx.reload=%d"
`, i)
		require.NoError(t, s.load(s.site("a.test", wafWithState("state a", rules, 0), "")))
	}
	load(0)
	store := stateOf("a")
	measure := func() (int, uint64) {
		s.client.CloseIdleConnections()
		http.DefaultClient.CloseIdleConnections()
		time.Sleep(500 * time.Millisecond)
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return runtime.NumGoroutine(), m.HeapAlloc
	}
	reload := func(from, n int) {
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						// The origin counts what arrives, so a request that
						// fails in between is no difference.
						_, _ = s.do("a.test", stateClient, "right")
					}
				}
			}()
		}
		for i := range n {
			load(from + i)
		}
		close(stop)
		wg.Wait()
	}
	reload(1, 20)
	goroutines, heap := measure()
	reload(21, 100)
	goroutinesAfter, heapAfter := measure()

	require.Same(t, store, stateOf("a"))
	arrived := s.arrived.Load()
	require.Equal(t, strconv.FormatInt(arrived, 10), stateValue("a", stateClient, "requests"))
	refs, _ := statePool.References("a")
	require.Equal(t, 1, refs)
	t.Logf("%d requests, goroutines %d -> %d, heap %d KiB -> %d KiB", arrived, goroutines, goroutinesAfter, heap>>10, heapAfter>>10)
	require.LessOrEqual(t, goroutinesAfter, goroutines+10)
	require.Less(t, heapAfter, heap+8<<20)
}

func TestStateUnmarshalCaddyfile(t *testing.T) {
	m := &corazaModule{}
	require.NoError(t, m.UnmarshalCaddyfile(caddyfile.NewTestDispenser("coraza_waf {\n state shop\n inspect_handler_errors\n}")))
	require.Equal(t, "shop", m.State)
	require.True(t, m.InspectHandlerErrors)
	for _, line := range []string{"state", `state ""`, "state a b", "inspect_handler_errors on"} {
		require.Error(t, (&corazaModule{}).UnmarshalCaddyfile(caddyfile.NewTestDispenser("coraza_waf {\n "+line+"\n}")), line)
	}
}

// TestPoolKeyFields checks that the text of one field can't pass for another one: a site
// would get the WAF of another site.
func TestPoolKeyFields(t *testing.T) {
	keys := map[string]int{}
	modules := []*corazaModule{
		{},
		{LoadOWASPCRS: true, State: "a"},
		{Include: []string{"crs", "state", "a"}},
		{Include: []string{"crs\x00state\x00a"}},
		{LoadOWASPCRS: true},
		{Include: []string{"crs"}},
		{Directives: "crs"},
		{State: "a"},
		{Include: []string{"", "state", "a"}},
		{Include: []string{"state", "a"}},
		{Include: []string{"a", "state"}},
		{Directives: "a\x00b"},
		{Directives: "a", Include: []string{"b"}},
		{Directives: "\xff"},
		{Directives: "\xfe"},
		{Directives: "\ufffd"},
	}
	for i, m := range modules {
		key := m.computePoolKey()
		if j, ok := keys[key]; ok {
			t.Errorf("%+v and %+v share a key", modules[j], m)
		}
		keys[key] = i
	}
}

// lateError sets a status, writes nothing and returns an error.
type lateError struct{}

func (lateError) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.test_late_error", New: func() caddy.Module { return new(lateError) }}
}

func (*lateError) UnmarshalCaddyfile(*caddyfile.Dispenser) error { return nil }

func (lateError) ServeHTTP(w http.ResponseWriter, _ *http.Request, _ caddyhttp.Handler) error {
	w.WriteHeader(http.StatusOK)
	return caddyhttp.Error(http.StatusBadGateway, errors.New("too late"))
}

func init() {
	caddy.RegisterModule(lateError{})
	httpcaddyfile.RegisterHandlerDirective("test_late_error", func(httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		return lateError{}, nil
	})
}

// TestInspectHandlerErrors checks what the rules and the client see of an error that a
// handler returns.
func TestInspectHandlerErrors(t *testing.T) {
	const count = `
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
SecRule RESPONSE_STATUS "@unconditionalMatch" "id:2,phase:3,pass,nolog,setvar:ip.phase3=+1,setvar:ip.status=%{MATCHED_VAR}"
SecAction "id:3,phase:5,pass,nolog,setvar:ip.phase5=+1"
`
	const (
		basicAuth  = "basic_auth {\n user " + caddyBcryptRight + "\n}"
		errorPages = "handle_errors {\n respond \"page {err.status_code}\"\n}"
	)
	for name, tc := range map[string]struct {
		rules, handlers string
		options         string
		wantStatus      int
		wantBody        string
		wantChallenge   bool
		// seen is the status in phase 3, "" if it didn't run.
		seen string
	}{
		"basic_auth": {
			rules: count, options: "inspect_handler_errors", handlers: basicAuth + "\n" + errorPages,
			wantStatus: 401, wantBody: "page 401", wantChallenge: true, seen: "401",
		},
		"basic_auth without handle_errors": {
			rules: count, options: "inspect_handler_errors", handlers: basicAuth,
			wantStatus: 401, wantChallenge: true, seen: "401",
		},
		"basic_auth, denied in phase 3": {
			rules:   count + `SecRule RESPONSE_STATUS "@streq 401" "id:4,phase:3,deny,status:429,nolog"`,
			options: "inspect_handler_errors", handlers: basicAuth + "\n" + errorPages,
			wantStatus: 429, wantBody: "page 429", seen: "401",
		},
		"missing file": {
			rules: count, options: "inspect_handler_errors", handlers: "root * DIR\nroute {\n file_server\n}\n" + errorPages,
			wantStatus: 404, wantBody: "page 404", seen: "404",
		},
		"missing file, not inspected": {
			rules: count, handlers: "root * DIR\nroute {\n file_server\n}\n" + errorPages,
			wantStatus: 404, wantBody: "page 404",
		},
		"missing file, denied in phase 3": {
			rules:   count + `SecRule RESPONSE_STATUS "@streq 404" "id:4,phase:3,deny,status:403,nolog"`,
			options: "inspect_handler_errors", handlers: "root * DIR\nroute {\n file_server\n}\n" + errorPages,
			wantStatus: 403, wantBody: "page 403", seen: "404",
		},
		// The limit that the README describes: phase 3 ran for the status that was set,
		// and doesn't run again for the error.
		"a status, then an error": {
			rules: count, options: "inspect_handler_errors", handlers: "route {\n test_late_error\n}\n" + errorPages,
			wantStatus: 502, wantBody: "page 502", seen: "200",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStateServer(t)
			handlers := strings.ReplaceAll(tc.handlers, "DIR", t.TempDir())
			require.NoError(t, s.load(s.site("a.test", wafWithState("state a\n"+tc.options, tc.rules, 0), handlers)))
			req, err := http.NewRequest(http.MethodGet, "http://"+s.addr+"/missing", nil)
			require.NoError(t, err)
			req.Host = "a.test" + s.addr[strings.LastIndex(s.addr, ":"):]
			req.Header.Set("X-Forwarded-For", stateClient)
			req.SetBasicAuth("user", "wrong")
			res, err := s.client.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, res.StatusCode)
			require.Equal(t, tc.wantBody, string(body))
			require.Equal(t, tc.wantChallenge, res.Header.Get("WWW-Authenticate") != "")
			require.Eventually(t, func() bool { return stateValue("a", stateClient, "phase5") == "1" }, 5*time.Second, 10*time.Millisecond)
			require.Equal(t, tc.seen, stateValue("a", stateClient, "status"))
			runs := "1"
			if tc.seen == "" {
				runs = ""
			}
			require.Equal(t, runs, stateValue("a", stateClient, "phase3"))
			require.Zero(t, s.arrived.Load())
		})
	}
}
