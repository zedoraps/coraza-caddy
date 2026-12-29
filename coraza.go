// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
	"go.uber.org/zap"
)

// wafPool is a process-global pool that allows WAF instances to be shared
// across Caddy config reloads. When two consecutive configs use the same
// WAF configuration and the files it was built from are unchanged, the pool
// returns the existing WAF instead of building a new one, saving both memory
// and CPU.
var wafPool = caddy.NewUsagePool()

// wafGenerations counts, per configuration, how often its WAF had to be built
// again because a file it was built from changed. The number is part of the
// pool key, so a config that still runs the old WAF keeps it until that config
// is cleaned up. An entry is removed together with the WAF it points to.
var wafGenerations = struct {
	sync.Mutex
	byConfig map[string]uint64
}{byConfig: map[string]uint64{}}

func init() {
	caddy.RegisterModule(corazaModule{})
	httpcaddyfile.RegisterHandlerDirective("coraza_waf", parseCaddyfile)
}

// pooledWAF wraps a coraza.WAF so it can be stored in a caddy.UsagePool.
// It implements caddy.Destructor so the pool can clean it up when all
// references are released.
type pooledWAF struct {
	waf coraza.WAF

	// files is what the WAF was built from, see fileTracker.
	files *fileTracker
	// configKey and generation give the pool key, see wafPoolKey.
	configKey  string
	generation uint64
}

func (p *pooledWAF) Destruct() error {
	var err error
	if c, ok := p.waf.(io.Closer); ok {
		if cerr := c.Close(); cerr != nil {
			err = fmt.Errorf("closing WAF: %w", cerr)
		}
	}
	p.waf = nil

	wafGenerations.Lock()
	if wafGenerations.byConfig[p.configKey] == p.generation {
		delete(wafGenerations.byConfig, p.configKey)
	}
	wafGenerations.Unlock()
	return err
}

// wafPoolKey returns the pool key of a generation of the WAF of a
// configuration. The first generation uses the configuration key as it is.
func wafPoolKey(configKey string, generation uint64) string {
	if generation == 0 {
		return configKey
	}
	return fmt.Sprintf("%s-%d", configKey, generation)
}

// corazaModule is a Web Application Firewall implementation for Caddy.
type corazaModule struct {
	// deprecated
	Include []string `json:"include"`

	Directives    string `json:"directives"`
	LoadOWASPCRS  bool   `json:"load_owasp_crs"`
	TxIDReqHeader string `json:"tx_id_req_header"`

	// RedactHeaders names request and response headers whose values are
	// replaced by REDACTED wherever the WAF writes them: in the audit
	// record and in the lines of matched rules. RedactURIs rewrites what
	// matches a regular expression in the same places and in the uri field
	// of the plugin's lines. See redact.go.
	RedactHeaders []string       `json:"redact_headers,omitempty"`
	RedactURIs    []URIRedaction `json:"redact_uris,omitempty"`

	// State names the persistent collections of the site. Modules with the
	// same name share them. See state.go.
	State string `json:"state,omitempty"`

	// InspectHandlerErrors runs the response header phase for an error that a
	// later handler returns instead of a response, as basic_auth does for a
	// wrong password.
	InspectHandlerErrors bool `json:"inspect_handler_errors,omitempty"`

	redaction *redaction
	store     *persistence.MemoryStore

	logger  *zap.Logger
	waf     coraza.WAF
	poolKey string
}

// CaddyModule returns the Caddy module information.
func (corazaModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.waf",
		New: func() caddy.Module { return new(corazaModule) },
	}
}

// Provision implements caddy.Provisioner.
func (m *corazaModule) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger(m)
	redaction, err := newRedaction(m.RedactHeaders, m.RedactURIs)
	if err != nil {
		return err
	}
	m.redaction = redaction
	if err := m.acquireState(); err != nil {
		return err
	}
	configKey := m.computePoolKey()

	wafGenerations.Lock()
	generation := wafGenerations.byConfig[configKey]
	wafGenerations.Unlock()

	// rebuilding is set once a pooled WAF was found to be built from other files
	rebuilding := false
	for ; ; generation++ {
		poolKey := wafPoolKey(configKey, generation)

		val, loaded, err := wafPool.LoadOrNew(poolKey, func() (caddy.Destructor, error) {
			waf, files, err := m.buildWAF()
			if err != nil {
				return nil, err
			}
			return &pooledWAF{waf: waf, files: files, configKey: configKey, generation: generation}, nil
		})
		if err != nil {
			if rebuilding {
				return fmt.Errorf("building a new WAF after a file changed: %w", err)
			}
			return err
		}
		pooled := val.(*pooledWAF)

		if loaded && pooled.files.changed() {
			// The WAF was built from other file contents. It stays with the
			// configs that still use it, this one moves to the next generation.
			if _, err := wafPool.Delete(poolKey); err != nil {
				return fmt.Errorf("releasing the WAF built from changed files: %w", err)
			}
			m.logger.Info("a file of the pooled WAF changed, not reusing it")
			rebuilding = true
			continue
		}

		wafGenerations.Lock()
		if wafGenerations.byConfig[configKey] < generation {
			wafGenerations.byConfig[configKey] = generation
		}
		wafGenerations.Unlock()

		m.poolKey = poolKey
		m.waf = pooled.waf
		if loaded {
			m.logger.Info("reusing existing WAF instance from pool")
		}
		return nil
	}
}

// buildWAF creates a new coraza.WAF from the module's configuration. The
// returned tracker knows every file on disk the WAF was built from.
func (m *corazaModule) buildWAF() (coraza.WAF, *fileTracker, error) {
	config := coraza.NewWAFConfig().
		WithErrorCallback(newErrorCb(m.logger)).
		WithDebugLogger(newLogger(m.logger))

	// Embedded files never change, so only the files read from disk are tracked.
	files := newFileTracker(mergefsio.OSFS)
	if m.LoadOWASPCRS {
		config = config.WithRootFS(mergefs.Merge(coreruleset.FS, corazaconf.FS, files))
	} else {
		config = config.WithRootFS(files)
	}

	if m.Directives != "" {
		config = config.WithDirectives(m.Directives)
	}

	if len(m.Include) > 0 {
		m.logger.Warn("'include' field is deprecated, please use the Include directive inside 'directives' field instead")
		for _, file := range m.Include {
			if strings.Contains(file, "*") {
				m.logger.Debug("Preparing to expand glob", zap.String("pattern", file))
				// we get files as expandables globs (with wildcard patterns)
				fs, err := files.Glob(file)
				if err != nil {
					return nil, nil, err
				}
				m.logger.Debug("Glob expanded", zap.String("pattern", file), zap.Strings("files", fs))
				for _, f := range fs {
					config = config.WithDirectivesFromFile(f)
				}
			} else {
				m.logger.Debug("File was not a pattern, compiling it", zap.String("file", file))
				config = config.WithDirectivesFromFile(file)
			}
		}
	}

	if m.store != nil {
		config = experimental.WAFConfigWithPersistence(config, m.store)
	}

	waf, err := coraza.NewWAF(config)
	if err != nil {
		return nil, nil, err
	}
	if err := m.checkState(waf); err != nil {
		if c, ok := waf.(io.Closer); ok {
			_ = c.Close()
		}
		return nil, nil, err
	}
	return waf, files, nil
}

// computePoolKey returns a deterministic key derived from the configuration
// fields that affect WAF construction. Two modules with identical configs
// will produce the same key, enabling WAF reuse across reloads.
func (m *corazaModule) computePoolKey() string {
	// The fields are quoted, so that a text in one can't pass for another field: a
	// site would get the WAF of another one. The order of the files counts, as rules
	// run in it. Sites with the same rules but another state need a WAF of their own.
	h := sha256.New()
	fmt.Fprintf(h, "%q %q %t %q", m.Directives, m.Include, m.LoadOWASPCRS, m.State)
	return fmt.Sprintf("coraza-waf-%x", h.Sum(nil))
}

// Validate implements caddy.Validator.
func (m *corazaModule) Validate() error {
	return nil
}

// Cleanup implements caddy.CleanerUpper.
func (m *corazaModule) Cleanup() error {
	_, err := wafPool.Delete(m.poolKey)
	return errors.Join(err, m.releaseState())
}

// interruptionError describes a WAF interruption. Caddy exposes the message as
// {http.error.message}, so error handlers can tell WAF blocks apart from
// application errors and see which rule fired.
func interruptionError(it *types.Interruption) error {
	return fmt.Errorf("interruption triggered by rule %d (%s)", it.RuleID, it.Action)
}

// isValidTxID reports whether s is acceptable as a transaction ID supplied by
// an upstream proxy. Coraza's concurrent audit log writer interpolates the
// transaction ID into a file path, so anything outside a conservative
// alphanumeric set is rejected to keep a spoofed header from escaping the
// audit log directory or forging log lines.
func isValidTxID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (m corazaModule) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	id := randomString(16)
	if header := strings.TrimSpace(m.TxIDReqHeader); header != "" {
		if candidate := strings.TrimSpace(r.Header.Get(header)); isValidTxID(candidate) {
			id = candidate
		}
	}

	// Registered before the transaction's logging below is deferred, so
	// that it ends after the audit record has been written.
	if m.redaction != nil {
		m.redaction.begin(id, r.Header)
		defer endRedaction(id)
	}

	tx := m.waf.NewTransactionWithID(id)
	defer func() {
		m.logDetectionOnlyViolation(r, tx)
		tx.ProcessLogging()
		if err := tx.Close(); err != nil {
			m.logger.Warn("Failed to close the transaction", zap.String("tx_id", tx.ID()), zap.Error(err))
		}
	}()

	// Early return, Coraza is not going to process any rule
	if tx.IsRuleEngineOff() {
		// response writer is not going to be wrapped, but used as-is
		// to generate the response
		return next.ServeHTTP(w, r)
	}

	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("http.transaction_id", id)

	server := r.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
	caddyhttp.PrepareRequest(r, repl, w, server)

	// ProcessRequest is just a wrapper around ProcessConnection, ProcessURI,
	// ProcessRequestHeaders and ProcessRequestBody.
	// It fails if any of these functions returns an error and it stops on interruption.
	if it, err := processRequest(tx, r); err != nil {
		return caddyhttp.HandlerError{
			StatusCode: http.StatusInternalServerError,
			ID:         tx.ID(),
			Err:        err,
		}
	} else if it != nil {
		m.logViolation(r, tx, it)
		return answerInterruption(w, tx, it)
	}

	ww, processResponse := wrap(w, r, tx)

	// We continue with the other middlewares by catching the response
	err := next.ServeHTTP(ww, r)
	if err == nil {
		err = processResponse(tx, r)
	} else if m.InspectHandlerErrors {
		inspectHandlerError(ww, err)
	}
	// The request phases did not interrupt, so any interruption now comes from
	// the response phases (3/4). The interceptor has discarded the response,
	// so it is answered like a request-phase interruption, unless part of the
	// response has already reached the client: then the response cannot be
	// replaced any more, and the connection is aborted so that the client
	// sees an incomplete response rather than a truncated one that looks
	// complete.
	if it := tx.Interruption(); it != nil {
		m.logViolation(r, tx, it)
		if responseStarted(ww) {
			dropConnection()
		}
		return answerInterruption(w, tx, it)
	}
	return err
}

// answerInterruption answers an interruption on a response of which nothing
// has been sent yet:
//   - deny returns a handler error with the interruption's status and the
//     transaction ID, so that handle_errors can render a page; without
//     handle_errors Caddy sends an empty response with that status.
//   - redirect writes the status and the Location header, like Caddy's redir;
//     a redirect is not an error to be rendered by handle_errors.
//   - drop aborts the request without a response.
func answerInterruption(w http.ResponseWriter, tx types.Transaction, it *types.Interruption) error {
	switch it.Action {
	case "drop":
		dropConnection()
	case "redirect":
		w.Header().Set("Location", it.Data)
		w.WriteHeader(obtainStatusCodeFromInterruptionOrDefault(it, http.StatusFound))
		return nil
	}
	return caddyhttp.HandlerError{
		StatusCode: obtainStatusCodeFromInterruptionOrDefault(it, http.StatusOK),
		ID:         tx.ID(),
		Err:        interruptionError(it),
	}
}

// responseStarted reports whether part of the response written through the
// interceptor ww has been sent to the client.
func responseStarted(ww http.ResponseWriter) bool {
	i, ok := ww.(interface{ responseStarted() bool })
	return ok && i.responseStarted()
}

func (m corazaModule) logViolation(r *http.Request, tx types.Transaction, it *types.Interruption) {
	client, _ := getClientAddress(r)
	m.logger.Error("WAF rule violation detected",
		zap.String("hostname", r.Host),
		zap.String("uri", redactText(tx.ID(), r.RequestURI)),
		zap.String("client_ip", client),
		zap.String("unique_id", tx.ID()),
		zap.Int("rule_id", it.RuleID),
		zap.String("action", it.Action),
	)
}

// detectionOnlyInterrupter is implemented by Coraza's transaction. The
// method is not part of the public types.Transaction interface (a TODO for
// Coraza v4), so it is reached by a type assertion.
type detectionOnlyInterrupter interface {
	DetectionOnlyInterruption() *types.Interruption
}

// logDetectionOnlyViolation logs the interruption a rule would have caused
// if the rule engine were On instead of DetectionOnly. It logs nothing when
// no rule would have interrupted, or when the transaction does not expose
// the would-be interruption.
func (m corazaModule) logDetectionOnlyViolation(r *http.Request, tx types.Transaction) {
	dt, ok := tx.(detectionOnlyInterrupter)
	if !ok {
		return
	}
	it := dt.DetectionOnlyInterruption()
	if it == nil {
		return
	}
	client, _ := getClientAddress(r)
	m.logger.Warn("WAF rule violation detected, not enforced (DetectionOnly)",
		zap.String("hostname", r.Host),
		zap.String("uri", redactText(tx.ID(), r.RequestURI)),
		zap.String("client_ip", client),
		zap.String("unique_id", tx.ID()),
		zap.Int("rule_id", it.RuleID),
		zap.String("action", it.Action),
		zap.Int("status", it.Status),
		zap.Bool("enforced", false),
	)
}

// Unmarshal Caddyfile implements caddyfile.Unmarshaler.
func (m *corazaModule) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.Err("expected token following filter")
	}
	m.Include = []string{}
	for d.NextBlock(0) {
		key := d.Val()
		switch key {
		case "load_owasp_crs":
			if d.NextArg() {
				return d.ArgErr()
			}
			m.LoadOWASPCRS = true
		case "directives", "include":
			var value string
			if !d.Args(&value) {
				// not enough args
				return d.ArgErr()
			}

			if d.NextArg() {
				// too many args
				return d.ArgErr()
			}

			switch key {
			case "include":
				m.Include = append(m.Include, value)
			case "directives":
				m.Directives = value
			}
		case "redact_header":
			names := d.RemainingArgs()
			if len(names) == 0 {
				return d.ArgErr()
			}
			m.RedactHeaders = append(m.RedactHeaders, names...)
		case "redact_uri":
			var pattern, replacement string
			if !d.Args(&pattern, &replacement) {
				return d.ArgErr()
			}
			if d.NextArg() {
				return d.ArgErr()
			}
			m.RedactURIs = append(m.RedactURIs, URIRedaction{Pattern: pattern, Replacement: replacement})
		case "inspect_handler_errors":
			if d.NextArg() {
				return d.ArgErr()
			}
			m.InspectHandlerErrors = true
		case "state":
			if !d.AllArgs(&m.State) {
				return d.ArgErr()
			}
			if m.State == "" {
				return d.Err("state needs a name")
			}
		case "tx_id_req_header":
			var value string
			if !d.Args(&value) {
				// not enough args
				return d.ArgErr()
			}

			if d.NextArg() {
				// too many args
				return d.ArgErr()
			}

			m.TxIDReqHeader = value
		default:
			return d.Errf("invalid key %q", key)
		}
	}

	return nil
}

// parseCaddyfile unmarshals tokens from h into a new Middleware.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m corazaModule
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return m, err
}

func newErrorCb(logger *zap.Logger) func(types.MatchedRule) {
	return func(mr types.MatchedRule) {
		logMsg := redactRuleLine(mr.TransactionID(), mr.ErrorLog(), mr.Rule().Raw())
		fields := matchedRuleFields(mr)
		switch mr.Rule().Severity() {
		case types.RuleSeverityEmergency,
			types.RuleSeverityAlert,
			types.RuleSeverityCritical,
			types.RuleSeverityError:
			logger.Error(logMsg, fields...)
		case types.RuleSeverityWarning:
			logger.Warn(logMsg, fields...)
		case types.RuleSeverityNotice:
			logger.Info(logMsg, fields...)
		case types.RuleSeverityInfo:
			logger.Info(logMsg, fields...)
		case types.RuleSeverityDebug:
			logger.Debug(logMsg, fields...)
		default:
			logger.Warn(logMsg, fields...)
		}
	}
}

// matchedRuleFields returns the details of a matched rule as structured log
// fields, so that a log consumer does not have to parse the ModSecurity-style
// message. Field names follow the "WAF rule violation detected" entry where
// they overlap (rule_id, uri, client_ip, unique_id). Matched variables are
// listed by name only; their values may hold request data.
func matchedRuleFields(mr types.MatchedRule) []zap.Field {
	rule := mr.Rule()
	matched := make([]string, 0, len(mr.MatchedDatas()))
	for _, md := range mr.MatchedDatas() {
		name := md.Variable().Name()
		if key := md.Key(); key != "" {
			name += ":" + key
		}
		matched = append(matched, name)
	}
	return []zap.Field{
		zap.Int("rule_id", rule.ID()),
		zap.String("rule_msg", redactMessage(mr.TransactionID(), mr.Message(), rule.Raw())),
		zap.String("rule_data", redactText(mr.TransactionID(), mr.Data())),
		zap.String("severity", rule.Severity().String()),
		zap.Strings("tags", rule.Tags()),
		zap.Int("phase", int(rule.Phase())),
		zap.String("file", rule.File()),
		zap.Int("line", rule.Line()),
		zap.String("rev", rule.Revision()),
		zap.String("ver", rule.Version()),
		zap.Int("maturity", rule.Maturity()),
		zap.Int("accuracy", rule.Accuracy()),
		zap.Strings("matched_vars", matched),
		zap.Bool("disruptive", mr.Disruptive()),
		zap.String("uri", redactText(mr.TransactionID(), mr.URI())),
		zap.String("client_ip", mr.ClientIPAddress()),
		zap.String("server_ip", mr.ServerIPAddress()),
		zap.String("unique_id", mr.TransactionID()),
	}
}

// Interface guards
var (
	_ caddy.Provisioner           = (*corazaModule)(nil)
	_ caddy.Validator             = (*corazaModule)(nil)
	_ caddy.CleanerUpper          = (*corazaModule)(nil)
	_ caddyhttp.MiddlewareHandler = (*corazaModule)(nil)
	_ caddyfile.Unmarshaler       = (*corazaModule)(nil)
)
