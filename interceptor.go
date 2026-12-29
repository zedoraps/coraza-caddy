// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/corazawaf/coraza/v3/types"
)

// hijackerTracker wraps an http.Hijacker and tracks whether Hijack has been called.
type hijackerTracker struct {
	hijacker    http.Hijacker
	interceptor *rwInterceptor
}

// Hijack delegates to the underlying http.Hijacker and marks the interceptor
// as hijacked on success, so that response processing is skipped.
func (h *hijackerTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := h.hijacker.Hijack()
	if err != nil {
		return conn, rw, err
	}
	h.interceptor.isHijacked = true
	return conn, rw, nil
}

// hijackerOf returns the http.Hijacker reachable from w, unwrapping response
// writers that only expose it further down the chain, as caddy's
// ResponseWriterWrapper does.
func hijackerOf(w http.ResponseWriter) (http.Hijacker, bool) {
	for {
		if h, ok := w.(http.Hijacker); ok {
			return h, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
}

// Copied from https://github.com/corazawaf/coraza/blob/main/http/interceptor.go
// rwInterceptor intercepts the ResponseWriter, so it can track response size
// and returned status code.
type rwInterceptor struct {
	w                             http.ResponseWriter
	tx                            types.Transaction
	statusCode                    int
	proto                         string
	isWriteHeaderFlush            bool
	wroteHeader                   bool
	wroteBufferedBodyToDownstream bool
	isHijacked                    bool
	allowFlushing                 bool
	// headersBefore are the response headers set before the next handler
	// ran; on an interruption the headers are reset to them.
	headersBefore http.Header
}

// WriteHeader records the status code to be sent right before the moment
// the body is being written.
func (i *rwInterceptor) WriteHeader(statusCode int) {
	if i.wroteHeader || i.tx.IsInterrupted() {
		return
	}

	// An informational response such as 100 Continue comes before the final one,
	// which is the one to inspect.
	if statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols {
		i.w.WriteHeader(statusCode)
		return
	}

	for k, vv := range i.w.Header() {
		for _, v := range vv {
			i.tx.AddResponseHeader(k, v)
		}
	}
	addResponseSecrets(i.tx.ID(), i.w.Header())

	i.statusCode = statusCode

	if it := i.tx.ProcessResponseHeaders(statusCode, i.proto); it != nil {
		i.interrupt(it)
		return
	}

	// For WebSocket upgrades (101 Switching Protocols), flush the headers
	// immediately. The connection is about to be hijacked for bidirectional
	// communication and there will be no HTTP response body to process.
	if statusCode == http.StatusSwitchingProtocols {
		i.flushWriteHeader()
	}

	i.wroteHeader = true
	if !i.tx.IsResponseBodyAccessible() || !i.tx.IsResponseBodyProcessable() {
		// if the response body isn't accessible or processable we can already allow flushing
		// we need to set this flag before the first call to Flush()
		i.allowFlushing = true
	}
}

// inspectError runs the response header phase for an error response that a later
// middleware, usually the server, will write. The response is not written here.
func (i *rwInterceptor) inspectError(statusCode int) {
	if i.wroteHeader || i.isHijacked || i.tx.IsInterrupted() {
		return
	}
	for k, vv := range i.w.Header() {
		for _, v := range vv {
			i.tx.AddResponseHeader(k, v)
		}
	}
	addResponseSecrets(i.tx.ID(), i.w.Header())
	if it := i.tx.ProcessResponseHeaders(statusCode, i.proto); it != nil {
		i.interrupt(it)
	}
}

// inspectHandlerError passes the status of an error returned by the next handler
// to the interceptor ww.
func inspectHandlerError(ww http.ResponseWriter, err error) {
	statusCode := http.StatusInternalServerError
	var handlerErr caddyhttp.HandlerError
	if errors.As(err, &handlerErr) && handlerErr.StatusCode != 0 {
		statusCode = handlerErr.StatusCode
	}
	if i, ok := ww.(interface{ inspectError(int) }); ok {
		i.inspectError(statusCode)
	}
}

// overrideWriteHeader overrides the recorded status code
func (i *rwInterceptor) overrideWriteHeader(statusCode int) {
	i.statusCode = statusCode
}

// flushWriteHeader sends the status code to the delegate writers
func (i *rwInterceptor) flushWriteHeader() {
	if !i.isWriteHeaderFlush {
		i.w.WriteHeader(i.statusCode)
		i.isWriteHeaderFlush = true
	}
}

// interrupt handles an interruption raised in a response phase. Nothing is
// written here: the headers the next handler set (the upstream response's)
// are dropped, the rest of the response is discarded, and ServeHTTP answers
// the interruption the same way as one raised in a request phase, once the
// next handler has returned. That is only possible while nothing has been
// sent to the client; see responseStarted.
func (i *rwInterceptor) interrupt(*types.Interruption) {
	if i.responseStarted() {
		return
	}
	i.restoreHeaders()
}

// responseStarted reports whether the status line, and possibly part of the
// body, has already been sent to the client.
func (i *rwInterceptor) responseStarted() bool {
	return i.isWriteHeaderFlush
}

// restoreHeaders resets the response headers to those set before the next
// handler ran.
func (i *rwInterceptor) restoreHeaders() {
	i.cleanHeaders()
	for k, vv := range i.headersBefore {
		i.w.Header()[k] = vv
	}
}

// cleanHeaders removes all headers from the response
func (i *rwInterceptor) cleanHeaders() {
	for k := range i.w.Header() {
		i.w.Header().Del(k)
	}
}

// Write buffers the response body until the request body limit is reach or an
// interruption is triggered, this buffer is later used to analyse the body in
// the response processor.
// If the body isn't accessible or the mime type isn't processable, the response
// body is being writen to the delegate response writer directly.
func (i *rwInterceptor) Write(b []byte) (int, error) {
	if i.tx.IsInterrupted() {
		// if there is an interruption it must be from at least phase 4 and hence
		// WriteHeader or Write should have been called and hence the status code
		// has been flushed to the delegated response writer.
		//
		// We return the number of bytes as according to the interface io.Writer
		// if we don't return an error, the number of bytes written is len(p).
		// See https://pkg.go.dev/io#Writer
		return len(b), nil
	}

	if !i.wroteHeader {
		// if no header has been wrote at this point we aim to return 200
		i.WriteHeader(http.StatusOK)
	}

	if i.tx.IsResponseBodyAccessible() && i.tx.IsResponseBodyProcessable() && !i.wroteBufferedBodyToDownstream {
		// we only buffer the response body if we are going to access
		// to it, otherwise we just send it to the response writer.
		it, n, err := i.tx.WriteResponseBody(b)
		if it != nil {
			// ServeHTTP answers the interruption
			i.interrupt(it)
			// We return the number of bytes as according to the interface io.Writer
			// if we don't return an error, the number of bytes written is len(p).
			// See https://pkg.go.dev/io#Writer
			return len(b), nil
		}
		if err != nil || n == len(b) {
			return n, err
		}
		if err := i.writeBufferedResponseBodyToDownstream(); err != nil {
			return n, err
		}
		n2, err := i.w.Write(b[n:])
		return n + n2, err
	}

	// flush the status code before writing
	i.flushWriteHeader()

	// if response body isn't accesible or processable we write the response bytes
	// directly to the caller.
	return i.w.Write(b)
}

func (i *rwInterceptor) Header() http.Header {
	return i.w.Header()
}

func (i *rwInterceptor) ReadFrom(r io.Reader) (n int64, err error) {
	return io.Copy(struct{ io.Writer }{i}, r)
}

func (i *rwInterceptor) Flush() {
	if i.tx.IsInterrupted() {
		return
	}
	if !i.wroteHeader {
		i.WriteHeader(http.StatusOK)
	}

	if i.allowFlushing {
		if i.isWriteHeaderFlush {
			// only propagate flush if the headers have been flushed already.
			// ResponseController is used instead of an http.Flusher type
			// assertion because caddy wraps the response writer in types that
			// only expose the flusher further down the Unwrap chain.
			//nolint:bodyclose
			_ = http.NewResponseController(i.w).Flush()
		}

	}
}

func (i *rwInterceptor) writeBufferedResponseBodyToDownstream() error {
	if i.wroteBufferedBodyToDownstream {
		return nil
	}

	// we release the buffer
	reader, err := i.tx.ResponseBodyReader()
	if err != nil {
		i.overrideWriteHeader(http.StatusInternalServerError)
		i.flushWriteHeader()

		return caddyhttp.HandlerError{
			ID:         i.tx.ID(),
			StatusCode: http.StatusInternalServerError,
			Err:        fmt.Errorf("failed to release the response body reader: %v", err),
		}
	}

	// this is the last opportunity we have to report the resolved status code
	// as next step is write into the response writer (triggering a 200 in the
	// response status code.)
	i.flushWriteHeader()
	if _, err := io.Copy(i.w, reader); err != nil {
		return caddyhttp.HandlerError{
			ID:         i.tx.ID(),
			StatusCode: http.StatusInternalServerError,
			Err:        fmt.Errorf("failed to copy the response body: %v", err),
		}
	}

	i.wroteBufferedBodyToDownstream = true
	return nil
}

type responseWriter interface {
	http.ResponseWriter
	io.ReaderFrom
	http.Flusher
	responseStarted() bool
	inspectError(statusCode int)
}

var _ responseWriter = (*rwInterceptor)(nil)

// wrap wraps the interceptor into a response writer that also preserves
// the http interfaces implemented by the original response writer to avoid
// the observer effect. It also returns the response processor which takes care
// of the response body copyback from the transaction buffer.
//
// Heavily inspired in https://github.com/openzipkin/zipkin-go/blob/master/middleware/http/server.go#L218
func wrap(w http.ResponseWriter, r *http.Request, tx types.Transaction) (
	http.ResponseWriter,
	func(types.Transaction, *http.Request) error,
) { // nolint:gocyclo
	i := &rwInterceptor{w: w, tx: tx, proto: r.Proto, statusCode: 200, headersBefore: w.Header().Clone()}

	responseProcessor := func(tx types.Transaction, r *http.Request) error {
		// If the connection has been hijacked (e.g. WebSocket upgrade),
		// we must not attempt to write to the response writer anymore.
		if i.isHijacked {
			return nil
		}

		// We look for interruptions triggered at phase 3 (response headers)
		// and during writing the response body. If so, response status code
		// has been sent over the flush already.
		if tx.IsInterrupted() {
			return nil
		}

		if tx.IsResponseBodyAccessible() && tx.IsResponseBodyProcessable() && !i.wroteBufferedBodyToDownstream {
			if it, err := tx.ProcessResponseBody(); err != nil {
				i.overrideWriteHeader(http.StatusInternalServerError)
				i.flushWriteHeader()

				return caddyhttp.HandlerError{
					ID:         tx.ID(),
					StatusCode: http.StatusInternalServerError,
					Err:        err,
				}
			} else if it != nil {
				// ServeHTTP answers the interruption
				i.interrupt(it)
				return nil
			}

			return i.writeBufferedResponseBodyToDownstream()
		} else {
			i.allowFlushing = true
			i.flushWriteHeader()
		}

		return nil
	}

	var (
		hijacker, isHijacker = hijackerOf(i.w)
		pusher, isPusher     = i.w.(http.Pusher)
	)

	switch {
	case !isHijacker && isPusher:
		return struct {
			responseWriter
			http.Pusher
		}{i, pusher}, responseProcessor
	case isHijacker && !isPusher:
		return struct {
			responseWriter
			http.Hijacker
		}{i, &hijackerTracker{hijacker: hijacker, interceptor: i}}, responseProcessor
	case isHijacker && isPusher:
		return struct {
			responseWriter
			http.Hijacker
			http.Pusher
		}{i, &hijackerTracker{hijacker: hijacker, interceptor: i}, pusher}, responseProcessor
	default:
		return struct {
			responseWriter
		}{i}, responseProcessor
	}
}

// obtainStatusCodeFromInterruptionOrDefault returns the desired status code derived from the interruption
// on a "deny" or "redirect" action, or a default value.
func obtainStatusCodeFromInterruptionOrDefault(it *types.Interruption, defaultStatusCode int) int {
	switch it.Action {
	case "deny":
		statusCode := it.Status
		if statusCode == 0 {
			statusCode = 403
		}

		return statusCode
	case "redirect":
		// Coraza's redirect action only sets one of these, 302 by default.
		switch it.Status {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect:
			return it.Status
		}
		return http.StatusFound
	}

	return defaultStatusCode
}

// dropConnection ends the request without sending a response, the way
// Caddy's abort directive does: net/http closes the connection on HTTP/1.x
// and resets the stream on HTTP/2 and HTTP/3. It does not return.
func dropConnection() {
	panic(http.ErrAbortHandler)
}
