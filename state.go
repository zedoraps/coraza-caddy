// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"errors"

	"github.com/caddyserver/caddy/v2"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
)

// statePool holds the persistent collections (IP, GLOBAL, SESSION, USER) by the
// name given with the state subdirective. They outlive the WAF: a reload builds
// the new config before it cleans up the old one, so the state is released only
// when no config names it any more.
var statePool = caddy.NewUsagePool()

// pooledState is a store that can be kept in a caddy.UsagePool. It has no
// resources but memory.
type pooledState struct {
	*persistence.MemoryStore
}

func (pooledState) Destruct() error { return nil }

var errStateRequired = errors.New("a rule changes a persistent collection (setvar or expirevar on IP, GLOBAL, SESSION or USER): " +
	"add 'state <name>' to coraza_waf, with a name of its own for each site, to keep the collections across reloads")

// acquireState takes a reference to the state of the module, if it has a name.
// Cleanup releases it, also if Provision fails.
func (m *corazaModule) acquireState() error {
	if m.State == "" {
		return nil
	}
	val, _, err := statePool.LoadOrNew(m.State, func() (caddy.Destructor, error) {
		return pooledState{persistence.NewMemoryStore(persistence.MemoryOptions{})}, nil
	})
	if err != nil {
		return err
	}
	m.store = val.(pooledState).MemoryStore
	return nil
}

// releaseState gives the reference back. It leaves the module as it is, since
// requests may still be running.
func (m *corazaModule) releaseState() error {
	if m.store == nil {
		return nil
	}
	_, err := statePool.Delete(m.State)
	return err
}

// checkState returns an error if the rules of waf need a state that has no name.
// Without one, each reload would lift all blocks.
func (m *corazaModule) checkState(waf coraza.WAF) error {
	if m.store != nil {
		return nil
	}
	if w, ok := waf.(experimental.WAFWithPersistence); ok && w.UsesPersistence() {
		return errStateRequired
	}
	return nil
}
