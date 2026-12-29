// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"container/heap"
	"slices"
	"strings"
	"sync"
)

// secretSet hides the secrets of a transaction. The client chooses how many
// there are, so a text is searched once for all of them (Aho-Corasick) and
// not once per secret. The result is that of replacing them one by one, the
// longest first.
type secretSet struct {
	secrets []string // longest first, no duplicates
	joins   bool     // see joinsRedacted

	build sync.Once // the fields below, when the first text is searched
	nodes []secretNode
	roots [256]int32 // the children of the root by their byte, 0 for none
}

// secretNode is a node of the trie of all secrets: the text on the way to it
// is the beginning of a secret.
type secretNode struct {
	first, end int32 // its children, sorted by label
	fail       int32 // the node of the longest other text that this one ends with
	found      int32 // the node of the longest secret that this text ends with, 0 for none
	secret     int32 // the index of the secret, if this text is one
	label      byte
}

func newSecretSet(secrets []string) *secretSet {
	s := &secretSet{secrets: slices.Compact(longestFirst(secrets))}
	// Nothing is replaced before the first secret.
	s.joins = len(s.secrets) > 1 && slices.ContainsFunc(s.secrets[1:], joinsRedacted)
	return s
}

// joinsRedacted reports whether a secret can match a text that contains
// (a part of) an earlier replacement, such as "Dabcdefgh" in
// "REDACTEDabcdefgh".
func joinsRedacted(secret string) bool {
	if strings.Contains(secret, redactedValue) || strings.Contains(redactedValue, secret) {
		return true
	}
	for i := 1; i < len(redactedValue); i++ {
		if strings.HasPrefix(secret, redactedValue[i:]) || strings.HasSuffix(secret, redactedValue[:i]) {
			return true
		}
	}
	return false
}

// add returns the set with more secrets: s itself if it has them all.
func (s *secretSet) add(secrets []string) *secretSet {
	for _, secret := range secrets {
		if _, ok := slices.BinarySearchFunc(s.secrets, secret, compareSecrets); !ok {
			return newSecretSet(append(secrets, s.secrets...))
		}
	}
	return s
}

// hide returns text with REDACTED in place of the secrets.
func (s *secretSet) hide(text string) string {
	if len(s.secrets) == 0 {
		return text
	}
	s.build.Do(s.buildNodes)

	// For each position the longest secret that ends there.
	var hits secretHits
	node := int32(0)
	for i := range len(text) {
		node = s.next(node, text[i])
		if found := s.nodes[node].found; found != 0 {
			hits = append(hits, secretHit{secret: s.nodes[found].secret, end: i + 1, node: found})
		}
	}
	if len(hits) == 0 {
		return text
	}
	if s.joins {
		// A replacement can lead to new hits.
		for _, secret := range s.secrets {
			text = strings.ReplaceAll(text, secret, redactedValue)
		}
		return text
	}

	// Take them in the order of the secrets, each from the left. One that
	// overlaps a taken one is gone. As no taken one is shorter, an overlap
	// covers the first or the last byte.
	taken := make([]bool, len(text))
	var cuts, missed []secretHit
	heap.Init(&hits)
	for len(hits) > 0 {
		secret := hits[0].secret
		length := len(s.secrets[secret])
		missed = missed[:0]
		for len(hits) > 0 && hits[0].secret == secret {
			hit := heap.Pop(&hits).(secretHit)
			if taken[hit.end-1] {
				continue
			}
			if taken[hit.end-length] {
				missed = append(missed, hit)
				continue
			}
			for i := hit.end - length; i < hit.end; i++ {
				taken[i] = true
			}
			cuts = append(cuts, hit)
		}
		// A shorter secret that ends at the same position may be left.
		for _, hit := range missed {
			if taken[hit.end-1] {
				continue
			}
			for hit.node != 0 && taken[hit.end-len(s.secrets[hit.secret])] {
				hit.node = s.nodes[s.nodes[hit.node].fail].found
				hit.secret = s.nodes[hit.node].secret
			}
			if hit.node != 0 {
				heap.Push(&hits, hit)
			}
		}
	}

	slices.SortFunc(cuts, func(a, b secretHit) int { return a.end - b.end })
	var out strings.Builder
	pos := 0
	for _, cut := range cuts {
		out.WriteString(text[pos : cut.end-len(s.secrets[cut.secret])])
		out.WriteString(redactedValue)
		pos = cut.end
	}
	out.WriteString(text[pos:])
	return out.String()
}

// next returns the node of the longest beginning of a secret that the text
// ends with, after node and one more byte.
func (s *secretSet) next(node int32, c byte) int32 {
	for node != 0 {
		n := &s.nodes[node]
		from, to := n.first, n.end
		for from < to {
			if middle := (from + to) / 2; s.nodes[middle].label < c {
				from = middle + 1
			} else {
				to = middle
			}
		}
		if from < n.end && s.nodes[from].label == c {
			return from
		}
		node = n.fail
	}
	return s.roots[c]
}

// buildNodes builds the trie level by level: the children of a node are next
// to each other, and fail and found refer to earlier nodes.
func (s *secretSet) buildNodes() {
	sorted := make([]int32, len(s.secrets))
	size := 1
	for i, secret := range s.secrets {
		sorted[i] = int32(i)
		size += len(secret)
	}
	slices.SortFunc(sorted, func(a, b int32) int { return strings.Compare(s.secrets[a], s.secrets[b]) })

	// The secrets that begin with the text of a node: a part of sorted.
	type span struct{ from, to, depth int32 }
	spans := append(make([]span, 0, size), span{to: int32(len(sorted))})
	s.nodes = append(make([]secretNode, 0, size), secretNode{})
	for n := 0; n < len(s.nodes); n++ {
		from, to, depth := spans[n].from, spans[n].to, spans[n].depth
		if len(s.secrets[sorted[from]]) == int(depth) {
			from++
		}
		s.nodes[n].first = int32(len(s.nodes))
		for from < to {
			first := s.secrets[sorted[from]]
			end := from + 1
			for end < to && s.secrets[sorted[end]][depth] == first[depth] {
				end++
			}
			id := int32(len(s.nodes))
			child := secretNode{label: first[depth]}
			if n == 0 {
				s.roots[child.label] = id
			} else {
				child.fail = s.next(s.nodes[n].fail, child.label)
			}
			if len(first) == int(depth)+1 {
				child.found, child.secret = id, sorted[from]
			} else {
				child.found = s.nodes[child.fail].found
			}
			s.nodes = append(s.nodes, child)
			spans = append(spans, span{from, end, depth + 1})
			from = end
		}
		s.nodes[n].end = int32(len(s.nodes))
	}
}

// secretHit is a secret that ends at a position of a text.
type secretHit struct {
	secret int32
	node   int32
	end    int
}

// secretHits is a heap: the first secret, and of the same the leftmost.
type secretHits []secretHit

func (h secretHits) Len() int      { return len(h) }
func (h secretHits) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h secretHits) Less(i, j int) bool {
	return h[i].secret < h[j].secret || h[i].secret == h[j].secret && h[i].end < h[j].end
}
func (h *secretHits) Push(hit any) { *h = append(*h, hit.(secretHit)) }
func (h *secretHits) Pop() any {
	last := len(*h) - 1
	hit := (*h)[last]
	*h = (*h)[:last]
	return hit
}
