// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSecretSetCost hides the values of 20,000 cookies in 4 MB of text. One
// search per value takes many seconds, one search for all of them does not.
func TestSecretSetCost(t *testing.T) {
	r, err := newRedaction([]string{"Cookie"}, nil)
	require.NoError(t, err)
	var cookies []string
	for i := range 20000 {
		cookies = append(cookies, fmt.Sprintf("a=aaaa%06x", i))
	}
	set := newSecretSet(r.secretsIn(http.Header{"Cookie": {strings.Join(cookies, "; ")}}))
	line := strings.Repeat("a rule and its data, ", 100) + "aaaa00001f"

	start := time.Now()
	for range 2000 {
		require.True(t, strings.HasSuffix(set.hide(line), ", REDACTED"))
	}
	require.Less(t, time.Since(start), 3*time.Second)
}

// TestSecretSetEqualsOneByOne compares the search for all secrets with the
// definition of the result: the secrets replaced one by one, longest first, by
// a character that no secret has. That becomes REDACTED at the end.
func TestSecretSetEqualsOneByOne(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	text := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[random.Intn(len(alphabet))]
		}
		return string(b)
	}
	// Few letters make secrets that overlap and contain each other.
	alphabets := []string{"a", "ab", "abc", "ab\x00\xff", "aä", "abD", "abRE", "REDACT"}
	hidden := 0
	for range 300000 {
		alphabet := alphabets[random.Intn(len(alphabets))]
		secrets := make([]string, random.Intn(8))
		for i := range secrets {
			secrets[i] = text(alphabet, 1+random.Intn(7))
		}
		set := newSecretSet(secrets)
		s := text(alphabet, random.Intn(40))
		want := s
		for _, secret := range set.secrets {
			want = strings.ReplaceAll(want, secret, "*")
		}
		want = strings.ReplaceAll(want, "*", redactedValue)
		if got := set.hide(s); got != want {
			t.Fatalf("%q without %q is %q, want %q", s, set.secrets, got, want)
		}
		if want != s {
			hidden++
		}
	}
	require.Greater(t, hidden, 100000)
}

// TestSecretSetGrowth sends all pieces of REDACTED as secrets, each as the
// value of a Cookie header. A byte of the text may become one REDACTED.
func TestSecretSetGrowth(t *testing.T) {
	r, err := newRedaction([]string{"Cookie"}, nil)
	require.NoError(t, err)
	var pieces []string
	for i := range redactedValue {
		for j := i + 1; j <= len(redactedValue); j++ {
			pieces = append(pieces, redactedValue[i:j])
		}
	}
	text := "Attack DETECTED"
	require.LessOrEqual(t, len(newSecretSet(r.secretsIn(http.Header{"Cookie": pieces})).hide(text)), len(text)*len(redactedValue))
}
