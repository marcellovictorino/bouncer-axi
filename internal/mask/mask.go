// Package mask hides secret values in command output. It is best effort:
// split or otherwise transformed values can slip past, which is why classes
// disclose and irreversible return exit status only (VISION.md G1).
package mask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

const Replacement = "[masked]"

// MinLen is the shortest value masking can hide. A shorter one would match ordinary
// text all over the output, so Variants skips it and the broker refuses to return
// output from a rule that uses one.
const MinLen = 4

// Maskable reports whether Apply can hide v.
func Maskable(v string) bool { return len(v) >= MinLen }

// Variants lists the plain value and common encodings of it; none for a value
// too short to mask.
func Variants(v string) []string {
	if !Maskable(v) {
		return nil
	}
	b := []byte(v)
	out := []string{
		v,
		base64.StdEncoding.EncodeToString(b),
		base64.RawStdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b),
		base64.RawURLEncoding.EncodeToString(b),
		hex.EncodeToString(b),
		strings.ToUpper(hex.EncodeToString(b)),
		url.QueryEscape(v),
		reverse(v),
	}
	return out
}

// Apply replaces every variant of every value, longest first.
func Apply(s string, values []string) string {
	var all []string
	for _, v := range values {
		all = append(all, Variants(v)...)
	}
	sort.Slice(all, func(i, j int) bool { return len(all[i]) > len(all[j]) }) // longest first so a variant containing another is covered whole
	for _, v := range all {
		if v != "" {
			s = strings.ReplaceAll(s, v, Replacement)
		}
	}
	return s
}

// Fingerprint is a keyed hash of a value, so the audit can spot a leaked key
// without the ledger storing it.
func Fingerprint(key []byte, v string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
