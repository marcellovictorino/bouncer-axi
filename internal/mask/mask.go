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
	"strings"
)

const Replacement = "[masked]"

// Variants lists the plain value and common encodings of it.
func Variants(v string) []string {
	if len(v) < 4 {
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
	for i := range all { // longest first so a variant containing another is covered whole
		for j := i + 1; j < len(all); j++ {
			if len(all[j]) > len(all[i]) {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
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
