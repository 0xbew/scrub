package tokens

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/0xbew/scrub/internal/lex"
)

// scanShortOptionRx: the regexp blankShortOptions reads as, the scan's own.
var scanShortOptionRx = regexp.MustCompile(`(?:^|[\s'"=(])(-[A-Za-z])[A-Za-z0-9]`)

func scanBlankShortOptions(s string) string {
	b := []byte(s)
	for _, m := range scanShortOptionRx.FindAllStringSubmatchIndex(s, -1) {
		b[m[2]], b[m[2]+1] = ' ', ' '
	}
	return string(b)
}

// Guards: a format whose matches can start where its key search does not look (a regenerated tokens.json with a new
// shape of format), or a short option the blanking misreads, finds fewer matches than the whole-text scan, and the
// token goes out. The expected value is
// Go's regexp reading each whole reading, gated on the key as before.
func FuzzTokenSpansMatchTheScan(f *testing.F) {
	for _, s := range []string{
		"ghp_aB3dE5gH7jK9mN1pQrStUvWxYz0123456789", "x-dghp_aB3dE5gH7jK9mN1pQrStUvWxYz012345678", // gitleaks:allow (synthetic)
		"9876543210:AAbcdefghijklmnopqrstuvwxyz0123456789_-", "abc8Q~abcdefghijklmnopqrstuvwxyz0123456789",
		"0123456789abcdefABCDEF0123456789-abcdef01-abcdef0123", "ABCDEFGHIJKLMN.atlasv1.abcdefghijklmnopqrstuvwxyz",
		"clo\u212aars_abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnop", "\\nghp_aB3dE5gH7jK9mN1pQrStUvWxYz0123456789", // gitleaks:allow (synthetic)
		"EAAACaGFfdDaG340A6eH8_8dgA", "sk-proj-abc\\\ndefghijklmnopqrstuvwxyzABCDEFGH", "$2b$12$abcdefghijklmnopqrstuv", // gitleaks:allow (synthetic)
	} {
		f.Add(s)
	}
	scans := make([]*regexp.Regexp, len(tokenFormats))
	for i, tf := range tokenFormats {
		scans[i] = regexp.MustCompile(tf.rx.String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		var got, want [][2]int
		TokenSpans(s, func(lo, hi int) { got = append(got, [2]int{lo, hi}) })
		lowered := lex.AsciiLower(s)
		readings := []string{s, blankEscapes(s), scanBlankShortOptions(s)}
		for i, tf := range tokenFormats {
			if !strings.Contains(lowered, tf.key) {
				continue
			}
			for k, r := range readings {
				if k > 0 && r == s {
					continue
				}
				for _, m := range scans[i].FindAllStringIndex(r, -1) {
					want = append(want, [2]int{m[0], m[1]})
				}
			}
		}
		hashSpans(s, func(lo, hi int) { want = append(want, [2]int{lo, hi}) })
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("in %q: got %v, the scan finds %v", s, got, want)
		}
		if HasToken(s) != (len(want) > 0) {
			t.Fatalf("HasToken(%q) = %v, the scan finds %v", s, len(want) == 0, want)
		}
	})
}
