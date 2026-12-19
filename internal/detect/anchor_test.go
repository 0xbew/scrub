package detect

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/0xbew/scrub/internal/anchor"
)

// Guards: a pattern edited without its start search (a new alternative SQLKeyRx's words miss, say) finds fewer
// matches than the whole-text scan it replaced, and the value after it goes out. The expected value is Go's regexp
// reading the whole text.
func FuzzAnchoredPatternsMatchTheScan(f *testing.F) {
	for _, s := range []string{
		"x secrets set NAME --body v", "Secret SET k", "ſecret set k", "a eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl b",
		"ENV TOKEN v\n  + ENV X_KEY y", "setx API_KEY v", "SET PASSWORD FOR u@h = 'x'", "identified by 'pw'",
		"IDENTIFIED WITH plugin BY 'x'", "a:\n  key: |\n    v\n", "- \"pw\": >-2 # c\r\n", "machine h login u password p",
		"é machine h", "x.default p", "\xffdefault h", "\u212aey: |\n", "default\tx",
		// Tries that read to the end at many starts: past the read budget the rest is one scan.
		"a eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl " + strings.Repeat("-eyJ", 5000) + " eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
	} {
		f.Add(s)
	}
	patterns := map[string]*anchor.Regexp{"secretSet": secretSetRx, "jwt": jwtRx, "env": EnvRx, "sqlKey": SQLKeyRx,
		"identifiedBy": IdentifiedByRx, "blockHead": blockHeadRx, "netrcHead": netrcHead}
	scans := map[string]*regexp.Regexp{}
	for name, x := range patterns {
		scans[name] = regexp.MustCompile(x.String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		for name, x := range patterns {
			if got, want := x.FindAllStringSubmatchIndex(s, -1), scans[name].FindAllStringSubmatchIndex(s, -1); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s in %q: got %v, the scan finds %v", name, s, got, want)
			}
		}
	})
}
