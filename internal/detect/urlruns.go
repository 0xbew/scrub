package detect

import (
	"strings"

	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// --- long runs in a URL's path, and git object ids --------------------------------------------------------

// gitIDWords: the words before a git object id in prose: git log's `commit <id>`, a review reply's `Fixed in <id>`.
var gitIDWords = []string{"commit ", "fixed in "}

// runParts: the pieces of a long run (start to end, eq its padding) that are hidden: none when it is a git object id
// where prose names one, or a git host's link that names one; else the whole run.
func runParts(s string, start, end, eq int) [][2]int {
	if eq == 0 && vocab.IsGitID(s[start:end]) && gitIDInProse(s, start) {
		return nil
	}
	if eq == 0 && gitLink(s, start, end) {
		return nil
	}
	return [][2]int{{start, end}}
}

// gitLink: the run is a git host's URL path that names a git object id (`github.com/acme/widget/commit/<id>`), and
// every `/`-separated segment of the run is a word or such an id. A segment that is neither (a base64 value's piece,
// an unknown hex key) leaves the run whole.
func gitLink(s string, start, end int) bool {
	token := s[start:end]
	if !strings.Contains(token, "/") || strings.ContainsAny(token, `+\`) {
		return false
	}
	if !vocab.InGitHostURL(s, start) {
		return false
	}
	named := false
	prev := ""
	for lo := start; lo <= end; {
		hi := strings.IndexByte(s[lo:end], '/')
		if hi < 0 {
			hi = end
		} else {
			hi += lo
		}
		seg := s[lo:hi]
		switch {
		case vocab.GitIDInPath(prev, seg):
			named = true
		case seg != "" && !vocab.Wordlike(seg, vocab.IsPathSep):
			return false
		}
		prev = seg
		lo = hi + 1
	}
	return named
}

// gitIDInProse: the run at start follows `commit ` or `Fixed in ` (any case, perhaps a backtick between),
// standing as words, or is the second id of a compare range (`/compare/<id>...<id>`).
func gitIDInProse(s string, start int) bool {
	k := start
	if k > 0 && s[k-1] == '`' {
		k--
	}
	for _, w := range gitIDWords {
		lo := k - len(w)
		if lo >= 0 && lex.AsciiLower(s[lo:k]) == w && (lo == 0 || !isRunChar(s[lo-1])) {
			return true
		}
	}
	return secondCompareID(s, start)
}

// secondCompareID: the run at start follows `..` or `...` after a git object id in a git host's `/compare/` segment.
func secondCompareID(s string, start int) bool {
	k := start
	for _, dots := range []string{"...", ".."} {
		if strings.HasSuffix(s[:k], dots) {
			k -= len(dots)
			break
		}
	}
	if k == start {
		return false
	}
	for _, n := range []int{40, 64} {
		lo := k - n
		if lo >= 0 && vocab.IsGitID(s[lo:k]) && strings.HasSuffix(s[:lo], "/compare/") && vocab.InGitHostURL(s, lo) {
			return true
		}
	}
	return false
}
