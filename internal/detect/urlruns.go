package detect

import (
	"slices"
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
	if eq == 0 && (gitLink(s, start, end) || postLink(s, start, end)) {
		return nil
	}
	return [][2]int{{start, end}}
}

// gitLink: the run stands in a code host's link that names a git object id (vocab.GitLinkIDs:
// `https://github.com/acme/widget/commit/<id>`), and every other `/`-separated segment of the run is a word. A segment
// that is neither (a base64 value's piece, an unknown hex key) leaves the run whole.
func gitLink(s string, start, end int) bool {
	if !linkRun(s[start:end]) {
		return false
	}
	ids := vocab.GitLinkIDs(s, start, end)
	if len(ids) == 0 {
		return false
	}
	return otherSegmentsAreWords(s, start, end, func(lo, hi int) bool { return slices.Contains(ids, [2]int{lo, hi}) })
}

// postLink: the run stands in a public post's permalink (vocab.PostLinks: `https://x.com/<handle>/status/<id>`), and
// every `/`-separated segment of the run outside the link's path is a word. The path is kept whatever its handle
// reads like: a handle of 15 characters at most and an id of digits are each too short or too plain to hide alone.
func postLink(s string, start, end int) bool {
	if !linkRun(s[start:end]) {
		return false
	}
	links := vocab.PostLinks(s, start, end)
	if len(links) == 0 {
		return false
	}
	return otherSegmentsAreWords(s, start, end, func(lo, hi int) bool {
		return slices.ContainsFunc(links, func(l vocab.PostLink) bool { return l.Path[0] <= lo && hi <= l.Path[1] })
	})
}

// linkRun: a run that can stand in a link's path: it holds a `/`, and no `+` or continuation, which no link's path
// segment does.
func linkRun(token string) bool {
	return strings.Contains(token, "/") && !strings.ContainsAny(token, `+\`)
}

// otherSegmentsAreWords: every `/`-separated segment of s[start:end] is either one kept(lo, hi) names or a word.
func otherSegmentsAreWords(s string, start, end int, kept func(lo, hi int) bool) bool {
	for lo := start; lo <= end; {
		hi := strings.IndexByte(s[lo:end], '/')
		if hi < 0 {
			hi = end
		} else {
			hi += lo
		}
		if seg := s[lo:hi]; seg != "" && !kept(lo, hi) && !vocab.Wordlike(seg, vocab.IsPathSep) {
			return false
		}
		lo = hi + 1
	}
	return true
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

// secondCompareID: the run at start is the second id of a code host's compare range (`/compare/<id>...<id>`).
func secondCompareID(s string, start int) bool {
	k := start
	for k < len(s) && lex.IsAlnumASCII(s[k]) {
		k++
	}
	return slices.Contains(vocab.GitLinkIDs(s, start, k), [2]int{start, k})
}
