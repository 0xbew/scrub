package vocab

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/0xbew/scrub/internal/lex"
)

// --- the value classifier -------------------------------------------------------------

const (
	minSecretChars    = 16
	maxMixedPartChars = 20
)

var (
	wordPartRx  = regexp.MustCompile(`^(?:\d+|\d+(?:[a-z]+|[A-Z]+|[a-z]*(?:[A-Z][a-z]{2,})+)|(?:[a-z]+|[A-Z]+|[a-z]*(?:[A-Z][a-z]{2,})+)(?:\d+(?:[a-z]{3,}|[A-Z]{3,}|(?:[A-Z][a-z]{2,})+)?)?)$`)
	shortPartRx = regexp.MustCompile(`^(?:[a-z0-9]*|[A-Z0-9]+|[A-Z][a-z]+)$`)
)

func isValueSep(r rune) bool { return strings.ContainsRune("-_./:@+=,;()[]{}\\", r) }

func IsPathSep(r rune) bool { return r == '/' || r == '_' }

func splitRuns(text string, sep func(rune) bool) []string {
	// re.split keeps empty strings at the ends and between nothing; a run of separators is one split.
	var parts []string
	start := 0
	inSep := false
	for i, r := range text {
		if sep(r) {
			if !inSep {
				parts = append(parts, text[start:i])
				inSep = true
			}
		} else if inSep {
			start = i
			inSep = false
		}
	}
	if inSep {
		parts = append(parts, "")
	} else {
		parts = append(parts, text[start:])
	}
	return parts
}

func isAlphaStr(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

func isDigitStr(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func Wordlike(text string, sep func(rune) bool) bool {
	for _, part := range splitRuns(text, sep) {
		if lex.RuneLen(part) <= 3 {
			if !shortPartRx.MatchString(part) {
				return false
			}
			continue
		}
		if !wordPartRx.MatchString(part) {
			return false
		}
		if lex.RuneLen(part) > maxMixedPartChars && !isAlphaStr(part) {
			return false
		}
	}
	return true
}

func hasDigitAndAlpha(s string) bool {
	d, a := false, false
	for _, r := range s {
		if unicode.IsDigit(r) {
			d = true
		} else if unicode.IsLetter(r) {
			a = true
		}
	}
	return d && a
}

// LooksSecret reports whether a value with no name to vouch for it is random-looking text
// of 16 or more characters.
func LooksSecret(value string) bool {
	value = strings.Trim(value, "\"'")
	if lex.RuneLen(value) < minSecretChars || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if !hasDigitAndAlpha(value) {
		return false
	}
	return strings.IndexFunc(value, isValueSep) < 0 || !Wordlike(value, isValueSep)
}

func keepUnlessSecret(name, value string) bool {
	return !IsCredentialName(name) && !LooksSecret(value)
}

// --- git object ids -----------------------------------------------------------------------

// IsGitID reports whether t is a full git object id as git writes it: 40 (SHA-1) or 64 (SHA-256) lower-case hex digits.
func IsGitID(t string) bool {
	if len(t) != 40 && len(t) != 64 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if !lex.IsDigitASCII(t[i]) && (t[i] < 'a' || t[i] > 'f') {
			return false
		}
	}
	return true
}

// gitLinkRx: a public code host's link that names a git object id, the whole URL from its scheme: no port, no
// userinfo, no other host. Group 1 is the segment before the id, 2 the id, 3 a compare range's second id. A link in any
// other form, on a self-hosted forge or on a host merely named like one (`acme.github.io`), does not match, so its ids
// stay hidden.
var gitLinkRx = regexp.MustCompile(`https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/` +
	`(?:[A-Za-z0-9._-]+/){1,4}(commit|commits|blob|tree|compare)/([0-9a-f]{40}(?:[0-9a-f]{24})?)` +
	`(?:\.\.\.?([0-9a-f]{40}(?:[0-9a-f]{24})?))?`)

// maxLinkLookback bounds how far before a run a link's scheme may stand, so the search per run stays bounded.
const maxLinkLookback = 2048

// GitLinkIDs returns the git object ids in s[lo:hi] that a code host's link names (gitLinkRx), as spans of s. The link must
// open the text or follow a blank, `(`, `<`, a quote, `[` or a backtick, and its last id must end the text or be
// followed by a blank or one of `/#?)>"'].,;:!` or a backtick, so a URL glued into another one's path or query
// (`/https://`, `=https://`), or an id glued to more of a value, is no link.
func GitLinkIDs(s string, lo, hi int) [][2]int {
	from := max(lo-maxLinkLookback, 0)
	var ids [][2]int
	for _, m := range gitLinkRx.FindAllStringSubmatchIndex(s[from:hi], -1) {
		start, last := from+m[0], from+m[5]
		if m[6] >= 0 {
			if s[from+m[2]:from+m[3]] != "compare" {
				continue
			}
			last = from + m[7]
		}
		if !linkOpens(s, start) || !linkCloses(s, last) {
			continue
		}
		for _, g := range [][2]int{{m[4], m[5]}, {m[6], m[7]}} {
			if g[0] >= 0 && from+g[0] >= lo {
				ids = append(ids, [2]int{from + g[0], from + g[1]})
			}
		}
	}
	return ids
}

// --- a public post's permalink -------------------------------------------------------------

// postLinkRx: an X (Twitter) post's permalink, the whole URL from its scheme: no port, no userinfo, no other host.
// Group 1 is the path from the handle to the id, 2 the id. A handle is 1 to 15 letters, digits and `_` (X's own
// limit) and the id is decimal, a 64-bit snowflake at most, so neither piece is one the long-run rule hides standing
// alone. A link in any other form (no scheme, another host, a longer handle, a letter in the id) does not match.
var postLinkRx = regexp.MustCompile(`https?://(?:www\.|mobile\.)?(?:x|twitter)\.com/` +
	`((?:i/web|[A-Za-z0-9_]{1,15})/status/([0-9]{1,19}))`)

// PostLink is a post permalink PostLinks finds: Path spans the handle (or `i/web`) through the id, ID the id.
type PostLink struct{ Path, ID [2]int }

// PostLinks returns the post permalinks (postLinkRx) whose path lies in s[lo:hi], as spans of s. As in GitLinkIDs,
// the link must open the text or follow a blank, `(`, `<`, a quote, `[` or a backtick, and its id must end the text
// or be followed by a blank or one of `/#?)>"'].,;:!` or a backtick.
func PostLinks(s string, lo, hi int) []PostLink {
	from := max(lo-maxLinkLookback, 0)
	var links []PostLink
	for _, m := range postLinkRx.FindAllStringSubmatchIndex(s[from:hi], -1) {
		link := PostLink{Path: [2]int{from + m[2], from + m[3]}, ID: [2]int{from + m[4], from + m[5]}}
		if link.Path[0] < lo || !linkOpens(s, from+m[0]) || !linkCloses(s, link.ID[1]) {
			continue
		}
		links = append(links, link)
	}
	return links
}

func linkOpens(s string, i int) bool {
	return i == 0 || lex.IsSpaceByte(s[i-1]) || strings.IndexByte("(<\"'[`", s[i-1]) >= 0
}

func linkCloses(s string, i int) bool {
	return i == len(s) || lex.IsSpaceByte(s[i]) || strings.IndexByte("/#?)>\"'].,;:!`", s[i]) >= 0
}
