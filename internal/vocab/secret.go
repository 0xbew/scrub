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

// gitIDSegments: the path segments a git host writes a commit, tree or blob id after (GitHub's and GitLab's).
var gitIDSegments = lex.SetOf("commit", "commits", "blob", "tree", "compare")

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

// GitIDInPath reports whether seg is a git object id in a URL path whose segment before it (prev) names one (`/commit/<id>`).
func GitIDInPath(prev, seg string) bool { return gitIDSegments[prev] && IsGitID(seg) }

// maxURLLookback bounds the walk back from a run to its URL's `://`, so a long line of runs stays linear.
const maxURLLookback = 2048

// InGitHostURL reports whether the text at start stands in the host or path of a URL whose host names a git forge.
func InGitHostURL(s string, start int) bool {
	host, ok := urlHost(s, start)
	return ok && gitHost(host)
}

// urlHost: the host of the URL the text at start stands in, its port left out: walking back over the characters a
// host and path are written in reaches `<scheme>://` before anything else (a blank, a quote, a query's `?`, `=` or
// `&`, userinfo's `@`). False when it does not.
func urlHost(s string, start int) (string, bool) {
	floor := max(start-maxURLLookback, 0)
	for k := start; k > floor; k-- {
		c := s[k-1]
		if c == '/' && k >= 4 && s[k-3:k] == "://" {
			if !lex.IsLowerASCII(s[k-4]) && !lex.IsUpperASCII(s[k-4]) {
				return "", false
			}
			host := s[k:]
			if e := strings.IndexAny(host, "/:"); e >= 0 {
				host = host[:e]
			}
			return host, true
		}
		if !lex.IsAlnumASCII(c) && strings.IndexByte("/.-_~%:", c) < 0 {
			return "", false
		}
	}
	return "", false
}

// gitHost: a host whose labels name a git forge: one starting `git` (github.com, gitlab.example.com, git.example.com,
// gitea.example.com), or Bitbucket's or Codeberg's.
func gitHost(host string) bool {
	for label := range strings.SplitSeq(lex.AsciiLower(host), ".") {
		if strings.HasPrefix(label, "git") || label == "bitbucket" || label == "codeberg" {
			return true
		}
	}
	return false
}
