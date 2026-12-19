package denylist

import (
	"regexp"
	"strings"

	"github.com/0xbew/scrub/internal/anchor"
	"github.com/0xbew/scrub/internal/lex"
)

// A literal's pattern opens with its first word, case-free, and reads no character outside its match, so its
// leftmost match from an offset is the first place its first word stands where the pattern matches from there: the
// pattern is tried there alone instead of read across the whole text.

// leadWord: a literal's first word, lowercased, and its pattern anchored at the text's start; the zero leadWord
// (a first word outside ASCII, whose case-free forms the regexp knows) scans with the pattern.
type leadWord struct {
	word     string
	anchored *regexp.Regexp
	folds    bool // word holds k or s, so a text anchor.Folds may hold a match where no word stands
}

func leadOf(literal string) leadWord {
	parts := strings.FieldsFunc(literal, isLiteralSep)
	if len(parts) == 0 || !lex.IsASCII(parts[0]) {
		return leadWord{}
	}
	return leadWord{
		word:     strings.ToLower(parts[0]),
		anchored: regexp.MustCompile(`^(?:` + literalPattern(literal) + `)`),
		folds:    strings.ContainsAny(strings.ToLower(parts[0]), "ks"),
	}
}

// forText: l for reading s, or the zero leadWord when s holds a character outside ASCII its case-free word may be
// written with (anchor.Folds).
func (l leadWord) forText(s string) leadWord {
	if l.folds && anchor.Folds(s) {
		return leadWord{}
	}
	return l
}

// next: the leftmost match of rx in s[at:], as rx.FindStringIndex finds it, in s's offsets; false when there is none.
// l is read for s (forText).
func (l leadWord) next(rx *regexp.Regexp, s string, at int) (int, int, bool) {
	if l.word == "" {
		m := rx.FindStringIndex(s[at:])
		if m == nil {
			return 0, 0, false
		}
		return at + m[0], at + m[1], true
	}
	for q := lex.IndexFold(s, l.word, at); q >= 0; q = lex.IndexFold(s, l.word, q+1) {
		if m := l.anchored.FindStringIndex(s[q:]); m != nil {
			return q, q + m[1], true
		}
	}
	return 0, 0, false
}
