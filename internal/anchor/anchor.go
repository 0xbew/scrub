// Package anchor finds a regular expression's matches by trying it only where one can start.
//
// Go's regexp reads a pattern that opens with `\b`, `^` in multi-line mode or a case-free word at every byte of the
// text. When a cheap search can list every offset where a match may start (where its leading word stands, say), the
// pattern need only be tried there: tried at each such offset in turn, with the byte before it read as context, and
// again from where a match ended, it finds the same leftmost-first, non-overlapping matches as a scan of the whole
// text.
package anchor

import (
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/0xbew/scrub/internal/lex"
)

// Regexp is a compiled pattern and a search that lists where its matches may start.
type Regexp struct {
	re     *regexp.Regexp
	first  *regexp.Regexp // the pattern at the text's start
	after  *regexp.Regexp // the pattern after exactly one character, read as context (`\b`, `(?m)^`)
	starts Starts
}

// Starts lists, in ascending order, every offset of s where a match may start; false when it cannot, and the whole
// text is read instead. A listed offset where no match starts is only wasted work.
type Starts func(s string) ([]int, bool)

// MustCompile compiles pattern, which must never match empty text, with the search that lists its starts (nil:
// the whole text is read, unless a caller passes its own to EachIndex).
func MustCompile(pattern string, starts Starts) *Regexp {
	return &Regexp{
		re:     regexp.MustCompile(pattern),
		first:  regexp.MustCompile(`^(?:` + pattern + `)`),
		after:  regexp.MustCompile(`^(?s:.)(?:` + pattern + `)`),
		starts: starts,
	}
}

// String is the pattern's source text.
func (x *Regexp) String() string { return x.re.String() }

// FindAllStringIndex is regexp's FindAllStringIndex.
func (x *Regexp) FindAllStringIndex(s string, n int) [][]int {
	return x.findAll(s, n, false)
}

// FindAllStringSubmatchIndex is regexp's FindAllStringSubmatchIndex.
func (x *Regexp) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return x.findAll(s, n, true)
}

// EachIndex calls emit with each match FindAllStringIndex finds, in order, until emit returns false, and then
// returns false. starts lists where the matches may start, in place of the search x was compiled with.
func (x *Regexp) EachIndex(s string, starts Starts, emit func(lo, hi int) bool) bool {
	return x.each(s, starts, false, func(m []int) bool { return emit(m[0], m[1]) })
}

func (x *Regexp) findAll(s string, n int, sub bool) [][]int {
	if n == 0 {
		return nil
	}
	var out [][]int
	x.each(s, x.starts, sub, func(m []int) bool {
		out = append(out, m)
		return n < 0 || len(out) < n
	})
	return out
}

// each calls emit with each match, its submatches too when sub, until emit returns false. The tries may read no
// more than readBudget bytes in all: a pattern that reads on past a start before failing, at many starts close
// together, would otherwise read the text once per start. Past the budget the rest is read in one scan.
func (x *Regexp) each(s string, starts Starts, sub bool, emit func(m []int) bool) bool {
	if starts == nil {
		return x.scan(s, 0, sub, emit)
	}
	at, ok := starts(s)
	if !ok || !contextual(s, at) {
		return x.scan(s, 0, sub, emit)
	}
	next := 0 // a match never starts before the end of the one before it
	budget := readBudget(len(s))
	for _, q := range at {
		if q < next {
			continue
		}
		m, read := x.at(s, q, sub)
		if m != nil {
			if !emit(m) {
				return false
			}
			next = m[1]
		}
		if budget -= read; budget < 0 {
			return x.scan(s, next, sub, emit)
		}
	}
	return true
}

// readBudget: what the tries may read in a text of n bytes: a few times the text, as a scan of it reads it once.
func readBudget(n int) int { return 4*n + 4096 }

// scan: each match from the first one that starts at or after from, read across the whole text. A whole-text scan
// finds the same matches in the same order, so those before from are the ones already emitted.
func (x *Regexp) scan(s string, from int, sub bool, emit func(m []int) bool) bool {
	var all [][]int
	if sub {
		all = x.re.FindAllStringSubmatchIndex(s, -1)
	} else {
		all = x.re.FindAllStringIndex(s, -1)
	}
	for _, m := range all {
		if m[0] >= from && !emit(m) {
			return false
		}
	}
	return true
}

// contextual: the byte before each start, read alone, is one whole character: it or the byte after it is ASCII
// (a byte at or above 0x80 before an ASCII byte is never part of a longer character).
func contextual(s string, starts []int) bool {
	for _, q := range starts {
		if q > 0 && s[q-1] >= utf8.RuneSelf && (q >= len(s) || s[q] >= utf8.RuneSelf) {
			return false
		}
	}
	return true
}

// at: the match that starts at q, its offsets in s, or nil; and how many bytes the try read.
func (x *Regexp) at(s string, q int, sub bool) ([]int, int) {
	re, from := x.first, 0
	if q > 0 {
		re, from = x.after, q-1
	}
	in := &counted{s: s[from:]}
	var m []int
	if sub {
		m = re.FindReaderSubmatchIndex(in)
	} else {
		m = re.FindReaderIndex(in)
	}
	if m == nil {
		return nil, in.read
	}
	for i := range m {
		if m[i] >= 0 {
			m[i] += from
		}
	}
	m[0] = q
	return m, in.read
}

// counted reads s one character at a time, as regexp reads a string, and counts the bytes read.
type counted struct {
	s    string
	read int
}

func (c *counted) ReadRune() (rune, int, error) {
	if c.read >= len(c.s) {
		return 0, 0, io.EOF
	}
	r, n := utf8.DecodeRuneInString(c.s[c.read:])
	c.read += n
	return r, n, nil
}

// Kelvin sign and long s: the two characters outside ASCII that case-fold to an ASCII letter (k and s).
const (
	Kelvin = "K"
	LongS  = "ſ"
)

// Folds reports whether s holds Kelvin or LongS, so a case-free word holding k or s may stand where its ASCII
// spelling does not.
func Folds(s string) bool { return strings.Contains(s, Kelvin) || strings.Contains(s, LongS) }

// Words lists where any of words stands in s, case-free (A-Z only) when fold; false when fold, a word holds k or s,
// and s holds a character that folds to one of them (Folds).
func Words(s string, fold bool, words ...string) ([]int, bool) {
	if fold && strings.ContainsAny(strings.Join(words, ""), "ks") && Folds(s) {
		return nil, false
	}
	var out []int
	for _, w := range words {
		for at := 0; ; at++ {
			k := index(s, w, at, fold)
			if k < 0 {
				break
			}
			out = append(out, k)
			at = k
		}
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

func index(s, w string, from int, fold bool) int {
	if fold {
		return lex.IndexFold(s, w, from)
	}
	if k := strings.Index(s[from:], w); k >= 0 {
		return from + k
	}
	return -1
}
