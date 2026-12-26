// Package lex holds the lexer's extents, character classes, placeholders and diff rows, which every detector and the
// audit read.
package lex

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The lexer: where a value ends, decided in one place for every detector. Each function
// takes a reading's text and a start offset and returns an end offset (exclusive).

func IsSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// IsWordAt: Python's `\w` at s[i] (a letter, digit or `_` in any script).
func IsWordAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	if c < utf8.RuneSelf {
		return IsAlnumASCII(c) || c == '_'
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError {
		// A byte inside a multi-byte rune: judge the rune it belongs to.
		j := i
		for j > 0 && s[j]&0xC0 == 0x80 {
			j--
		}
		r, _ = utf8.DecodeRuneInString(s[j:])
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || unicode.Is(unicode.Mn, r) || unicode.IsNumber(r)
}

// WordBefore: Python's `\w` for the character ending just before i.
func WordBefore(s string, i int) bool {
	if i <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	if r < utf8.RuneSelf {
		return IsAlnumASCII(byte(r)) || r == '_'
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || unicode.IsNumber(r) || unicode.Is(unicode.Mn, r)
}

func IsNameChar(c byte) bool { return IsAlnumASCII(c) || c == '_' || c == '-' }

// ContAt: a line continuation (`\` then a line break) at i, and its length.
func ContAt(s string, i int) int {
	if i+1 < len(s) && s[i] == '\\' {
		if s[i+1] == '\n' {
			return 2
		}
		if s[i+1] == '\r' && i+2 < len(s) && s[i+2] == '\n' {
			return 3
		}
	}
	return 0
}

// RedirectionAmp reports whether the `&` at k is a shell redirection's (`2>&1`, `0<&-`, `&>f`), which ends no
// command, not one that runs the command before it in the background or joins two (`&&`).
func RedirectionAmp(s string, k int) bool {
	if k < 0 || k >= len(s) || s[k] != '&' {
		return false
	}
	return redirectionOperatorBefore(s, k) || (k+1 < len(s) && s[k+1] == '>')
}

// RedirectionPipe reports whether the `|` at k is a shell redirection's (`>|f`, which overwrites a file despite
// noclobber), which ends no command, not a pipe.
func RedirectionPipe(s string, k int) bool {
	return k >= 0 && k < len(s) && s[k] == '|' && redirectionOperatorBefore(s, k) && s[k-1] == '>'
}

// redirectionOperatorBefore: a `>` or `<` stands right before k, not escaped (`echo x \>|cmd` pipes into cmd; after
// `\\>` the backslashes escape each other and the `>` is real).
func redirectionOperatorBefore(s string, k int) bool {
	if k <= 0 || (s[k-1] != '>' && s[k-1] != '<') {
		return false
	}
	slashes := 0
	for j := k - 2; j >= 0 && s[j] == '\\'; j-- {
		slashes++
	}
	return slashes%2 == 0
}

func LineEnd(s string, i int) int {
	if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
		return i + j
	}
	return len(s)
}

func LineStart(s string, i int) int {
	return strings.LastIndexByte(s[:i], '\n') + 1
}

// LineIndex answers, for one text read at every colon of a long line, what would read back to the line's start
// each time. The line breaks and quotes are found once and then searched; a line's head is read once per line.
// Every call on one LineIndex passes the same text.
type LineIndex struct {
	at             [3][]int // where each of indexed's bytes stands, in order
	built          bool
	headLS, headTo int // the line HeadOnly last read: its start, and where its run of head bytes ends
	headSet        bool
}

const indexed = "\n\"'"

// LineStart is LineStart(s, i).
func (x *LineIndex) LineStart(s string, i int) int {
	at := x.positions(s, '\n')
	k, _ := slices.BinarySearch(at, i)
	if k == 0 {
		return 0
	}
	return at[k-1] + 1
}

// LineEnd is LineEnd(s, i).
func (x *LineIndex) LineEnd(s string, i int) int {
	at := x.positions(s, '\n')
	if k, _ := slices.BinarySearch(at, i); k < len(at) {
		return at[k]
	}
	return len(s)
}

// Count is strings.Count(s[i:j], string(b)).
func (x *LineIndex) Count(s string, b byte, i, j int) int {
	if strings.IndexByte(indexed, b) < 0 {
		return strings.Count(s[i:j], string(b))
	}
	at := x.positions(s, b)
	hi, _ := slices.BinarySearch(at, j)
	lo, _ := slices.BinarySearch(at, i)
	return hi - lo
}

// HeadOnly reports whether only blanks, diff markers and list dashes stand between the line start ls and q
// (strings.Trim(s[ls:q], " \t+-") == "").
func (x *LineIndex) HeadOnly(s string, ls, q int) bool {
	if !x.headSet || x.headLS != ls {
		j := ls
		for j < len(s) && strings.IndexByte(" \t+-", s[j]) >= 0 {
			j++
		}
		x.headLS, x.headTo, x.headSet = ls, j, true
	}
	return q <= x.headTo
}

func (x *LineIndex) positions(s string, b byte) []int {
	if !x.built {
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case indexed[0], indexed[1], indexed[2]:
				k := strings.IndexByte(indexed, s[i])
				x.at[k] = append(x.at[k], i)
			}
		}
		x.built = true
	}
	return x.at[strings.IndexByte(indexed, b)]
}

// dqEnd: a double-quoted part opening at i. Closed, it may span lines (escapes honoured);
// with no closing quote it runs to its line's end.
func dqEnd(s string, i int) int {
	if end, ok := closedDqEnd(s, i); ok {
		return end
	}
	// Unclosed: to the line end, an escaped line break continuing it.
	return unclosedDqEnd(s, i)
}

// closedDqEnd: just past the closing quote of the double-quoted part opening at i; false when it never closes
// (an escape as the text's last byte counts as unclosed).
func closedDqEnd(s string, i int) (int, bool) {
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			if j+1 >= len(s) {
				return 0, false
			}
			j = escapeEnd(s, j)
			continue
		}
		if c == '"' {
			return j + 1, true
		}
		j++
	}
	return 0, false
}

// unclosedDqEnd: where an unclosed double-quoted part opening at i stops: its line's end, or the text's
// last byte when that is an escape.
func unclosedDqEnd(s string, i int) int {
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			if j+1 >= len(s) {
				return j
			}
			j = escapeEnd(s, j)
			continue
		}
		if c == '\n' {
			return j
		}
		j++
	}
	return len(s)
}

// escapeEnd: just past the escape at j (a backslash with a byte after it); an escaped `\r` takes a `\n` after it too.
func escapeEnd(s string, j int) int {
	j += 2
	if s[j-1] == '\r' && j < len(s) && s[j] == '\n' {
		j++
	}
	return j
}

// SqEnd: a single-quoted part opening at i; no escapes. Closed it may span lines;
// unclosed it runs to the line end.
func SqEnd(s string, i int) int {
	if k := strings.IndexByte(s[i+1:], '\''); k >= 0 {
		return i + 1 + k + 1
	}
	return LineEnd(s, i+1)
}

// SqWordEnd returns the end of the `'` word at i: past its closing `'`, or at its line's end. It reads only to the first of
// the two, so the quotes of a long line do not each read to its end.
func SqWordEnd(s string, i int) int {
	k := strings.IndexAny(s[i+1:], "'\n")
	switch {
	case k < 0:
		return len(s)
	case s[i+1+k] == '\'':
		return i + 1 + k + 1
	default:
		return i + 1 + k
	}
}

// bareEnd: an unquoted part at i, or i if there is none. It keeps its read in steps (an escaped blank is a jump),
// and takes the kept read's end for a byte that read stood on.
func bareEnd(s string, i int, steps *Steps) int {
	if end, ok := steps.Ended(i); ok {
		return end
	}
	steps.Start(i)
	j := i
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			if j+1 < len(s) && (s[j+1] == ' ' || s[j+1] == '\t') {
				steps.Jump(j, j+2)
				j += 2
				continue
			}
			if ContAt(s, j) > 0 {
				break
			}
			j++
			continue
		}
		if IsSpaceByte(c) || c == '"' || c == '\'' {
			break
		}
		j++
	}
	return steps.End(j)
}

// ValueEnd: a shell word starting at i: quoted and bare parts glued, continuations
// before any part. Returns i when there is no word.
func ValueEnd(s string, i int) int {
	for {
		e := PartEnd(s, i)
		if e == i {
			return i
		}
		i = e
	}
}

// PartEnd returns the end of the part of a shell word glued at j (ValueEnd), past continuations before it, or j
// when none is. ValueEnd steps from part end to part end, so a WordRun of PartEnd keeps its reads.
func PartEnd(s string, j int) int { return PartEndSteps(s, j, nil) }

// PartEndSteps is PartEnd, keeping its last read of a bare part in bare (a nil bare keeps nothing), so the values
// that start inside one long bare part (`token=x&token=x&…`) read it once rather than once each.
func PartEndSteps(s string, j int, bare *Steps) int {
	k := j
	for {
		n := ContAt(s, k)
		if n == 0 {
			break
		}
		k += n
	}
	if k >= len(s) {
		return j
	}
	var e int
	switch s[k] {
	case '"':
		e = dqEnd(s, k)
	case '\'':
		e = SqEnd(s, k)
	default:
		e = bareEnd(s, k, bare)
	}
	if e <= k {
		return j
	}
	return e
}

// ValueEndFlow: an object literal's compact value (`{apiKey:"x"}`): quoted parts and
// characters other than space `,` `;` `}` `]`.
func ValueEndFlow(s string, i int) int { return ValueEndFlowSteps(s, i, nil) }

// ValueEndFlowSteps is ValueEndFlow, keeping its steps in steps (a quoted part is a jump).
func ValueEndFlowSteps(s string, i int, steps *Steps) int {
	steps.Start(i)
	j := i
	for j < len(s) {
		c := s[j]
		switch {
		case c == '"' || c == '\'':
			from := j
			if c == '"' {
				j = DqEndLine(s, j)
			} else {
				j = SqEndEsc(s, j)
			}
			steps.Jump(from, j)
		case IsSpaceByte(c) || c == ',' || c == ';' || c == '}' || c == ']':
			return steps.End(j)
		default:
			j++
		}
	}
	return steps.End(j)
}

// DqEndLine: `"(?:ESC|[^"\\\n])*"?`: to the closing quote or the line end.
func DqEndLine(s string, i int) int {
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			if j+1 >= len(s) {
				return j
			}
			j += 2
			if s[j-1] == '\r' && j < len(s) && s[j] == '\n' {
				j++
			}
			continue
		}
		if c == '"' {
			return j + 1
		}
		if c == '\n' {
			return j
		}
		j++
	}
	return j
}

// SqEndEsc: `'(?:ESC|[^'\\\n])*'?`, a dict's single-quoted string with escapes.
func SqEndEsc(s string, i int) int {
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			if j+1 >= len(s) {
				return j
			}
			j += 2
			if s[j-1] == '\r' && j < len(s) && s[j] == '\n' {
				j++
			}
			continue
		}
		if c == '\'' {
			return j + 1
		}
		if c == '\n' {
			return j
		}
		j++
	}
	return j
}

// SkipBlanks: spaces and tabs from i.
func SkipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// SkipBlanksConts: spaces, tabs and continuations from i.
func SkipBlanksConts(s string, i int) int {
	for i < len(s) {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		if n := ContAt(s, i); n > 0 {
			i += n
			continue
		}
		break
	}
	return i
}

// SkipSpaceConts: any whitespace (line breaks too) and continuations from i.
func SkipSpaceConts(s string, i int) int {
	for i < len(s) {
		if IsSpaceByte(s[i]) {
			i++
			continue
		}
		if n := ContAt(s, i); n > 0 {
			i += n
			continue
		}
		break
	}
	return i
}

func NextByte(s string, b byte, from int) int {
	if from >= len(s) {
		return -1
	}
	if k := strings.IndexByte(s[from:], b); k >= 0 {
		return from + k
	}
	return -1
}

// CrudeValue: the audit's own value extent at i: a quoted value to its closing quote on its
// line (or the line end), else a word to a space, a quote or `,` `;` `}` `]`.
func CrudeValue(s string, i int) (int, int) {
	if i >= len(s) {
		return i, i
	}
	switch s[i] {
	case '"':
		j := i + 1
		for j < len(s) && s[j] != '\n' {
			if s[j] == '\\' && j+1 < len(s) && s[j+1] != '\n' {
				j += 2
				continue
			}
			if s[j] == '"' {
				return i, j + 1
			}
			j++
		}
		return i, j
	case '\'', '`':
		q := s[i]
		j := i + 1
		for j < len(s) && s[j] != '\n' && s[j] != q {
			j++
		}
		if j < len(s) && s[j] == q {
			j++
		}
		return i, j
	}
	j := i
	for j < len(s) && !IsSpaceByte(s[j]) && s[j] != '"' && s[j] != '\'' {
		j++
	}
	return i, j
}
