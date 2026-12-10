package reading

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/lex"
)

// A diff pasted into plain text (a PR body, a prompt, a chat message) keeps each row's mark (`+`, `-`) at its line's
// start, or behind a prefix when the diff is quoted, indented or on a list's items, where the file it shows has none: a statement continued onto the next row (`+    ?? "…"`) or a list joined
// to the next row's (`+cmd += ["…"]`) reads as broken by the marks. Its sides are read as ScrubDiff reads a diff's:
// each side's rows without their marks, the other side's rows left out.

// maxRowLevels: how many levels of diff marks the sides drop: a diff, and a diff quoted in a diff (`++`, `+-`).
const maxRowLevels = 2

// withRows: out with the sides (rowSides) of each of its readings that is not joined, each not seen before (and
// marked seen), and theirs in turn, up to maxRowLevels. A reading that reads `+` as a space is left out unless a
// reading percent-encodes a byte (`%0A`, or `&#37;0A` read as HTML): then it may be a form body, whose rows are written
// `%0A%2B…` and open only once decoded. Otherwise nothing in it was percent-decoded: the reading it came from holds the
// same rows with `+` kept and has their sides, and reading both would read every diff's sides a second time, only its
// `+` turned to spaces.
func withRows(out []*Reading, seen map[string]bool) []*Reading {
	form := slices.ContainsFunc(out, func(r *Reading) bool { return !r.Pct && hasPercentEscape(r.Text) })
	level := out
	for range maxRowLevels {
		var next []*Reading
		for _, r := range level {
			if r.Joined || r.Pct && !form {
				continue
			}
			for _, side := range r.rowSides() {
				if !seen[side.Text] {
					seen[side.Text] = true
					next = append(next, side)
				}
			}
		}
		out = append(out, next...)
		level = next
	}
	return out
}

// hasPercentEscape: s holds `%` and two hex digits.
func hasPercentEscape(s string) bool {
	for i := strings.IndexByte(s, '%'); i >= 0 && i+2 < len(s); i = lex.NextByte(s, '%', i+1) {
		if _, ok := unhex(s[i+1]); ok {
			if _, ok := unhex(s[i+2]); ok {
				return true
			}
		}
	}
	return false
}

// rowSides: the sides of the diff rows in r (rowLinesOf), each without its rows' prefixes and marks: the lines that
// are no row with the `+` rows, and with the `-` rows. One side when every row has the same mark (a list's `-` items,
// an added file), none when no line is a row.
func (r *Reading) rowSides() []*Reading {
	lines := rowLinesOf(r.Text)
	plus := slices.ContainsFunc(lines, func(l rowLine) bool { return l.mark == '+' })
	minus := slices.ContainsFunc(lines, func(l rowLine) bool { return l.mark == '-' })
	switch {
	case plus && minus:
		return []*Reading{r.side(lines, '-'), r.side(lines, '+')}
	case plus || minus:
		return []*Reading{r.side(lines, 0)}
	}
	return nil
}

// side: r with each row marked other left out whole, line break and all, and every other line from its from.
func (r *Reading) side(lines []rowLine, other byte) *Reading {
	s := r.Text
	d := r.derive(r.Kind)
	for _, l := range lines {
		if l.mark != 0 && l.mark == other {
			continue
		}
		for j := l.from; j < l.end; j++ {
			d.emit(s[j], j, j+1)
		}
	}
	return d.done()
}

// rowLine: a line read as a pasted diff's: where its text starts (from) and its line ends (end, past the break), its
// mark (0 when it is no row), and its prefix (linePrefix) with the diff mark it stands before, if any.
type rowLine struct {
	start, pre, from, end int
	mark, cand            byte
}

// rowLinesOf: the lines of s read as a pasted diff's; nil when no line's prefix stands before a diff's mark. A row's
// text starts past its prefix and mark. A diff's rows share one prefix and its context rows open with a blank after
// it, so a line whose prefix is that prefix and a blank, then more, is a context row (contextRows): its text, an
// indented flag, a YAML item or a doc comment's `*` when it opens with one, starts past the diff's prefix. A line
// holding only a prefix (`>`, an empty quoted row) starts past it. Any other line starts where it does.
func rowLinesOf(s string) []rowLine {
	if !hasRowMark(s) {
		return nil
	}
	var lines []rowLine
	for i := 0; i < len(s); {
		l := rowLine{start: i, end: min(lex.LineEnd(s, i)+1, len(s))}
		l.pre = linePrefix(s, i)
		if markAt(s, l.pre) {
			l.cand = s[l.pre]
		}
		lines = append(lines, l)
		i = l.end
	}
	ctx := make([]int, len(lines)) // past the diff's prefix, for a context row (-1: none)
	for k := range ctx {
		ctx[k] = -1
	}
	contextRows(s, lines, ctx, false)
	contextRows(s, lines, ctx, true)
	for k := range lines {
		l := &lines[k]
		switch {
		case ctx[k] >= 0:
			l.from = ctx[k]
		case l.cand != 0:
			l.mark, l.from = l.cand, l.pre+1
		case onlyPrefix(s, *l):
			l.from = l.pre
		default:
			l.from = l.start
		}
	}
	return lines
}

// RowAt reports whether the line that starts at i in s has a diff's mark behind its prefix (`+`, `> +`, `    -`): a
// pasted diff's row, which Of reads in its sides without the mark.
func RowAt(s string, i int) bool { return markAt(s, linePrefix(s, i)) }

// hasRowMark: a line of s has a diff's mark behind its prefix.
func hasRowMark(s string) bool {
	for i := 0; i < len(s); i = lex.LineEnd(s, i) + 1 {
		if markAt(s, linePrefix(s, i)) {
			return true
		}
	}
	return false
}

// markAt: a diff's mark, `+` or `-`, stands at i in s.
func markAt(s string, i int) bool {
	return i < len(s) && (s[i] == '+' || s[i] == '-')
}

// onlyPrefix: l holds its prefix and nothing more but its line break.
func onlyPrefix(s string, l rowLine) bool {
	return strings.TrimSpace(s[l.pre:l.end]) == ""
}

// contextRows: marks in ctx each line whose prefix is the prefix of the nearest row above it (below it, when up), a
// blank and maybe more: a context row. A line that is no row and not such a line (a hunk header, prose) ends the diff;
// a line holding only a prefix (an empty context row, `>`) does not.
func contextRows(s string, lines []rowLine, ctx []int, up bool) {
	var prefix string
	open := false
	for n := range lines {
		k := n
		if up {
			k = len(lines) - 1 - n
		}
		l := lines[k]
		p := s[l.start:l.pre]
		switch {
		case open && len(p) > len(prefix) && strings.HasPrefix(p, prefix) && (p[len(prefix)] == ' ' || p[len(prefix)] == '\t'):
			if ctx[k] < 0 {
				ctx[k] = l.start + len(prefix)
			}
		case l.cand != 0:
			prefix, open = p, true
		case !onlyPrefix(s, l):
			open = false
		}
	}
}

// linePrefix: the prefix opening the line that starts at i in s, before a diff's mark or the line's text: blanks, `>`
// quote marks and list markers, for a diff pasted as a Markdown blockquote (`> +`, `> > +`), indented as a code block
// or a list item's text (`    +`), or on a list's items (`* +`, `1. +`, and `- +` once the list's `-` is read as a
// mark). It returns where the prefix ends.
func linePrefix(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '>':
			i++
		default:
			k := lex.ListMarkerEnd(s, i)
			if k == i {
				return i
			}
			i = k
		}
	}
	return i
}
