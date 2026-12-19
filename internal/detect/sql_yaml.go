package detect

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/anchor"
	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// EnvRx matches a Dockerfile ENV or a Windows setx line, and the name it sets.
var EnvRx = anchor.MustCompile(`(?im)(?:^[ \t+-]*ENV|\bsetx)[ \t]+([A-Za-z0-9_-]+)[ \t]+`, envStarts)

// envStarts: where EnvRx may match: the start of a line whose blanks, `+` and `-` run to an ENV, and each setx.
func envStarts(s string) ([]int, bool) {
	envs, _ := anchor.Words(s, true, "env")
	setx, ok := anchor.Words(s, true, "setx")
	if !ok {
		return nil, false
	}
	var out []int
	for _, k := range envs {
		q := k
		for q > 0 && strings.IndexByte(" \t+-", s[q-1]) >= 0 {
			q--
		}
		if q == 0 || s[q-1] == '\n' {
			out = append(out, q)
		}
	}
	out = append(out, setx...)
	slices.Sort(out)
	return slices.Compact(out), true
}

func (c *Scan) envLines() {
	s := c.S
	for _, m := range EnvRx.FindAllStringSubmatchIndex(s, -1) {
		if !vocab.IsCredentialName(s[m[2]:m[3]]) {
			continue
		}
		v := m[1]
		if v >= len(s) || s[v] == '=' || lex.IsSpaceByte(s[v]) {
			continue
		}
		c.hideValue(v, lex.LineEnd(s, v))
	}
}

// SQLKeyRx matches a SQL statement's PASSWORD or IDENTIFIED BY, up to the value after it.
var SQLKeyRx = anchor.MustCompile(`(?i)\b(?:PASSWORD(?:[ \t]+FOR[ \t]+\S+[ \t]*=)?|IDENTIFIED(?:[ \t]+WITH[ \t]+\w+)?[ \t]+BY(?:[ \t]+VALUES)?)\s+`,
	func(s string) ([]int, bool) { return anchor.Words(s, true, "password", "identified") })

// IdentifiedByRx matches IDENTIFIED BY, up to the value after it.
var IdentifiedByRx = anchor.MustCompile(`(?i)\bIDENTIFIED[ \t]+BY[ \t]+`, func(s string) ([]int, bool) { return anchor.Words(s, true, "identified") })

func (c *Scan) sql() {
	s := c.S
	for _, m := range SQLKeyRx.FindAllStringIndex(s, -1) {
		v := m[1]
		if v >= len(s) {
			continue
		}
		c.sqlValueAt(v)
	}
	for _, m := range IdentifiedByRx.FindAllStringIndex(s, -1) {
		c.identifiedByValueAt(m[1])
	}
}

// sqlValueAt: the value after a SQL key at v: the non-empty body of a quoted string (`'...'`,
// `"..."`, `E'...'`, `N'...'`) or of a dollar-quoted one, closed on its line.
func (c *Scan) sqlValueAt(v int) {
	s := c.S
	j := v
	if s[j] == 'E' || s[j] == 'e' || s[j] == 'N' || s[j] == 'n' {
		if j+1 < len(s) && s[j+1] == '\'' {
			j++
		}
	}
	switch {
	case s[j] == '\'' || s[j] == '"':
		q := s[j]
		k := sqlQuoteEnd(s, j, q)
		if k >= len(s) || s[k] != q || k <= j+1 {
			return
		}
		if lex.SeparatorOnly(s[j+1:k]) && k+1 < len(s) && !lex.IsSpaceByte(s[k+1]) {
			c.separatorPair(j, k, q)
			return
		}
		c.hideValue(j+1, k)
	case strings.HasPrefix(s[j:], "$$"):
		k := strings.Index(s[j+2:lex.LineEnd(s, j+2)], "$$")
		if k > 0 {
			c.hideValue(j+2, j+2+k)
		}
	}
}

// separatorPair: a separator-only string [j, k] with text glued to its closing quote. As a quoted name's closing quote
// and its value's opening one (`password ": "x"`), the value is the string the second opens, closed on its line; one
// that does not close (`": "x` at the line's end, `'::';`) goes whole, with the separator; a separator after it
// (`'=>', 'x'`) leaves the first string the value.
func (c *Scan) separatorPair(j, k int, q byte) {
	s := c.S
	e := sqlQuoteEnd(s, k, q)
	switch {
	case e >= len(s) || s[e] != q:
		c.hideValue(j+1, e)
	case lex.SeparatorOnly(s[k+1 : e]):
		c.hideValue(j+1, k)
	default:
		c.hideValue(k+1, e)
	}
}

// sqlQuoteEnd: the closing quote q of the string opened at j, a doubled q read as one, or
// where its line ends.
func sqlQuoteEnd(s string, j int, q byte) int {
	k := j + 1
	for k < len(s) && s[k] != '\n' {
		if s[k] == q {
			if k+1 < len(s) && s[k+1] == q {
				k += 2
				continue
			}
			break
		}
		k++
	}
	return k
}

// identifiedByValueAt: the bare word after an `IDENTIFIED BY` that ends at v, unless it is the
// word `VALUES` or `PASSWORD`.
func (c *Scan) identifiedByValueAt(v int) {
	s := c.S
	if (lex.UpperHasPrefix(s[v:], "VALUES") && !lex.IsWordAt(s, v+6)) || (lex.UpperHasPrefix(s[v:], "PASSWORD") && !lex.IsWordAt(s, v+8)) {
		return
	}
	e := v
	for e < len(s) && !lex.IsSpaceByte(s[e]) && strings.IndexByte(";'\"$", s[e]) < 0 {
		e++
	}
	c.hideValue(v, e)
}

var blockHeadRx = anchor.MustCompile(`(?im)^([+-]?)([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_-]+)["']?[ \t]*:[ \t]*(?:[!&]\S*[ \t]+)*[|>][-+0-9]*[ \t]*(?:#[^\r\n]*)?\r?\n`,
	blockHeadStarts)

// blockHeadStarts: where blockHeadRx may match: the start of each line that holds a `:` and a `|` or `>`.
func blockHeadStarts(s string) ([]int, bool) {
	var out []int
	for lo := 0; lo < len(s); {
		end := lex.LineEnd(s, lo)
		if line := s[lo:end]; strings.IndexByte(line, ':') >= 0 && strings.ContainsAny(line, "|>") {
			out = append(out, lo)
		}
		lo = end + 1
	}
	return out, true
}

// blockScalars: a YAML block scalar under a credential's name: every line after it indented
// deeper than the name's line.
func (c *Scan) blockScalars() {
	s := c.S
	for _, h := range blockHeadRx.FindAllStringSubmatchIndex(s, -1) {
		if !vocab.IsCredentialName(s[h[6]:h[7]]) {
			continue
		}
		marker := s[h[2]:h[3]]
		pos := h[1]
		following := s[pos:lex.LineEnd(s, pos)]
		if marker != "" && !strings.HasPrefix(following, marker) {
			marker = ""
		}
		line := s[h[0]:h[1]][len(marker):]
		depth := len(line) - len(strings.TrimLeft(line, " \t"))
		if end := blockScalarEnd(s, pos, marker, depth); end > h[1] {
			c.hideValue(h[1], end)
		}
	}
}

// blockScalarEnd: the end of the last non-blank line, from pos on, of a block scalar whose
// lines carry marker and sit deeper than depth; pos when there is none.
func blockScalarEnd(s string, pos int, marker string, depth int) int {
	end := pos
	for pos < len(s) {
		le := lex.LineEnd(s, pos)
		ln := strings.TrimRight(s[pos:le], "\r")
		if marker != "" && !strings.HasPrefix(ln, marker) {
			break
		}
		body := ln[len(marker):]
		if strings.TrimSpace(body) != "" {
			if len(body)-len(strings.TrimLeft(body, " \t")) <= depth {
				break
			}
			end = le
		}
		pos = le + 1
	}
	return end
}

func hasWordChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if lex.IsWordAt(s, i) {
			return true
		}
	}
	return false
}
