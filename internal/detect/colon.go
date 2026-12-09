package detect

import (
	"strings"

	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// ColonStop: what ends a several-word value: a comment, a default, a flag, or what closes
// the field.
func ColonStop(s string, i int) bool {
	if i >= len(s) {
		return true
	}
	switch s[i] {
	case '#', '=', ',', ';', '}', ']', '-':
		return true
	case '/':
		return i+1 < len(s) && s[i+1] == '/'
	}
	return false
}

// IsBlockIndicator: a YAML block scalar's `|` or `>` ends the line (`key: |`).
func IsBlockIndicator(s string, i int) bool {
	j := i
	for j < len(s) && (s[j] == '!' || s[j] == '&') {
		for j < len(s) && !lex.IsSpaceByte(s[j]) {
			j++
		}
		k := lex.SkipBlanks(s, j)
		if k == j {
			return false
		}
		j = k
	}
	if j >= len(s) || (s[j] != '|' && s[j] != '>') {
		return false
	}
	j++
	for j < len(s) && (s[j] == '-' || s[j] == '+' || lex.IsDigitASCII(s[j])) {
		j++
	}
	j = lex.SkipBlanks(s, j)
	if j < len(s) && s[j] == '#' {
		j = lex.LineEnd(s, j)
	}
	if j < len(s) && s[j] == '\r' {
		j++
	}
	return j >= len(s) || s[j] == '\n'
}

// colonContext: where a `name: value` may stand: first on its line (after blanks, a diff
// marker or a list dash), or after `{` or `,`.
func (c *Scan) colonContext(q int) (lineHead, flow, flowTight bool) {
	s := c.S
	ls := c.lines.LineStart(s, q)
	lineHead = c.lines.HeadOnly(s, ls, q) || c.quotedHead(ls, q)
	j := q
	for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '+' || s[j-1] == '-') {
		j--
	}
	flow = j > 0 && (s[j-1] == '{' || s[j-1] == ',')
	k := q
	for k > 0 && (s[k-1] == ' ' || s[k-1] == '\t') {
		k--
	}
	flowTight = k > 0 && (s[k-1] == '{' || s[k-1] == ',')
	return
}

// quotedHead: the name at q opens a quoted string, blanks or a list dash between (`'  token: x'`,
// `"\"password: x\""`, `echo "- secret: x"`): the string's receiver reads it as a line of its own.
func (c *Scan) quotedHead(ls, q int) bool { return c.quotedHeadCloser(ls, q) != "" }

// quotedHeadCloser: for a quoted head, the quote as written that closes the innermost string (`'`, `\"`); else "".
func (c *Scan) quotedHeadCloser(ls, q int) string {
	s := c.S
	k := q
	for k > ls && (s[k-1] == ' ' || s[k-1] == '\t' || s[k-1] == '-') {
		k--
	}
	n := 0
	closer := ""
	for k > ls && (s[k-1] == '"' || s[k-1] == '\'') {
		e := k
		k--
		n++
		for k > ls && s[k-1] == '\\' {
			k--
		}
		if closer == "" {
			closer = s[k:e]
		}
	}
	if n == 0 || (k > ls && !(lex.IsSpaceByte(s[k-1]) || strings.IndexByte("=([,", s[k-1]) >= 0)) {
		return ""
	}
	// The outermost quote opens a string: its kind stands an even number of times before it on the line.
	open := s[k]
	for open == '\\' && k < q {
		k++
		open = s[k]
	}
	if c.lines.Count(s, open, ls, k)%2 != 0 {
		return ""
	}
	return closer
}

// closerIndex: the first `cl` in s written as itself, not one escape level further down (`"` inside `\"`).
func closerIndex(s, cl string) int {
	for k := 0; k+len(cl) <= len(s); k++ {
		if strings.HasPrefix(s[k:], cl) && (k == 0 || s[k-1] != '\\') {
			return k
		}
	}
	return -1
}

// colonWords: a credential's value after `name:`: every word to a stop word; in an object
// literal a word ending in `,` `;` `}` `]` ends it.
// Where the value ends depends only on where its last word read so far ends, so each such end is kept with the
// answer: values continued over many lines (`password: x\` and a line break, repeated) share their words.
func (c *Scan) colonWords(i int, flow, tight bool) int {
	s := c.S
	next := func(j int) int {
		if tight {
			return c.valueEndFlow(j)
		}
		return lex.ValueEnd(s, j)
	}
	end := next(i)
	if end == i {
		return i
	}
	return c.colonRun(flow, tight).Stop(end, func(end int) int {
		if flow && strings.IndexByte(",;}]", s[end-1]) >= 0 {
			return end
		}
		j := lex.SkipBlanks(s, end)
		if j == end || j >= len(s) || ColonStop(s, j) {
			return end
		}
		if e := next(j); e != j {
			return e
		}
		return end
	})
}

// colonRun: colonWords' reads in an object literal (flow) or glued (tight), or neither.
func (c *Scan) colonRun(flow, tight bool) *lex.WordRun {
	f, t := 0, 0
	if flow {
		f = 1
	}
	if tight {
		t = 1
	}
	return &c.colonRuns[f][t]
}

// colon: `name: value` as YAML or an object literal writes it, `"name": value` as JSON,
// and the object a credential's name holds.
func (c *Scan) colon() {
	s := c.S
	for p := strings.IndexByte(s, ':'); p >= 0; p = lex.NextByte(s, ':', p+1) {
		c.colonAt(p)
	}
}

// colonAt: the colon at p, with the name before it and the value after it.
func (c *Scan) colonAt(p int) {
	s := c.S
	qe, quoted := colonNameEnd(s, p)
	q := lex.NameRunBefore(s, qe)
	if q == qe {
		// JSON with a line break or continuation before the colon.
		if jq, je, ok := c.quotedNameBeforeColon(p); ok {
			c.jsonField(jq, je, p)
		}
		return
	}
	name := lex.TrimDashes(s[q:qe])
	if name == "" {
		return
	}
	c.valueBelow(name, q, p)
	if quoted {
		// Whatever stands before the name (its opening quote, blanks, other words of the key, or nothing): a
		// receiver reads the closing quote and colon as a key's.
		c.jsonField(q, qe, p)
		c.objectAfter(name, p)
		c.quotedNameBareValue(name, q, qe, p)
		return
	}
	c.schemeAssigned(q, name, p)
	lineHead, flow, tight := c.colonContext(q)
	if !lineHead && !flow && !tight {
		c.midColon(name, q, p)
		return
	}
	if ls := c.lines.LineStart(s, q); lineHead && !flow && !tight && !c.lines.HeadOnly(s, ls, q) {
		c.quotedHeadValue(name, ls, q, p)
		return
	}
	c.objectAfter(name, p)
	if lineHead && !flow && !tight && lex.LDIFBase64Colon(s, p) {
		c.colonValueAfter(name, p+1, true, false, false)
		return
	}
	if lineHead && !flow && !tight && p+1 < len(s) && s[p+1] != ' ' && s[p+1] != '\t' {
		// Glued at a line's head (`password:Ab12cd34`): one word, read as in a sentence.
		c.midColon(name, q, p)
		return
	}
	c.colonValueAfter(name, p, lineHead, flow, tight)
}

// colonNameEnd: the name before the colon at p: blanks, then a run (possibly quoted). Returns where the run
// ends and whether a quote closes it (then the end is before the quote and the escapes before it).
func colonNameEnd(s string, p int) (int, bool) {
	return lex.NameEndBeforeCloser(s, lex.BlanksBefore(s, p))
}

// quotedHeadValue: a head only a quoted string admits (`echo "password: x"`): one word, ended where the string
// closes (on its line, or a continued one); an empty string, a `$` reference or an object holds no value here.
func (c *Scan) quotedHeadValue(name string, ls, q, p int) {
	s := c.S
	if cl := c.quotedHeadCloser(ls, q); cl != "" {
		v := lex.SkipBlanks(s, p+1)
		k := closerIndex(s[p+1:ContLineEnd(s, p)], cl)
		if v == p+1 || k < 0 || p+1+k <= v || s[v] == '$' || opensObject(s, v) || IsTypeWord(s, v) {
			return
		}
		end := min(lex.ValueEnd(s, v), p+1+k)
		// The string's receiver reads a line of its own, so the name is judged as at a line's head.
		if judged(name, s[v:end]) {
			c.hideColonBody(v, end, false)
		}
	}
}

// colonValueAfter: the value after the colon at p, spaced at a line's head or in an object literal, or glued
// to it in a tight object literal.
func (c *Scan) colonValueAfter(name string, p int, lineHead, flow, tight bool) {
	s := c.S
	vs := p + 1
	spaced := vs < len(s) && (s[vs] == ' ' || s[vs] == '\t')
	if spaced && (lineHead || flow) {
		v := lex.SkipBlanks(s, vs)
		if v >= len(s) || IsTypeWord(s, v) || opensObject(s, v) || IsBlockIndicator(s, v) {
			return
		}
		c.colonValue(name, v, flow && !lineHead, false)
	} else if !spaced && tight {
		if vs >= len(s) || opensObject(s, vs) || IsBlockIndicator(s, vs) || IsTypeWord(s, vs) {
			return
		}
		c.colonValue(name, vs, true, true)
	}
}

// valueBelow: a credential's value on the lines below its name, when the name's colon ends its line (`password:` then
// `  hunter2`): each line read as a value after the colon is, to its own end, so a backtick or quote a line leaves open
// does not take the text after the block (a markdown list under `Secrets:`).
func (c *Scan) valueBelow(name string, q, p int) {
	if !vocab.IsCredentialName(name) {
		return
	}
	s := c.S
	for _, v := range lex.ValueLinesBelow(s, q, p) {
		if IsTypeWord(s, v) || opensObject(s, v) || IsBlockIndicator(s, v) {
			continue
		}
		c.hideColonBody(v, min(c.colonWords(v, false, false), lex.LineEndBeforeCR(s, v)), true)
	}
}
