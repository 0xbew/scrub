package audit

import (
	"strings"

	"github.com/0xbew/scrub/internal/detect"
	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/reading"
	"github.com/0xbew/scrub/internal/span"
	"github.com/0xbew/scrub/internal/vocab"
)

type auditor struct {
	r     *reading.Reading
	s     string
	pct   bool
	found map[string]bool
	spans *span.Set // set when locating
	lines lex.LineIndex
	// The reads kept for s (lex.WordRun, lex.LineRead), and the last run runEnd read, s[runFrom:runTo].
	valueEnds      lex.WordRun
	contLines      lex.LineRead
	runFrom, runTo int
	// The last run bareRunEnd read, s[bareFrom:bareTo].
	bareFrom, bareTo int
	// The answer kept for one line (goesOnLive): stmtLine is that line's end plus one (0: none kept).
	stmtLine int
	stmtLive bool
	// The last quote kept for one line (lastQuoteOn): quoteLine is that line's end plus one (0: none kept).
	quoteLine, lastQuote int
	// low: s with A-Z lowered (lex.AsciiLower), made on first use (lowered).
	low     string
	lowRead bool
}

// lowered: a.s with A-Z lowered, every offset the same, made once for every check that searches it.
func (a *auditor) lowered() string {
	if !a.lowRead {
		a.low, a.lowRead = lex.AsciiLower(a.s), true
	}
	return a.low
}

func (a *auditor) hit(rule string) { a.found[rule] = true }

// hitAt: a hit whose value is s[lo:hi]; when the auditor locates, the value's source span is
// kept, so the scrubber can hide what its own audit still reads as sent (see locateLive).
func (a *auditor) hitAt(rule string, lo, hi int) {
	a.hit(rule)
	if a.spans != nil && lo < hi {
		slo, shi := a.r.Source(lo, hi)
		a.spans.Add(slo, shi, span.KindSecret)
	}
}

// live: a value that still holds something other than placeholders, quotes and escapes.
func live(v string) bool {
	t := strings.Trim(v, " \t\r\n\"'`\\,;")
	if t == "" {
		return false
	}
	return !lex.OnlyPlaceholders(t)
}

// schemeWord: a value that opens with an auth scheme takes the word after it too.
func (a *auditor) schemeValue(i int) (int, int) {
	s := a.s
	w := i
	for w < len(s) && lex.IsAlnumASCII(s[w]) {
		w++
	}
	if w > i && lex.AuthSchemes[strings.ToLower(s[i:w])] {
		k := lex.SkipBlanks(s, w)
		if k > w && k < len(s) {
			_, e := a.crudeValue(k)
			return i, e
		}
	}
	return a.crudeValue(i)
}

// crudeValue is lex.CrudeValue(a.s, i), an unquoted value's end kept (bareRunEnd).
func (a *auditor) crudeValue(i int) (int, int) {
	if i < len(a.s) && strings.IndexByte("\"'`", a.s[i]) < 0 {
		return i, a.bareRunEnd(i)
	}
	return lex.CrudeValue(a.s, i)
}

func (a *auditor) run() {
	a.heredocValues()
	a.assignments()
	a.colons()
	a.withArgvView((*auditor).flags) // a flag in a command or an argument list
	a.options()
	a.headers()
	if !a.pct {
		a.code()
	}
}

// heredocValues: a heredoc opening a credential's value whose body holds more than placeholders (internal/detect's
// heredocValues, the shape the scrubber hides).
func (a *auditor) heredocValues() {
	detect.HeredocValues(a.s, func(lo, hi int) {
		if live(withoutRowMarks(a.s[lo:hi])) {
			a.hit("secret:named-value")
		}
	})
}

// withoutRowMarks: a heredoc body read in a diff as written, each line's row mark (`+`, `-`) dropped, so a body the
// scrubber hid on its side (`+<redacted>`) reads as the placeholder it is.
func withoutRowMarks(body string) string {
	if !strings.Contains(body, "\n") && (body == "" || body[0] != '+' && body[0] != '-') {
		return body
	}
	lines := strings.Split(body, "\n")
	for k, l := range lines {
		if l != "" && (l[0] == '+' || l[0] == '-') {
			lines[k] = l[1:]
		}
	}
	return strings.Join(lines, "\n")
}

// assignments: any name, `=`, a value.
func (a *auditor) assignments() { eachByte(a.s, '=', a.assignmentAt) }

// eachByte calls at with every index of c in s, in order.
func eachByte(s string, c byte, at func(int)) {
	for p := strings.IndexByte(s, c); p >= 0; p = lex.NextByte(s, c, p+1) {
		at(p)
	}
}

// assignmentAt: the `=` at p, with the name before it and the value after it.
func (a *auditor) assignmentAt(p int) {
	s := a.s
	q := lex.NameRunBefore(s, p)
	var name string
	switch {
	case q < p:
		name = lex.TrimDashes(s[q:p])
	case p > 0 && (s[p-1] == '"' || s[p-1] == '\''):
		e := p - 1
		for e > 0 && s[e-1] == '\\' {
			e--
		}
		e = lex.BlanksBefore(s, e)
		q2 := lex.NameRunBefore(s, e)
		if q2 == e {
			return
		}
		name = lex.TrimDashes(s[q2:e])
	case p > 0 && (s[p-1] == ' ' || s[p-1] == '\t'):
		// Code's `name = value`: a value that holds a placeholder and more (`<redacted>[0]`,
		// `<redacted>/`) is a value partly sent, as a receiver splits it at a space or quote.
		a.spacedAssignment(p)
		return
	default:
		return
	}
	if name == "" {
		return
	}
	if q < p && vocab.IsCredentialName(name) {
		a.receiverValue(p)
	}
	vlo, vhi := a.assignmentValue(q, p)
	v := s[vlo:vhi]
	if !live(v) {
		return
	}
	if vocab.IsCredentialName(name) || (detect.HasKeyword(name) && vocab.LooksSecret(v)) {
		a.hitAt("secret:named-value", vlo, vhi)
	}
}

// receiverValue: a credential's `NAME=` at p, as a receiver splits `NAME=` from what follows: a quoted string
// from the `=` on, or a run to a space or quote. Anything there but `<redacted>` is a value, `;`, `)` and a
// placeholder with a closer glued to it too: an empty assignment (`NAME=;`) is refused rather than judged.
func (a *auditor) receiverValue(p int) {
	s := a.s
	if e := a.receiverValueEnd(p + 1); strings.Trim(s[p+1:e], "\"'") != "" && strings.Trim(s[p+1:e], "\"'") != lex.PhRedacted {
		a.hitAt("secret:named-value", p+1, e)
	} else if e == p+1 {
		// Nothing glued to `NAME=`: the receiver reads on past blanks and line breaks to a quoted string,
		// which is the value when the scrubber hid part of it (`NAME=` then `"echo <redacted>"`).
		w := p + 1
		for w < len(s) && lex.IsSpaceByte(s[w]) {
			w++
		}
		if w > p+1 && w < len(s) && (s[w] == '"' || s[w] == '\'') {
			e := a.receiverValueEnd(w)
			if v := strings.Trim(s[w:e], "\"'"); strings.Contains(v, "<redacted") && v != lex.PhRedacted {
				a.hitAt("secret:named-value", w, e)
			}
		}
	}
}

// assignmentValue: the span of the value after the `=` at p whose name starts at q. A quoted word that opens
// with the assignment holds its value to the closing quote.
func (a *auditor) assignmentValue(q, p int) (int, int) {
	s := a.s
	lo, hi := a.schemeValue(p + 1)
	vlo, vhi := lo, hi
	if q < p {
		k := q
		for k < p && s[k] == '-' {
			k++
		}
		if q > 0 && (s[q-1] == '"' || s[q-1] == '\'') {
			qc := s[q-1]
			e := p + 1
			for e < len(s) && s[e] != qc && s[e] != '\n' {
				e++
			}
			vlo, vhi = p+1, e
		}
	}
	return vlo, vhi
}

// spacedAssignment: `name = value` at the `=` at p, judged only when the value opens with a placeholder and more
// is glued to it: the scrubber hid part of it, and the rest is that value's (`(<redacted>,` is a tuple's item).
func (a *auditor) spacedAssignment(p int) {
	s := a.s
	e := p
	for e > 0 && (s[e-1] == ' ' || s[e-1] == '\t') {
		e--
	}
	q := lex.NameRunBefore(s, e)
	if q == e || !vocab.IsCredentialName(lex.TrimDashes(s[q:e])) || (p+1 < len(s) && s[p+1] == '=') || (e > 0 && strings.IndexByte("!<>=", s[e-1]) >= 0) {
		return
	}
	v := lex.SkipBlanks(s, p+1)
	if v == p+1 || v >= len(s) {
		return
	}
	end := v
	for end < len(s) && !lex.IsSpaceByte(s[end]) && s[end] != '"' && s[end] != '\'' && s[end] != '`' {
		end++
	}
	// What closes the statement around it (`)` `,` `;` `]` `}`) and a trailing escape are not the value's.
	val := strings.TrimRight(s[v:end], "\\),;]}")
	if strings.HasPrefix(val, "<redacted") && val != lex.PhRedacted {
		a.hitAt("secret:named-value", v, end)
	}
}

// colons: `"name": value` anywhere, `name: value` first on a line or after `{` `,`.
func (a *auditor) colons() { eachByte(a.s, ':', a.colonAt) }

// colonAt: the colon at p, with the name before it and the value after it.
func (a *auditor) colonAt(p int) {
	s := a.s
	ne, quoted := colonNameEnd(s, p)
	q := lex.NameRunBefore(s, ne)
	if q == ne {
		return
	}
	name := lex.TrimDashes(s[q:ne])
	a.valueBelow(name, q, p)
	v := lex.SkipSpaceConts(s, p+1)
	if quoted {
		a.jsonField(name, v)
		a.quotedNameBareValue(name, p)
		if q > 0 && (s[q-1] == '"' || s[q-1] == '\'') {
			return
		}
	}
	if !vocab.IsCredentialName(name) {
		return
	}
	if v < len(s) && s[v] == '[' && !a.pct && arrayLive(s, v) {
		a.hitAt("secret:json-field", v+1, arrayBodyEnd(s, v))
	}
	head, flow := a.colonPlace(q)
	if !head && !flow {
		return
	}
	if head && lex.LDIFBase64Colon(s, p) {
		p++
	}
	w := lex.SkipBlanks(s, p+1)
	if head && !flow && w == p+1 {
		return
	}
	a.colonValue(name, w, flow)
}

// valueBelow: a credential's value on the lines below its name, when the name's colon ends its line, each line read
// to its own end (the scrubber's valueBelow).
func (a *auditor) valueBelow(name string, q, p int) {
	if !vocab.IsCredentialName(name) {
		return
	}
	s := a.s
	for _, v := range lex.ValueLinesBelow(s, q, p) {
		if detect.IsTypeWord(s, v) || s[v] == '{' && lex.SchemeTagEnd(s, v) < 0 || detect.IsBlockIndicator(s, v) {
			continue
		}
		if end := min(a.colonValueEnd(v), lex.LineEndBeforeCR(s, v)); live(s[v:end]) {
			a.hitAt("secret:colon-value", v, end)
		}
	}
}

// quotedNameBareValue: a credential's quoted name's bare value after the colon at p, read as code's assignment is (the
// scrubber's quotedNameBareValue).
func (a *auditor) quotedNameBareValue(name string, p int) {
	s := a.s
	w := lex.SkipBlanks(s, p+1)
	if !vocab.IsCredentialName(name) || w >= len(s) || s[w] == '[' || s[w] == '{' && lex.SchemeTagEnd(s, w) < 0 ||
		detect.IsTypeWord(s, w) || detect.IsBlockIndicator(s, w) || lex.OwnNameAt(s, w, name) {
		return
	}
	a.codeBareValue(w)
}

// colonNameEnd: where the name before the colon at p ends, past blanks, and whether a quote closes it (then
// past the quote and the escapes before it).
func colonNameEnd(s string, p int) (int, bool) {
	e := p
	for e > 0 && lex.IsSpaceByte(s[e-1]) {
		e--
	}
	return lex.NameEndBeforeCloser(s, e)
}

// jsonField: a quoted name's value at v, a quoted string or an array.
func (a *auditor) jsonField(name string, v int) {
	s := a.s
	if v < len(s) && (s[v] == '"' || s[v] == '\'') {
		lo, hi := v, a.r.QuotedEnd(s, v, func(s string, i int) int { _, e := lex.CrudeValue(s, i); return e })
		val := s[lo:hi]
		// The value to its quote: anything but `<redacted>` is a value (a placeholder and a
		// blank too), as Python's audit reads a field.
		inner := strings.TrimRight(s[lo+1:hi], s[lo:lo+1])
		if inner != "" && inner != lex.PhRedacted && (vocab.IsCredentialName(name) || (detect.HasKeyword(name) && looksSecretOrFirstWord(val))) {
			a.hitAt("secret:json-field", lo, hi)
		}
	}
	if v < len(s) && s[v] == '[' && !a.pct && vocab.IsCredentialName(name) && arrayLive(s, v) {
		a.hitAt("secret:json-field", v+1, arrayBodyEnd(s, v))
	}
}

// colonPlace: whether the name at q stands first on its line (head) or after `{` or `,` (flow), past blanks
// and diff markers.
func (a *auditor) colonPlace(q int) (bool, bool) {
	s := a.s
	head := a.lines.HeadOnly(s, a.lines.LineStart(s, q), q)
	j := q
	for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '+' || s[j-1] == '-') {
		j--
	}
	flow := j > 0 && (s[j-1] == '{' || s[j-1] == ',')
	return head, flow
}

// colonValue: a credential's colon value at w, after an unquoted name.
func (a *auditor) colonValue(name string, w int, flow bool) {
	s := a.s
	if w >= len(s) || s[w] == '{' && lex.SchemeTagEnd(s, w) < 0 || detect.IsTypeWord(s, w) {
		return
	}
	if detect.IsBlockIndicator(s, w) {
		if !a.pct && blockLive(s, w) {
			a.hit("secret:colon-value")
		}
		return
	}
	// A known header's value in an object literal runs to the line end (its own `, k=v`).
	if flow && isFixedHeader(name) {
		if le := a.contLines.End(s, w, detect.ContLineEnd); live(s[w:le]) {
			a.hitAt("secret:colon-value", w, le)
		}
		return
	}
	end := a.colonValueEnd(w)
	if live(s[w:end]) {
		a.hitAt("secret:colon-value", w, end)
	}
}

// colonValueEnd: where a colon value at w ends: a value, then every word after a blank that is not a stop word.
func (a *auditor) colonValueEnd(w int) int {
	s := a.s
	return a.valueEnds.Stop(a.wordEnd(w, true), func(end int) int {
		k := lex.SkipBlanks(s, end)
		if k == end || k >= len(s) || detect.ColonStop(s, k) {
			return end
		}
		if e := a.wordEnd(k, false); e != k {
			return e
		}
		return end
	})
}

// wordEnd: `"..."?`, `'...'?`, or a run without a space, quote or `,` `;` `}` `]` past a scheme tag (`{SSHA}`);
// the first word may be an auth scheme and the word after it.
func (a *auditor) wordEnd(i int, first bool) int {
	s := a.s
	if i >= len(s) {
		return i
	}
	if s[i] == '"' || s[i] == '\'' {
		_, e := lex.CrudeValue(s, i)
		return e
	}
	j := a.runEnd(max(i, lex.SchemeTagEnd(s, i)))
	if first && lex.IsAuthScheme(s[i:j]) {
		k := lex.SkipBlanks(s, j)
		if k > j && k < len(s) {
			if e := a.runEnd(k); e > k {
				return e
			}
		}
	}
	return j
}

// runEnd: where the run at i without a space, quote or `,` `;` `}` `]` ends. A run read from any of its bytes ends
// where it does, so the last run read answers again for a byte in it: each glued value of one long word reads it once.
func (a *auditor) runEnd(i int) int {
	if a.runFrom <= i && i < a.runTo {
		return a.runTo
	}
	s := a.s
	j := i
	for j < len(s) && !lex.IsSpaceByte(s[j]) && strings.IndexByte("\"',;}]", s[j]) < 0 {
		j++
	}
	a.runFrom, a.runTo = i, j
	return j
}

// bareRunEnd: where the run at i without a space or quote (`[^\s"']+`) ends. As with runEnd, the last run read
// answers again for a byte in it, so the values that start inside one long run (`token=x&token=x&…`) read it once.
func (a *auditor) bareRunEnd(i int) int {
	if a.bareFrom <= i && i < a.bareTo {
		return a.bareTo
	}
	s := a.s
	j := i
	for j < len(s) && !lex.IsSpaceByte(s[j]) && s[j] != '"' && s[j] != '\'' {
		j++
	}
	a.bareFrom, a.bareTo = i, j
	return j
}

// arrayBodyEnd: where the array opening at v ends, as arrayEnd reads it (past a `]` inside a
// string, so it covers the first-`]` reading too).
func arrayBodyEnd(s string, v int) int { return detect.ArrayEnd(s, v) }

func arrayLive(s string, v int) bool {
	end := len(s)
	if k := strings.IndexByte(s[v:], ']'); k >= 0 {
		end = v + k
	}
	if end-v > 4000 {
		end = v + 4000
	}
	// The array to its first `]`, and to the `]` that closes it with strings skipped.
	return arrayLiveTo(s, v, end) || arrayLiveTo(s, v, detect.ArrayEnd(s, v))
}

func arrayLiveTo(s string, v, end int) bool {
	if end <= v {
		return false
	}
	body := s[v+1 : end]
	for _, part := range strings.FieldsFunc(body, func(r rune) bool { return r == ',' || r == '\n' }) {
		p := strings.TrimSpace(part)
		p = strings.TrimLeft(p, "+-")
		if live(p) {
			return true
		}
	}
	return false
}

func blockLive(s string, w int) bool {
	le := lex.LineEnd(s, w)
	indent := func(i int) int {
		j := i
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++ // a diff row's marker
		}
		k := j
		for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
			k++
		}
		return k - j
	}
	key := indent(lex.LineStart(s, w))
	for i := le + 1; i < len(s); {
		e := lex.LineEnd(s, i)
		line := strings.TrimLeft(s[i:e], "+- \t\r")
		if line != "" {
			// A block's body is indented past its key; a line that is not is the next key, and the block is empty.
			return indent(i) > key && live(line)
		}
		if e >= len(s) {
			break
		}
		i = e + 1
	}
	return false
}
