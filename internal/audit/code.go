package audit

import (
	"strings"
	"unicode/utf8"

	"github.com/0xbew/scrub/internal/detect"
	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/reading"
	"github.com/0xbew/scrub/internal/vocab"
)

// code: a credential's name assigned in source: the first literal of the statement that
// still holds text, or a bare value that is not code.
func (a *auditor) code() {
	s := a.s
	for i := 0; i < len(s); i++ {
		if !lex.IsNameChar(s[i]) || (i > 0 && lex.IsNameChar(s[i-1])) {
			continue
		}
		e := lex.NameRunAfter(s, i)
		a.codeNameAt(i, e)
		i = e - 1
	}
	a.sqlAndEnv()
}

// codeNameAt: the name run s[i:e], past its leading dashes, when it is a credential's name
// and what is assigned to it is live, or, with no assignment, it is a lookup's key with a
// live default.
func (a *auditor) codeNameAt(i, e int) {
	s := a.s
	for i < e && s[i] == '-' {
		i++
	}
	if i == e {
		return
	}
	name := s[i:e]
	if !vocab.IsCredentialName(name) {
		return
	}
	a.colonLiterals(i, e)
	a.keywordCallLiterals(i, e)
	a.placeholderGlued(e)
	v := a.codeOpAfter(i, e)
	if v < 0 {
		a.getenvDefault(i, e)
		return
	}
	if lo, hi, ok := detect.HeredocAt(s, v); ok {
		if hi > lo && live(heredocFirstLine(s, lo)) {
			a.hit("secret:named-value")
		}
		return
	}
	a.codeValueAt(i, v)
}

// placeholderGlued: after a credential's name ending at e, blanks and a quoted placeholder with a word glued to its
// closing quote (`password "<redacted>"hunter2"`): a scrubber that took the separator between a quoted name and its
// value for the value left this, and a receiver reads the glued word as the value.
func (a *auditor) placeholderGlued(e int) {
	s := a.s
	k := lex.SkipBlanks(s, e)
	o := k
	for o < len(s) && s[o] == '\\' {
		o++
	}
	if o >= len(s) || (s[o] != '"' && s[o] != '\'') {
		return
	}
	quote := s[k : o+1]
	n := lex.PlaceholderAt(s, o+1)
	if n == 0 || !strings.HasPrefix(s[o+1+n:], quote) {
		return
	}
	w := o + 1 + n + len(quote)
	we := w
	for we < len(s) && !lex.IsSpaceByte(s[we]) && s[we] != '"' && s[we] != '\'' && s[we] != '\\' &&
		strings.IndexByte(")]},;|&>`", s[we]) < 0 {
		we++
	}
	if strings.IndexFunc(s[w:we], func(r rune) bool { return r < utf8.RuneSelf && lex.IsAlnumASCII(byte(r)) }) >= 0 &&
		!lex.OnlyPlaceholders(s[w:we]) {
		a.hitAt("secret:named-value", o+1, we)
	}
}

// colonLiterals: a live literal in a credential's colon value, to the value's end, whatever the value opens with (the
// scrubber's colonLiterals).
func (a *auditor) colonLiterals(i, e int) {
	if v, end, ok := lex.ColonValue(a.s, i, e, detect.StatementEnd); ok && a.literalLive(v, a.diffRowsEnd(v, end)) {
		a.hit("secret:colon-value")
	}
}

// keywordCallLiterals: a live literal in a credential's keyword argument whose value is a call, an index or a lambda,
// to the value's end (the scrubber's keywordCallLiterals).
func (a *auditor) keywordCallLiterals(i, e int) {
	if v, end, ok := lex.KeywordCallValue(a.s, i, e, detect.StatementEnd); ok && a.literalLive(v, a.diffRowsEnd(v, end)) {
		a.hit("secret:named-value")
	}
}

// codeOpAfter: where the value assigned to the name s[i:e] starts, -1 when no assignment
// follows; after `var `, a declaration's type may stand between.
func (a *auditor) codeOpAfter(i, e int) int {
	s := a.s
	var v int
	if i >= 4 && strings.EqualFold(s[i-4:i], "var ") {
		v = detect.CodeOpAfter(s, e, true)
	} else {
		v = detect.CodeOpAfter(s, e, false)
	}
	return v
}

// getenvDefault: the name s[i:e] quoted as a lookup's key with a live default after it
// (`getenv("NAME", "x")`).
func (a *auditor) getenvDefault(i, e int) {
	s := a.s
	if k, closed := lex.NameCloserEnd(s, e); i > 0 && (s[i-1] == '"' || s[i-1] == '\'') && closed {
		k = lex.SkipBlanks(s, k)
		if k < len(s) && s[k] == ',' && a.literalLive(lex.SkipBlanks(s, k+1), lex.LineEnd(s, k)) {
			a.hit("secret:named-value")
		}
	}
}

// codeValueAt: the value assigned at v to the name at i: an array of live items, a bare live value that is not code,
// and the first live literal of the statement.
func (a *auditor) codeValueAt(i, v int) {
	s := a.s
	w := detect.OpenersEnd(s, v)
	a.codeBareValue(w)
	end := lex.LineEnd(s, w)
	goesOn := false
	if w == end && end < len(s) {
		// a bracket or `=` at the line's end: the literal on a later line
		end = detect.StatementEnd(s, w)
	} else if end < len(s) && strings.IndexByte(s[i:w], '\n') < 0 && a.lastQuoteOn(end) < w {
		// The scrubber reads the statement from the name's line: from a value on a later line (`password = \`, then
		// `get_pw()` at column 0) the lines after it read deeper than they are. A quote from the value on is the
		// scrubber's to pair, and it reads on from that pairing: in its output the quote can be left open (a value
		// hidden with its closing quote) or escaped inside another, and a live literal there is refused already. A
		// quote before the value (`cfg["password"] = …`) is no value's.
		goesOn = a.goesOnLive(w, end)
	}
	if goesOn || a.literalLive(w, end) {
		a.hit("secret:named-value")
	}
}

// sourceLineHead: the first byte, in the text the reading was read from, of the line holding the reading's byte i
// ('\n' for an empty line): a diff's side drops each row's mark, which this still sees.
func (a *auditor) sourceLineHead(i int) byte {
	src, p := a.s, i
	if a.r.Src != "" && i < len(a.r.Lo) {
		src, p = a.r.Src, int(a.r.Lo[i])
	}
	ls := lex.LineStart(src, min(p, len(src)))
	if ls >= len(src) {
		return '\n'
	}
	return src[ls]
}

// lastQuoteOn: where the last quote of the line ending at lineEnd stands, -1 when it holds none. A line's is kept, so a
// line of many assignments looks for it once.
func (a *auditor) lastQuoteOn(lineEnd int) int {
	if a.quoteLine != lineEnd+1 {
		a.quoteLine = lineEnd + 1
		ls := lex.LineStart(a.s, lineEnd)
		a.lastQuote = strings.LastIndexAny(a.s[ls:lineEnd], "\"'`")
		if a.lastQuote >= 0 {
			a.lastQuote += ls
		}
	}
	return a.lastQuote
}

// goesOnLive: a later line the statement at w goes on over (detect.StatementEnd: `    ?? "…"`, `    or "…"`) holds a
// live literal that opens and closes on it (lineLiteralLive). It reads only where its lines are the scrubber's:
//   - on the text as written and its diff sides: an escape undone splits a string into lines (`"…\n" + a`) that a
//     diff's sides, which drop each row's mark first, never hold;
//   - up to the first line that leaves a quote open, which pairs across the break, and before the first line
//     scrub_diff never reads with it (stopsDiffRead, or a line past a hunk's last row); not at all when the first line
//     is a diff's row or header as the reading holds it.
//
// Every position on a line reads the same statement, so a line's answer is kept: a line of many assignments reads it
// once.
func (a *auditor) goesOnLive(w, lineEnd int) bool {
	if a.stmtLine == lineEnd+1 {
		return a.stmtLive
	}
	s := a.s
	a.stmtLine, a.stmtLive = lineEnd+1, false
	first := lex.LineStart(s, w)
	if a.r.Kind != reading.ReadRaw || reading.RowAt(s, first) || diffHeaderAt(s, first) {
		return false
	}
	end := min(detect.StatementEnd(s, w), lineEnd+1+maxLiteralRead)
	inHunk := strings.IndexByte("+- ", a.sourceLineHead(first)) >= 0
	for i := lineEnd + 1; i < end && !stopsDiffRead(s, i, first); i = lex.LineEnd(s, i) + 1 {
		if inHunk && strings.IndexByte("+- \r\n", a.sourceLineHead(i)) < 0 {
			// A diff's row or context row, then a line that is neither: the hunk ended (`| table |`, `.then(…)`
			// after its last row), and scrub_diff reads what follows a hunk apart. A text with no diff whose first
			// line opens with a space stops there too (`    password = x`, then `\t?? "…"`): its lines can't be told
			// from a hunk's, and the scrubber still hides them.
			break
		}
		if lex.QuietLinesEnd(s, i) > i {
			// An empty or comment row is in the statement only when the line after it goes on, which a stop
			// there can undo: its literals are no value's.
			continue
		}
		found, open := lineLiteralLive(s, i, min(lex.LineEnd(s, i), end))
		if found {
			a.stmtLive = true
			break
		}
		if open {
			break
		}
	}
	return a.stmtLive
}

// maxLiteralRead: how far literalLive and goesOnLive read for a literal.
const maxLiteralRead = 4000

// lineLiteralLive: a literal that opens and closes in s[i:end], on one line, holds text other than a placeholder
// (found), read up to a quote the line leaves open (open).
func lineLiteralLive(s string, i, end int) (found, open bool) {
	for i < end {
		op, ok := lex.LiteralOpen(s, i, end)
		if !ok {
			return false, false
		}
		cl, closing := lex.LiteralEnd(s, op.Open, op.Slashes, op.Quote, end)
		if closing == "" || cl > end {
			return false, true
		}
		if live(s[op.Open : cl-len(closing)]) {
			return true, false
		}
		i = cl
	}
	return false, false
}

// stopsDiffRead: the line at i, after a statement's first line (at first), is one scrub_diff may never read with it,
// so the audit stops before it, as it reads a diff's rows only in their sides (the readings hold those):
//   - a diff's row (diffRowAt): read with their marks, every `+` row leads on, and a mark hides a row's indent;
//   - a hunk's or a file's header (diffHeaderAt): scrub_diff reads each hunk apart;
//   - a space and then more than blanks: a context row whose text starts at column 0, which in scrub_diff's side is
//     no indented line, so no indented comment row, no indented `or` row and no line indented past quiet lines;
//   - a context row under an added or removed row that went on by its depth alone (contextRowUnder).
//
// The audit can't tell those last two from a text's own lines, so it stops at any line of their shape: a
// continuation indented one space, or one byte deeper than its first line and going on by that depth alone. It
// passes those as main did, and the scrubber still hides them.
func stopsDiffRead(s string, i, first int) bool {
	return diffRowAt(s, i) || diffHeaderAt(s, i) || i+1 < len(s) && s[i] == ' ' && !lex.IsSpaceByte(s[i+1]) ||
		contextRowUnder(s, i, first)
}

// contextRowUnder: the line at i opens with a space and is indented one byte deeper than the line at first, then
// holds more than blanks, and it opens with an operator (lex.OperatorLineAt: `(`, `if`) that, read without that
// space, does not lead on at any depth (leadsOnAnyDepth: `?? "…"`, `    or "…"`): in the readings' sides a context
// row keeps the space that marks it where an added row above it lost its mark, so only that byte made it deeper. In
// scrub_diff's side it is as deep as the first, a statement of its own. Depth is counted in bytes, as StatementEnd
// counts it (`+\tpassword = x` then `  (…`). A quiet line is never one: it doesn't go on, and the lines past it are
// judged on their own.
func contextRowUnder(s string, i, first int) bool {
	n := lex.SkipBlanks(s, first) - first
	k := lex.SkipBlanks(s, i)
	if s[i] != ' ' || k-i != n+1 || k >= len(s) || lex.IsSpaceByte(s[k]) || lex.QuietLinesEnd(s, i) > i {
		return false
	}
	return lex.OperatorLineAt(s, i) && !leadsOnAnyDepth(s, i+1)
}

// leadsOnAnyDepth: the audit's own reading of a line that goes on with the statement before it whatever its depth, as
// StatementEnd reads one: it opens with an operator that leads on (`+?:.|&)]}`), or it is indented and opens with `or`
// or `and`. A lead StatementEnd drops and this keeps makes the audit read a row the scrubber did not; one this drops
// only stops the audit sooner.
func leadsOnAnyDepth(s string, i int) bool {
	k := i
	for k < len(s) && strings.IndexByte(" \t\r\f\v", s[k]) >= 0 {
		k++
	}
	if k < len(s) && strings.IndexByte("+?:.|&)]}", s[k]) >= 0 {
		return true
	}
	b := lex.SkipBlanks(s, i)
	return lex.OperatorLineAt(s, i) && (wordAt(s, b, "or") || wordAt(s, b, "and"))
}

// wordAt: the word w stands whole at k.
func wordAt(s string, k int, w string) bool {
	return strings.HasPrefix(s[k:], w) && !lex.IsWordAt(s, k+len(w))
}

// diffRowsEnd: the end of a value read from v to end, cut before the next row of its mark after v's line, when v's line
// is a diff's `+` or `-` row (diffRowAt, the mark first on the line): that row's side, among the readings (reading.Of),
// reads the value on over its rows as its file holds them, so this read leans on it. It is not cut where a literal
// left open before the row pairs across it, for a row of a diff inside a diff (a second mark after the first), nor in
// a reading with `+` read as a space (its sides are built only for a form body).
func (a *auditor) diffRowsEnd(v, end int) int {
	s := a.s
	if a.r.Pct || v >= len(s) {
		return end
	}
	ls := a.lines.LineStart(s, v)
	mark := s[ls]
	if (mark != '+' && mark != '-') || !diffRowAt(s, ls) || nestedMarkAt(s, ls) {
		return end
	}
	for k := a.lines.LineEnd(s, v); k+1 < end; k = a.lines.LineEnd(s, k+1) {
		if s[k+1] != mark || !diffRowAt(s, k+1) {
			continue
		}
		if nestedMarkAt(s, k+1) || literalOpenBefore(s, v, k) {
			return end
		}
		return k
	}
	return end
}

// nestedMarkAt: the row at i holds another diff's mark right after its own (`++x`, `+-x`, a `+++` file header).
func nestedMarkAt(s string, i int) bool { return i+1 < len(s) && (s[i+1] == '+' || s[i+1] == '-') }

// literalOpenBefore: a literal that opens in s[v:k] does not close before k.
func literalOpenBefore(s string, v, k int) bool {
	for i := v; i < k; {
		op, ok := lex.LiteralOpen(s, i, k)
		if !ok {
			return false
		}
		cl, closing := lex.LiteralEnd(s, op.Open, op.Slashes, op.Quote, k)
		if closing == "" || cl > k {
			return true
		}
		i = max(cl, op.Open+1)
	}
	return false
}

// diffRowAt: the line at i, after a statement's first, is a pasted diff's row (reading.RowAt), other than an indented
// `+`, one space and more, which leads the statement on (`    + "…"`): a hunk's row holds its mark at the line's
// start, and an indented diff's row of indented code has more blanks after its mark (`    +    print("…")`).
func diffRowAt(s string, i int) bool {
	k := lex.SkipBlanks(s, i)
	if k > i && k+2 < len(s) && s[k] == '+' && s[k+1] == ' ' && !lex.IsSpaceByte(s[k+2]) {
		return false
	}
	return reading.RowAt(s, i)
}

// diffHeaderAt: the line at i is a hunk's header or a file's (`@@ -1,2 +1,2 @@ def f():`, `diff --git a/x b/x`): a
// context row's statement left open at a hunk's end does not go on into the next hunk, which scrub_diff reads apart,
// unless its first line ends at an opener (codeValueAt).
func diffHeaderAt(s string, i int) bool {
	_, _, _, hunk := lex.HunkHeader(s[i:lex.LineEnd(s, i)])
	return hunk || strings.HasPrefix(s[i:], "diff --git ")
}

// codeBareValue: at w, an array whose items are live, or a bare value that is neither code,
// a literal nor a placeholder and is live.
func (a *auditor) codeBareValue(w int) {
	s := a.s
	if w < len(s) && s[w] == '[' {
		if arrayLive(s, w) {
			a.hitAt("secret:named-value", w+1, arrayBodyEnd(s, w))
		}
	} else if !detect.IsCodeValue(s, w) && !detect.StartsLiteral(s, w) && !detect.StartsPlaceholder(s, w) {
		if we := detect.CodeWordEnd(s, w); we > w && live(s[w:we]) {
			a.hitAt("secret:named-value", w, we)
		}
	}
}

// literalLive: a literal in s[i:end] (up to 4000 characters on) that holds text other than
// a placeholder.
func (a *auditor) literalLive(i, end int) bool {
	s := a.s
	if end > i+maxLiteralRead {
		end = i + maxLiteralRead
	}
	for i < end {
		op, ok := lex.LiteralOpen(s, i, end)
		if !ok {
			return false
		}
		open := op.Open
		cl, closing := lex.LiteralEnd(s, open, op.Slashes, op.Quote, end)
		if closing != "" {
			body := s[open : cl-len(closing)]
			if live(body) {
				return true
			}
		}
		if cl <= open {
			cl = open + 1
		}
		i = cl
	}
	return false
}

func (a *auditor) sqlAndEnv() {
	s := a.s
	for _, m := range detect.SQLKeyRx.FindAllStringIndex(s, -1) {
		a.sqlKeyAt(m[1])
	}
	for _, m := range detect.IdentifiedByRx.FindAllStringIndex(s, -1) {
		a.identifiedByAt(m[1])
	}
	for _, m := range detect.EnvRx.FindAllStringSubmatchIndex(s, -1) {
		if !vocab.IsCredentialName(s[m[2]:m[3]]) {
			continue
		}
		v := m[1]
		if v < len(s) && s[v] != '=' && live(s[v:lex.LineEnd(s, v)]) {
			a.hit("secret:named-value")
		}
	}
}

// sqlKeyAt: the value after a SQL key ending at v: a quoted string (`'...'`, `"..."`, `E'...'`,
// `N'...'`) or a dollar-quoted one on the same line, when live.
func (a *auditor) sqlKeyAt(v int) {
	s := a.s
	if v < len(s) && strings.IndexByte("EeNn", s[v]) >= 0 && v+1 < len(s) && s[v+1] == '\'' {
		v++
	}
	if v < len(s) && (s[v] == '\'' || s[v] == '"') {
		lo, hi := lex.CrudeValue(s, v)
		if hi-lo >= 2 && s[hi-1] == s[v] && lex.SeparatorOnly(s[lo+1:hi-1]) && hi < len(s) && !lex.IsSpaceByte(s[hi]) {
			// The scrubber's separatorPair: a quoted name's closing quote and its value's opening one (`password ": "x"`)
			// make the value the string the second opens; one that does not close goes with the separator; a
			// separator after it leaves the first string the value.
			switch nlo, nhi := lex.CrudeValue(s, hi-1); {
			case nhi-nlo < 2 || s[nhi-1] != s[v]:
				hi = nhi // unclosed: the separator and the rest of the line
			case !lex.SeparatorOnly(s[nlo+1 : nhi-1]):
				lo, hi = nlo, nhi
			}
		}
		if live(s[lo:hi]) {
			a.hit("secret:named-value")
		}
	} else if strings.HasPrefix(s[v:], "$$") {
		k := strings.Index(s[v+2:lex.LineEnd(s, v)], "$$")
		if k > 0 && live(s[v+2:v+2+k]) {
			a.hit("secret:named-value")
		}
	}
}

// identifiedByAt: the bare word after an `IDENTIFIED BY` that ends at v, unless it is `VALUES`
// or `PASSWORD`, when live.
func (a *auditor) identifiedByAt(v int) {
	s := a.s
	if lex.UpperHasPrefix(s[v:], "VALUES") || lex.UpperHasPrefix(s[v:], "PASSWORD") {
		return
	}
	e := v
	for e < len(s) && !lex.IsSpaceByte(s[e]) && strings.IndexByte(";'\"$", s[e]) < 0 {
		e++
	}
	if live(s[v:e]) {
		a.hit("secret:named-value")
	}
}
