package lex

import "strings"

// A join puts one argument list's words on another's command: `["redis-cli", "-a"] + ["…"]`,
// `["redis-cli", "-a"].concat(["…"])`, `cmd += ["…"]` after `cmd = ["redis-cli", "-a"]`.

// argvAdders: the methods that add their arguments to the list or call before them: JavaScript's `concat` and
// `push`, Python's `extend` and `append`, the `arg` and `args` of Rust's `Command` builder.
var argvAdders = SetOf("concat", "push", "extend", "append", "arg", "args")

// argvJoin: the opener of the list joined to the one whose closer is at k in s, so its words go on that list's
// command; -1 when none is. A list is joined
//   - by a `+` (`["redis-cli"] + ["-a", "…"]`), through brackets that only group the list after it
//     (`+ (\n    ["…"]\n)`). A `+` that opens a line joins too: Black's at a line's start, or in a diff the line's
//     mark, before Black's `+` (`\n+    + [\"…\"]` in a JSON string) or before a list's line;
//   - by a method that adds to it, called on it (`["redis-cli", "-a"].concat(["…"])`, `.arg("-a").arg("…")`);
//   - by the next statement adding to a list (`cmd += ["…"]`, `cmd.extend(["…"])`, `a.push("-a", "…")`), or in a
//     diff the next row's, added or removed (argvMarkJoin).
//
// Blanks, line breaks, continuations and comments that hold no bracket may stand between (argvGap). The statement's
// list need not be the one the list was assigned to: the option readers find a program anywhere in a command, so a
// value taken by mistake is hidden, which costs a word, not a secret.
func argvJoin(s string, k int) int {
	p, stmt := argvGap(s, k+1)
	if p < len(s) && s[p] == ';' {
		p, _ = argvGap(s, p+1)
		stmt = true
	}
	switch {
	case p >= len(s):
		return -1
	case s[p] == '+' && (p+1 >= len(s) || s[p+1] != '='):
		if j := argvPlusJoin(s, p); j >= 0 || !argvLineStart(s, p) {
			return j
		}
		return argvMarkJoin(s, p)
	case s[p] == '-' && argvLineStart(s, p):
		return argvMarkJoin(s, p)
	case s[p] == '.':
		return argvAdderJoin(s, p)
	case !stmt:
		return -1
	}
	return argvStatementJoin(s, p)
}

// argvPlusJoin: the opener of the list the `+` at p joins (argvJoin); -1 when none follows it. A diff's mark may
// stand at p, before Black's `+`, or open the list's row, in a group too (`+ (\n+    ["…"]`).
func argvPlusJoin(s string, p int) int {
	j, _ := argvGap(s, p+1)
	if j < len(s) && (s[j] == '+' && argvLineStart(s, p) || (s[j] == '+' || s[j] == '-') && argvLineStart(s, j)) {
		j, _ = argvGap(s, j+1)
	}
	for j < len(s) && s[j] == '(' {
		g, _ := argvGap(s, j+1)
		if g < len(s) && (s[g] == '+' || s[g] == '-') && argvLineStart(s, g) {
			g, _ = argvGap(s, g+1)
		}
		if g >= len(s) || !argvOpener(s[g]) {
			break
		}
		j = g
	}
	if j < len(s) && argvOpener(s[j]) {
		return j
	}
	return -1
}

// argvMarkJoin: the list joined on the row a diff's mark at p opens (`+`, `-`), indented or not: by Black's `+`, a
// chained call or a statement (argvJoin); -1 when none is.
func argvMarkJoin(s string, p int) int {
	q := SkipBlanks(s, p+1)
	switch {
	case q >= len(s):
		return -1
	case s[q] == '+':
		return argvPlusJoin(s, q)
	case s[q] == '.':
		return argvAdderJoin(s, q)
	}
	return argvStatementJoin(s, q)
}

// argvAdderJoin: the list a method among argvAdders, called at the `.` at d, adds: the list or tuple its call holds
// (`.extend(["…"])`), else its call's arguments (`.push("-a", "…")`, `.arg("…")`); -1 when no adder is called there.
func argvAdderJoin(s string, d int) int {
	e := d + 1
	for e < len(s) && (IsAlnumASCII(s[e]) || s[e] == '_') {
		e++
	}
	if e >= len(s) || s[e] != '(' || !argvAdders[s[d+1:e]] {
		return -1
	}
	g, _ := argvGap(s, e+1)
	if g < len(s) && s[g] == '&' { // Rust's `.args(&["…"])`
		g++
	}
	if g < len(s) && (s[g] == '[' || s[g] == '(') {
		return g
	}
	return e
}

// argvStatementJoin: the list the statement at p adds to a list (`cmd += ["…"]`, `self.cmd.extend(…)`); -1 when it adds
// none.
func argvStatementJoin(s string, p int) int {
	q := p
	for q < len(s) && (IsAlnumASCII(s[q]) || s[q] == '_' || s[q] == '$' || s[q] == '.' && q > p) {
		q++
	}
	if q == p {
		return -1
	}
	if d := strings.LastIndexByte(s[p:q], '.'); d > 0 && q < len(s) && s[q] == '(' {
		return argvAdderJoin(s, p+d)
	}
	if r := SkipBlanks(s, q); strings.HasPrefix(s[r:], "+=") {
		if j := SkipBlanks(s, r+2); j < len(s) && argvOpener(s[j]) {
			return j
		}
	}
	return -1
}

// argvGap: past the blanks, line breaks (escaped ones too), continuations (one held in a JSON string, `\\\n`, too),
// comments (argvGapComment) and a diff's marks before comments from i in s; broke: a line break that ends a statement
// is among them. A comment ends at the line's end, or after an escaped line break (code held in a JSON string) at
// the next escaped one. A comment holding a bracket ends the gap: the brackets are read as lists (a list commented
// out), and since no list opens in a gap, no gap is walked from two lists' closers.
func argvGap(s string, i int) (end int, broke bool) {
	escaped := false // the last line break was escaped
	quote := false   // only blanks, `>` and list markers stand since the last line break: a quoted or listed diff's prefix
	for i < len(s) {
		c := s[i]
		switch {
		case ContAt(s, i) > 0:
			i += ContAt(s, i)
			continue
		case c == '\\' && i+3 < len(s) && s[i+1] == '\\' && s[i+2] == '\\' && (s[i+3] == 'n' || s[i+3] == 'r'):
			i += 4
			continue
		case c == '\n' || c == '\r':
			broke, escaped, quote = true, false, true
		case argvEscapedBlank(s, i) && s[i+1] != 't':
			broke, escaped, quote = true, true, true
		case quote && ListMarkerEnd(s, i) > i:
			i = ListMarkerEnd(s, i)
			continue
		case c == '>' && quote, IsSpaceByte(c), argvEscapedBlank(s, i):
		case argvMarkedComment(s, i):
			quote = false
		case argvGapComment(s, i):
			e, ok := argvCommentEnd(s, i, escaped)
			if !ok {
				return i, broke
			}
			i = e
			continue
		default:
			return i, broke
		}
		if c == '\\' {
			i++
		}
		i++
	}
	return i, broke
}

// argvCommentEnd: where the comment at i in s ends (argvGap), escaped: after an escaped line break; false when a
// bracket opens in it.
func argvCommentEnd(s string, i int, escaped bool) (int, bool) {
	for j := i; j < len(s); j++ {
		switch {
		case s[j] == '\n', escaped && argvEscapedBlank(s, j) && s[j+1] != 't':
			return j, true
		case argvOpener(s[j]):
			return 0, false
		}
	}
	return len(s), true
}

// argvMarkedComment: a diff's mark (`+`, `-`) at i, right after a line break, before a comment. Behind a prefix a `+`
// before a comment may be Black's operator (`    +  # …`), which joins; a quoted or listed diff's marked comment is
// read in its sides, its prefix and mark dropped.
func argvMarkedComment(s string, i int) bool {
	if s[i] != '+' && s[i] != '-' || !argvLineBreak(s, i) {
		return false
	}
	j := SkipBlanks(s, i+1)
	return j < len(s) && argvCommentAt(s, j)
}

// argvGapComment: a comment's mark at i in a gap (argvGap), where a blank, a line break (escaped too), a diff's mark
// or the text's start stands before it: `#` or `//` of a comment, never a colour's `#fff` or a URL's `//`.
func argvGapComment(s string, i int) bool {
	return argvCommentAt(s, i) && (i == 0 || IsSpaceByte(s[i-1]) || i >= 2 && argvEscapedBlank(s, i-2) ||
		argvMarkedComment(s, i-1))
}

// argvEscapedBlank: an escaped line break or tab at i (`\n`, `\t`: code held in a JSON string).
func argvEscapedBlank(s string, i int) bool {
	return s[i] == '\\' && i+1 < len(s) && strings.IndexByte("nrt", s[i+1]) >= 0
}

// argvLineStart: a line break, escaped or not, stands before i, with only blanks, `>` and list markers between: the
// line's prefix when a diff is quoted, indented or on a list's items (`> +`, `    +`, `* +`).
func argvLineStart(s string, i int) bool {
	for i > 0 {
		if s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '>' {
			i--
		} else if j := listMarkerStart(s, i); j < i {
			i = j
		} else {
			break
		}
	}
	return argvLineBreak(s, i)
}

// argvLineBreak: a line break, escaped or not, stands right before i.
func argvLineBreak(s string, i int) bool {
	return i > 0 && (s[i-1] == '\n' || s[i-1] == '\r' || i >= 2 && s[i-2] == '\\' && (s[i-1] == 'n' || s[i-1] == 'r'))
}
