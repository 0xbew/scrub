package lex

import "strings"

// An argument list is a program's words written as a list's elements: Docker's exec form (`["CMD", "mysqladmin",
// "-p…"]`), Python's `subprocess.run(["redis-cli", "-a", pw])`, a JSON or YAML flow array, Go's `[]string{…}`,
// Node's `spawn("curl", ["-u", "ci:…"])`, a shell array (`("redis-cli" "-a" "…")`). Every reader of a command's
// options reads shell words, which a blank separates; ArgvView gives them the list's elements as such words.

// argvFill stands in a view for a byte inside a quoted element that would end its word or the command (a blank, a
// quote, an escape, `;`, `|`, `&`, a line break): a control byte, which no reader stops at, takes into a name or reads
// as a value's start.
const argvFill = '\x01'

// argvMaxDepth bounds how deep lists nest before an opener is read as a plain byte.
const argvMaxDepth = 32

// diffFileHeader opens a line that starts a diff's next file.
const diffFileHeader = "diff --git "

// FileHeaderAt reports whether a diff's next file starts at i (`diff --git `).
func FileHeaderAt(s string, i int) bool { return strings.HasPrefix(s[i:], diffFileHeader) }

// FileEnd reports where the diff file holding i ends: at the start of the next line that opens a file, or the end of s.
func FileEnd(s string, i int) int {
	if k := strings.Index(s[i:], "\n"+diffFileHeader); k >= 0 {
		return i + k + 1
	}
	return len(s)
}

// ArgvView returns s with every argument list written as a shell command's words, byte for byte in place, so an
// offset in the view is the same offset in s:
//   - the list's opener, the commas and comments between its elements and the line breaks between them (in a list
//     the text's end cuts, only over lines that open as an element does) become blanks;
//   - each quoted element is written as one word, or a last element holding options as its words (writeQuoted);
//   - the list's closer becomes a line break, which ends the command: what follows the list (`], check=True)`) is no
//     argument of it. Inside a quoted string it becomes a blank (body).
//
// Which lists are argument lists is argvListed's. A nested list's words go on its parent's command
// (`spawn("x", ["-a", "v"])`), and a list inside a quoted string is read too. A text that ends first, or a closer of
// another kind, ends a list. ok is false when s holds no list.
func ArgvView(s string) (view string, ok bool) { return argvView(s, false) }

// ArgvViewByFile is ArgvView with a diff's file header (`diff --git`) ending every list, as the text's end does: no list
// in one file of a diff has elements in the next. The audit reads it, so the next file's rows are not refused as a
// list's elements; the scrubber reads ArgvView, which joins them and hides more.
func ArgvViewByFile(s string) (view string, ok bool) { return argvView(s, true) }

func argvView(s string, byFile bool) (view string, ok bool) {
	r := argvReader{s: s, out: &argvOut{s: s, byFile: byFile}}
	r.scan(0, 0)
	if r.out.view == nil {
		return s, false
	}
	return string(r.out.view), true
}

// argvReader reads the lists in s, which is the whole text or the text up to a string's closing quote (body).
type argvReader struct {
	s   string
	out *argvOut
	// inString: s ends where a string's body does (before its closing quote), and the lists read are inside that
	// string, an element whose words may go on after them (`"VALUES (1, 2)", "-p…"`): a list's closer there is a
	// blank, ending no command.
	inString bool
}

// argvOut is the view every reader of one text writes.
type argvOut struct {
	s    string // the whole text
	view []byte // s's bytes, copied at the first list
	// ends: the closers written as line breaks of the lists read inside the list being read, which become blanks
	// when that list is written too: a nested list's words go on its parent's command.
	ends []int
	// joinedTo: the opener of the list the last list read is joined to (argvJoin); 0 when none is.
	joinedTo int
	byFile   bool // a diff's file header ends a list (ArgvViewByFile)
}

// scan reads every list that opens from i on, depth lists deep.
func (r *argvReader) scan(i, depth int) {
	for i < len(r.s) {
		if argvOpener(r.s[i]) {
			i, _ = r.list(i, depth)
			continue
		}
		i++
	}
}

// body reads the lists inside the string s[q:e], each ended at the latest by the string's closing quote: a command
// written in a string, itself an element (`os.system('docker run x ["redis-cli", "-a", "…"]')`).
func (r *argvReader) body(q, e, depth int) {
	if depth+1 >= argvMaxDepth || !strings.ContainsAny(r.s[q+1:e-1], "[({") {
		return
	}
	inner := argvReader{s: r.s[:e-1], out: r.out, inString: true}
	inner.scan(q+1, depth+1)
}

// argvList is what one list's reading found: where its separators stand and its quoted elements' extents.
type argvList struct {
	commas   []int
	breaks   []int        // the line breaks between elements
	comments [][2]int     // the comments between elements
	quoted   [][]argvPart // each quoted element's strings
	elements int
	lists    int  // the elements that hold an argument list (`append([]string{"redis-cli", "-a"}, "…")`)
	mapping  bool // in `{ }`, an element after the opener or a comma opens with a key (argvMapKey): an object or a dict
	lastWord bool // the last element is quoted
}

// argvPart is one string of a quoted element: its start (at its prefix), its opening quote and its end.
type argvPart struct{ lo, quote, hi int }

// list reads the list that opens at open, depth lists deep, writes it into the view when it is an argument list,
// and returns where reading goes on (past its closer, or at the text's end) and whether it wrote it.
func (r *argvReader) list(open, depth int) (int, bool) {
	s := r.s
	var l argvList
	closer := -1
	i := open + 1
	first := true // the next element opens the list or follows a comma
	mark := len(r.out.ends)
	joinedBefore := open > 0 && r.out.joinedTo == open // read before a list among the elements sets it
	end := len(s)                                      // where reading goes on when no closer ends the list
	for i < len(s) && end == len(s) {
		c := s[i]
		switch {
		// A comment only where an element may open, so floor division (`n // 2`) or a colour (`#fff`) is none.
		case argvCommentAt(s, i) && (first || argvLineHead(s, i)):
			e := LineEnd(s, i)
			l.comments = append(l.comments, [2]int{i, e})
			i = e
			continue
		case c == '\n' && r.out.byFile && strings.HasPrefix(s[i+1:], diffFileHeader):
			// A diff's next file ends the list as the text's end does: no list in one file has elements in another.
			// Reading goes on at the header.
			end = i
			continue
		case IsSpaceByte(c):
			if c == '\n' || c == '\r' {
				l.breaks = append(l.breaks, i)
			}
			i++
			continue
		case argvCloser(c):
			closer = i
		case c == ',':
			l.commas = append(l.commas, i)
			first = true
			i++
			continue
		}
		if closer >= 0 {
			break
		}
		start := i
		i = r.element(&l, s[open], i, depth)
		l.mapping = l.mapping || first && s[open] == '{' && argvMapKey(s, start, i)
		first = false
	}
	join := -1
	if closer >= 0 {
		join = argvJoin(s, closer)
	}
	listed := argvListed(s[open], l, join >= 0 || joinedBefore)
	r.out.joinedTo = 0
	if listed {
		r.write(open, closer, join, l, mark)
		r.out.joinedTo = max(join, 0) // a list joined to what is no argument list is none (`time()\nrow.append("…")`)
	} else {
		r.out.ends = r.out.ends[:mark]
	}
	if closer >= 0 {
		return closer + 1, listed
	}
	return end, listed
}

// element reads into l the element at i of a list opened by open and returns its end.
func (r *argvReader) element(l *argvList, open byte, i, depth int) int {
	l.elements++
	if parts := r.quotedElement(i, open != '(', depth); parts != nil {
		l.quoted = append(l.quoted, parts)
		l.lastWord = true
		return parts[len(parts)-1].hi
	}
	l.lastWord = false
	i, wrote := r.plain(i, depth)
	if wrote {
		l.lists++
	}
	return i
}

// argvListed: the list opened by open, read as l, is an argument list: two or more elements, of which in `[ ]` (an
// array, a YAML flow sequence) commas separate them; in `( )` (a call's arguments, a shell array) two are quoted
// strings or argument lists, as a program's name is, so a prose aside is none; and in `{ }` (Go's `[]string{…}`)
// commas separate them, two are quoted strings and none is a mapping's key, so an object, a dict or a block of code
// is none. A `[ ]` or `( )` joined to another argument list (joined: by a `+`, a method or a statement, argvJoin)
// needs one element, a quoted one in `( )`: `["redis-cli"] + ["-a"] + ["…"]`, `cmd.append("…")`.
func argvListed(open byte, l argvList, joined bool) bool {
	need := 2
	if joined && open != '{' {
		need = 1
	}
	switch {
	case l.elements < need:
		return false
	case open == '[':
		return len(l.commas) > 0 || joined
	case open == '{':
		return len(l.commas) > 0 && len(l.quoted) >= 2 && !l.mapping
	}
	return len(l.quoted)+l.lists >= need
}

// plain reads an element that is not one quoted string (a name, an expression, a nested list) from i to a blank, a
// comma or a closer; a nested list is read as a list, a closed quoted string whole. wrote: a nested list was an
// argument list.
func (r *argvReader) plain(i, depth int) (end int, wrote bool) {
	s := r.s
	for i < len(s) {
		c := s[i]
		switch {
		case IsSpaceByte(c) || c == ',' || argvCloser(c):
			return i, wrote
		case argvOpener(c) && depth+1 < argvMaxDepth:
			var w bool
			i, w = r.list(i, depth+1)
			wrote = wrote || w
		case c == '"' || c == '\'' || c == '`':
			if e, ok := argvStringEnd(s, i); ok {
				r.body(i, e, depth)
				i = e
			} else {
				i++
			}
		case c == '\\':
			i += 2
		default:
			i++
		}
	}
	return min(i, len(s)), wrote
}

// write puts the argument list l, opened at open and closed at closer (-1: the text ended it), into the view; the
// closers of the lists written inside it since mark (out.ends) become blanks. A list joined to it at join (-1:
// none) goes on its command: its closer and all up to join (the `+`, `.concat(`, `cmd +=`) are blanks, or a reader
// takes the `+` as `-a`'s value in `["redis-cli", "-a"] + ["…"]`.
func (r *argvReader) write(open, closer, join int, l argvList, mark int) {
	if r.out.view == nil {
		r.out.view = []byte(r.out.s)
	}
	v := r.out.view
	v[open] = ' '
	for _, k := range r.out.ends[mark:] {
		v[k] = ' '
	}
	r.out.ends = r.out.ends[:mark]
	switch {
	case closer < 0:
	case join >= 0:
		for k := closer; k < join; k++ {
			v[k] = ' '
		}
	case r.inString:
		v[closer] = ' '
	default:
		v[closer] = '\n'
		r.out.ends = append(r.out.ends, closer)
	}
	for _, k := range l.commas {
		v[k] = ' '
	}
	for _, c := range l.comments {
		for k := c[0]; k < c[1]; k++ {
			v[k] = ' '
		}
	}
	for _, k := range l.breaks {
		// A list the text's end closes (a cut text, or a bracket a hidden value took) goes on only over lines that
		// open as an element does: the text after it may be no element.
		if closer < 0 && !argvElementLine(r.s, k) {
			break
		}
		v[k] = ' '
	}
	for n, parts := range l.quoted {
		last := l.lastWord && n == len(l.quoted)-1
		lo, hi := parts[0].lo, parts[len(parts)-1].hi
		r.writeQuoted(parts, last && strings.Contains(r.s[lo:hi], " -"))
	}
}

// argvCommentAt: a comment's mark stands at i (`#` of Python, YAML or a shell, `//` of Go or JavaScript).
func argvCommentAt(s string, i int) bool {
	return s[i] == '#' || s[i] == '/' && i+1 < len(s) && s[i+1] == '/'
}

// argvLineHead: only blanks stand before i on its line.
func argvLineHead(s string, i int) bool {
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return i == 0 || s[i-1] == '\n' || s[i-1] == '\r'
}

// argvElementLine: the line after the line break at k is blank or opens, after blanks, as a list's element or its
// end does: a quote, a bracket, a comma or a comment.
func argvElementLine(s string, k int) bool {
	j := SkipBlanks(s, k+1)
	return j < len(s) && (strings.IndexByte("\n\r\"'[({,]})", s[j]) >= 0 || argvCommentAt(s, j))
}

// writeQuoted: the quoted element made of parts as a command's words: its first string's prefix and opening quote
// and its last string's closing quote blank, and every byte inside or between its strings that would end its word or
// the command argvFill, so it is one word (`"-pmy pass"`, `"select 1; select 2"`, `"ci:" + "…"`). With words (a
// list's last element holding options or a command: `Process.Start("redis-cli", "-h cache -a …")`,
// `["sh", "-c", "mysql -uroot -p…"]`) it is read as its program splits it: its strings' insides stay, and the bytes
// joining two strings are argvFill when they join a word (`"… -p" + "…"`) and blanks when a blank inside either
// string ends one there (`"mysql -uroot " "-p…"`). A byte a list inside it wrote stays.
func (r *argvReader) writeQuoted(parts []argvPart, words bool) {
	v := r.out.view
	first, last := parts[0], parts[len(parts)-1]
	for k := first.lo; k < first.quote+argvQuoteLen(r.s, first); k++ {
		v[k] = ' '
	}
	for k := last.hi - argvCloseLen(r.s, last); k < last.hi; k++ {
		v[k] = ' '
	}
	for i := 1; i < len(parts); i++ {
		lo, hi := parts[i-1].hi-argvCloseLen(r.s, parts[i-1]), parts[i].quote+argvQuoteLen(r.s, parts[i])
		join := byte(argvFill)
		if words && (IsSpaceByte(r.s[lo-1]) || IsSpaceByte(r.s[hi])) {
			join = ' '
		}
		for k := lo; k < hi; k++ {
			v[k] = join
		}
	}
	if words {
		return
	}
	for k := first.lo; k < last.hi; k++ {
		if c := r.s[k]; v[k] == c && (IsSpaceByte(c) || isArgvBreak(c)) {
			v[k] = argvFill
		}
	}
}

// argvCloseLen: how many bytes close the string p: its quotes and, when they are escaped, the backslash before them.
func argvCloseLen(s string, p argvPart) int {
	if p.quote > p.lo && s[p.quote-1] == '\\' {
		return 2
	}
	return argvQuoteLen(s, p)
}

// argvQuoteLen: how many quote bytes open and close the string p: three for a triple quote, else one.
func argvQuoteLen(s string, p argvPart) int {
	if p.hi-p.quote >= 6 && s[p.quote+1] == s[p.quote] && s[p.quote+2] == s[p.quote] {
		return 3
	}
	return 1
}

func isArgvBreak(c byte) bool {
	switch c {
	case '"', '\'', '`', '\\', ';', '|', '&':
		return true
	}
	return false
}

// quotedElement: the element at i is a quoted string, or several joined by `+` (`"ci:" + "…"`), with nothing between
// them, or outside a `( )` (a shell array's strings are its elements) by blanks alone (Python's `"-p" "…"`), each
// perhaps behind a string prefix of up to two letters (`f"…"`, `rb'…'`) and closed: the strings of the longest such
// run with a blank, a comma, a closer or the text's end after it; nil when there is none. The lists inside each are
// read (body).
func (r *argvReader) quotedElement(i int, adjacent bool, depth int) []argvPart {
	s := r.s
	var parts []argvPart
	end := 0
	for {
		q, e, ok := argvString(s, i)
		if !ok {
			break
		}
		parts = append(parts, argvPart{i, q, e})
		if e >= len(s) || IsSpaceByte(s[e]) || s[e] == ',' || argvCloser(s[e]) {
			end = len(parts)
		}
		next, joined := argvJoined(s, e, adjacent)
		if !joined {
			break
		}
		i = next
	}
	for _, p := range parts[:end] {
		r.body(p.quote, p.hi, depth)
	}
	if end == 0 {
		return nil
	}
	return parts[:end]
}

// argvJoined: where the next string of a run starts after a string ending at e: right after it, after a `+` with or
// without blanks around it, or (adjacent) after blanks alone; false when no string stands there.
func argvJoined(s string, e int, adjacent bool) (int, bool) {
	j := SkipBlanks(s, e)
	if j < len(s) && s[j] == '+' {
		j = SkipBlanks(s, j+1)
	} else if !adjacent && j > e {
		return 0, false
	}
	_, _, ok := argvString(s, j)
	return j, ok
}

// argvString: a quoted string at i, perhaps behind a string prefix of up to two letters, or with its quotes escaped
// (a list inside a JSON string: `"[\"redis-cli\", \"-a\", …]"`), closed: its opening quote and its end.
func argvString(s string, i int) (q, e int, ok bool) {
	if i+1 < len(s) && s[i] == '\\' && (s[i+1] == '"' || s[i+1] == '\'') {
		e, ok = argvEscapedEnd(s, i+1)
		return i + 1, e, ok
	}
	q = i
	for q < len(s) && q-i < 2 && argvPrefixLetter(s[q]) {
		q++
	}
	if q >= len(s) || (s[q] != '"' && s[q] != '\'') {
		return 0, 0, false
	}
	e, ok = argvStringEnd(s, q)
	return q, e, ok
}

// argvMapKey: the element s[i:e], the first after `{` or a comma, opens with a mapping's key: a quoted string or a
// name, then its colon (`"k": v`, `k: v`), not a URL's (`http://`) or Go's `:=`.
func argvMapKey(s string, i, e int) bool {
	k := i
	if _, qe, ok := argvString(s, i); ok {
		k = SkipBlanks(s, qe)
	} else {
		for k < e && (IsNameChar(s[k]) || s[k] == '$') {
			k++
		}
		if k == i {
			return false
		}
	}
	return k < len(s) && s[k] == ':' && (k+1 >= len(s) || s[k+1] != ':' && s[k+1] != '=' && s[k+1] != '/')
}

func argvPrefixLetter(c byte) bool {
	switch c {
	case 'f', 'F', 'r', 'R', 'b', 'B', 'u', 'U':
		return true
	}
	return false
}

// argvStringEnd: past the closing quote of the string opening at i, on its line, or of a triple-quoted one over
// lines (Python's `"""…"""`); a backslash escapes the byte after it except in a backtick string (Go's raw string).
// False when it does not close.
func argvStringEnd(s string, i int) (int, bool) {
	q := s[i]
	if q != '`' && i+2 < len(s) && s[i+1] == q && s[i+2] == q {
		return argvTripleEnd(s, i)
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\n':
			return 0, false
		case '\\':
			if q != '`' {
				j++
			}
		case q:
			return j + 1, true
		}
	}
	return 0, false
}

// argvEscapedEnd: past the escaped closing quote (`\"`) of the string whose escaped opening quote is at q, on its
// line; false when it does not close there.
func argvEscapedEnd(s string, q int) (int, bool) {
	for j := q + 1; j+1 < len(s) && s[j] != '\n'; j++ {
		if s[j] == '\\' {
			if s[j+1] == s[q] {
				return j + 2, true
			}
			j++
		}
	}
	return 0, false
}

// argvTripleEnd: past the closing triple quote of the string a triple quote opens at i; false when it never closes.
func argvTripleEnd(s string, i int) (int, bool) {
	q := s[i]
	for j := i + 3; j+2 < len(s); j++ {
		if s[j] == '\\' {
			j++
			continue
		}
		if s[j] == q && s[j+1] == q && s[j+2] == q {
			return j + 3, true
		}
	}
	return 0, false
}

func argvOpener(c byte) bool { return c == '[' || c == '(' || c == '{' }

func argvCloser(c byte) bool { return c == ']' || c == ')' || c == '}' }
