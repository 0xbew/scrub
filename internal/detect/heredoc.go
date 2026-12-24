package detect

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// HeredocValues: each heredoc that opens a credential's value after its name and `=` or `:` (`DB_PASSWORD=<<EOF`,
// `token: <<EOF`, mid-line or not), with those opened after it on its line (`<<A <<EOF`), and each heredoc a command
// substitution in the value reads (`password=$(cat <<EOF`, `TOKEN="$(cat <<-'EOF'`, `${PW:-$(cat <<EOF`, in
// backticks too; substitutionHeredocs): its body's span. The scrubber hides them and the audit refuses them live, so
// the two read the same shape. A read stops where an earlier one covered the text from there (heredocSkip), so a
// long line of openers stays linear.
func HeredocValues(s string, emit func(lo, hi int)) {
	var skip heredocSkip
	t := &heredocText{s: s, emit: emit}
	for p := strings.IndexAny(s, "=:"); p >= 0; {
		credentialHeredocs(t, p, &skip)
		k := strings.IndexAny(s[p+1:], "=:")
		if k < 0 {
			return
		}
		p += 1 + k
	}
}

// credentialHeredocs: the bodies of the heredocs of the value after the `=` or `:` at p, when a credential's name
// comes before that sign, and records in skip the stretch a later sign's read of the same kind would add nothing to.
func credentialHeredocs(t *heredocText, p int, skip *heredocSkip) {
	s := t.s
	v := lex.SkipBlanks(s, p+1)
	direct := isHeredocOpener(s, v)
	if !direct && (v >= len(s) || s[v] == '\n' || t.openerFrom(v) < 0 || t.restHidesFrom(v)) || !t.assignsCredential(p) {
		return
	}
	if direct {
		if !skip.direct.holds(p) {
			if _, _, ok := heredocOpenerWord(s, v); ok {
				heredocBodiesAt(t, v, 0)
				skip.direct = stretch{v, lex.LineEnd(s, v)}
			}
		}
		return
	}
	if c := substitutionHeredocs(t, v, skip.sub); c.line.lo >= 0 {
		skip.sub = c
	}
}

// heredocText: one text HeredocValues reads, where its bodies go, and what its reads share: the text's `<<`s and the
// openers of the line last read for earlier bodies.
type heredocText struct {
	s       string
	emit    func(lo, hi int)
	angles  []int
	subs    []int // where substitutions open (substitutionsIn), found once when a cut read asks
	lines   lineOpeners
	quotes  lineQuotes // the quotes open before a value on its line
	word    stretch    // the here-string word last hidden
	rest    stretch    // the rest of the text last hidden past a cap (hideRest)
	file    stretch    // the stretch of a diff file last asked about, to its end (fileEnd)
	logical stretch    // the stretch of a logical line last asked about, to its end (subAhead)
	line    stretch    // the stretch of a line last asked about, to its end (lineEnd)
	opener  stretch    // from where openerFrom last searched to the opener it found (or the file's end: none)
	zsh     map[string]zshSpan
	tails   map[int]int // for each end a hidden span ran to, the earliest start hidden to it (hide)
	far     int         // the bytes read so far by reads with no opener in reach (farRead)
	bracket backRead    // the last read back for an index's `[` (assignsCredential)
}

// heredocSkip: after a direct opener on its line, the stretch whose direct openers are not read again (its read took
// every opener there), and the rest of the last substitution read's first opener line, which a later read stops on
// reaching (that read covered it from there with the same caps).
type heredocSkip struct {
	direct stretch
	sub    cover
}

// holds: whether i is in the stretch.
func (t stretch) holds(i int) bool { return i >= t.lo && i < t.hi }

// firstAngle: the index in angles of the first `<<` at or after v.
func (t *heredocText) firstAngle(v int) int {
	if t.angles == nil {
		t.angles = anglesIn(t.s)
	}
	k, _ := slices.BinarySearch(t.angles, v)
	return k
}

// anglesIn: the index of every `<<` in s that may open a heredoc with a word or a here-string, in order (never nil), so
// a value's read can tell no opener is left in reach. A `<<` no word can follow (`<<=`, `x << (n)`) opens nothing a
// read could hide; one a word, digit or quote follows is kept (`1 << 20`, `cout << "x"`).
func anglesIn(s string) []int {
	out := []int{}
	for i := strings.Index(s, "<<"); i >= 0; {
		if mayOpen(s, i) {
			out = append(out, i)
		}
		k := strings.Index(s[i+1:], "<<")
		if k < 0 {
			break
		}
		i += 1 + k
	}
	return out
}

// mayOpen: whether the `<<` at i is a here-string's or is followed by what can start a heredoc's word (heredocOpenerWord
// reads the word itself): a word byte, a quote, a `\` or a `$`, after an optional `-` or `~` and blanks.
func mayOpen(s string, i int) bool {
	if strings.HasPrefix(s[i:], "<<<") {
		return true
	}
	j := i + 2
	if j < len(s) && (s[j] == '-' || s[j] == '~') {
		j++
	}
	j = lex.SkipBlanks(s, j)
	return j < len(s) && (isWordByte(s, j) || strings.IndexByte(`"'\$`, s[j]) >= 0)
}

// assignsCredential: whether the name assigned at the sign at p is a credential's, past blanks, an appending `+`
// or `||` (`TOKEN+=`, `password ||=`) and an array index (`PASSWORDS[0]=`, `creds[password]=`, either name counting), quoted or not.
func (t *heredocText) assignsCredential(p int) bool {
	s := t.s
	e := operatorStart(s, p)
	if e > 0 && s[e-1] == ']' {
		if k := t.bracket.last(s, e, '['); k >= 0 {
			if isCredentialWord(strings.Trim(s[k+1:e-1], `"'`)) {
				return true
			}
			e = k
		}
	}
	if e > 0 && (s[e-1] == '"' || s[e-1] == '\'') {
		// A quoted name (`"PASSWORD": "$(cat <<EOF"`): the name inside its quotes.
		if k := lastOnLine(s, e-1, s[e-1]); k >= 0 {
			return isCredentialWord(strings.TrimSpace(strings.Trim(s[k+1:e-1], `\`)))
		}
	}
	q := lex.NameRunBefore(s, e)
	return q < e && isCredentialWord(s[q:e])
}

// lastOnLine: the index of the last c before i on i's line, or -1. It reads back only to the nearest c or line
// break, so the signs of a long line (minified JSON's `"password":`) do not each read back to its start.
func lastOnLine(s string, i int, c byte) int {
	for k := i - 1; k >= 0 && s[k] != '\n'; k-- {
		if s[k] == c {
			return k
		}
	}
	return -1
}

// backRead keeps the last answer of lastOnLine for one byte and one text. A read from a later i reads back only to
// where the kept read started and then takes its answer, so the `]`s of a long line with no `[` (`]:]:]:`) read the
// line once rather than back to its start each.
type backRead struct {
	from, found int
	kept        bool
}

// last is lastOnLine(s, i, c); every call on one backRead passes the same s and c.
func (r *backRead) last(s string, i int, c byte) int {
	floor := 0
	if r.kept && r.from <= i {
		floor = r.from
	}
	found := -1
	k := i - 1
	for ; k >= floor && s[k] != '\n'; k-- {
		if s[k] == c {
			found = k
			break
		}
	}
	if k < floor && floor > 0 {
		found = r.found
	}
	r.from, r.found, r.kept = i, found, true
	return found
}

// operatorStart: where the assignment operator ending at the sign at p starts, its blanks aside: `=` alone, or with
// up to three of `+|&?:` before it (`TOKEN+=`, `password ||= <<~EOS`, `PW := ...`).
func operatorStart(s string, p int) int {
	e := lex.BlanksBefore(s, p)
	if s[p] != '=' {
		return e
	}
	for k := 0; k < 3 && e > 0 && strings.IndexByte("+|&?:", s[e-1]) >= 0; k++ {
		e--
	}
	return lex.BlanksBefore(s, e)
}

// isCredentialWord: a credential's name, its dashes aside.
func isCredentialWord(name string) bool {
	return name != "" && vocab.IsCredentialName(lex.TrimDashes(name))
}

// isHeredocOpener: a `<<` at i that is not a here-string's `<<<`.
func isHeredocOpener(s string, i int) bool {
	return strings.HasPrefix(s[i:], "<<") && !strings.HasPrefix(s[i:], "<<<")
}

// heredocBodiesAt: the body of the heredoc whose opener (`<<EOF`, `<<-'END'`) is at i, then of each opener after it
// on its line, each body starting after the one before ends (`cat <<A <<EOF`). A body runs from the next line to its
// terminator line (heredocBodyEnd), or to the end of the text when none stands, as a cut command leaves it. The
// bodies of openers before i on its line come first (lineOpeners.bodyStart).
func heredocBodiesAt(t *heredocText, i int, closer byte) {
	if le := lex.LineEnd(t.s, i); le < len(t.s) {
		readBodies(t, le, []pendingOpener{{at: i, closer: closer}}, true)
	}
}

// pendingOpener: a heredoc opener read on a line whose body starts after that line, and the closer of the
// substitution it stands in (0 when none).
type pendingOpener struct {
	at     int
	closer byte
}

// readBodies: the bodies of the openers on the line that ends at the line break le (and, when sameLine, of every
// later opener on the first one's line), read in turn from the next line; where reading of the line holding the last
// terminator goes on, just past its word (a substitution's `EOF)` closes it there), le when none was read; and where
// zsh and dash read on past the bodies, still in the substitution, when a glued `EOF)` made them read further (-1
// otherwise).
func readBodies(t *heredocText, le int, openers []pendingOpener, sameLine bool) (resume, zsh int) {
	s := t.s
	if sameLine {
		o := openers[len(openers)-1]
		for _, j, ok := heredocOpenerWord(s, o.at); ok; {
			k := nextHeredocOpener(s, j, le)
			if k < 0 {
				break
			}
			openers = append(openers, pendingOpener{at: k, closer: o.closer})
			_, j, ok = heredocOpenerWord(s, k)
		}
	}
	// Read from the next line, and from after the bodies of the line's earlier openers when there are any: an earlier
	// `<<` may be no heredoc (quoted text, `cout << x`), so both readings are hidden.
	aligned, cut := t.lines.bodyStart(t, openers[0].at)
	resume, zsh = bodiesFrom(t, le, le+1, openers)
	switch {
	case cut && aligned < len(s):
		// An earlier body ran past heredocMaxLines: these bodies start somewhere past that cap.
		t.hide(aligned, t.fileEnd(aligned))
	case aligned != le+1 && aligned < len(s):
		// The value reads on from the earlier of the two readings, so no opener between them is passed over.
		r, z := bodiesFrom(t, le, aligned, openers)
		resume = min(resume, r)
		if zsh < 0 || z >= 0 && z < zsh {
			zsh = z
		}
	}
	return resume, zsh
}

// bodiesFrom hides the bodies of openers in turn from lo, the first body's start; where reading of the line holding
// the last terminator goes on (le when none was read). A body whose opener's line also holds its escaped form is
// hidden only when its real terminator stands. Once a substitution's `EOF)` ended a body, the bodies as zsh and dash
// read them, to the word alone (`EOF)` is a body line there), are hidden too (zshBody), and zsh is where that reading
// goes on past them, inside the text (-1 when it is where bash's does, or none stands).
func bodiesFrom(t *heredocText, le, lo int, openers []pendingOpener) (resume, zsh int) {
	s := t.s
	resume = le
	zlo := lo // where the next body starts as zsh and dash read the line
	for _, o := range openers {
		word, j, ok := heredocOpenerWord(s, o.at)
		if !ok {
			continue
		}
		b := t.bodyEnd(lo, word, o.closer)
		if escapedHeredoc(s[j:le], word) && !b.found {
			continue
		}
		t.hide(lo, b.hi)
		if b.glued || zlo != lo {
			zlo = t.zshBody(zlo, word)
		} else {
			zlo = b.next
		}
		if b.next >= len(s) {
			return len(s), -1
		}
		lo, resume = b.next, b.resume
	}
	if zlo == lo || zlo >= len(s) {
		return resume, -1
	}
	return resume, zlo
}

// lineOpeners: the heredoc openers of the line last asked about (a digit-led word, a shift's, aside: `1<<2`) and
// where each one's body starts, found once, so a long line of values is not searched again for each.
type lineOpeners struct {
	start, end int
	at, starts []int
	cut        int // the index in starts of the first start an earlier body's cap set (len(at)+1: none)
}

// bodyStart: where the body of the opener at i starts: after the bodies of the openers before it on its line, which
// the shell reads first (`cat <<EOF >f; PASSWORD=$(cat <<EOF)`); cut when an earlier body ran past heredocMaxLines, the
// start then being where that cap stopped.
func (l *lineOpeners) bodyStart(t *heredocText, i int) (start int, cut bool) {
	s := t.s
	if i < l.start || i >= l.end || l.end == 0 {
		l.start, l.end, l.at, l.starts = lex.LineStart(s, i), lex.LineEnd(s, i), l.at[:0], l.starts[:0]
		for k := nextHeredocOpener(s, l.start, l.end); k >= 0; k = nextHeredocOpener(s, k+2, l.end) {
			if w, _, _ := heredocOpenerWord(s, k); w == "" || w[0] < '0' || w[0] > '9' {
				l.at = append(l.at, k)
			}
		}
		l.starts = append(l.starts, min(l.end+1, len(s)))
		l.cut = len(l.at) + 1
	}
	n, _ := slices.BinarySearch(l.at, i)
	for len(l.starts) <= n {
		next, capped := l.nextStart(t, len(l.starts)-1)
		if capped && l.cut > len(l.starts) {
			l.cut = len(l.starts)
		}
		l.starts = append(l.starts, next)
	}
	return l.starts[n], n >= l.cut
}

// nextStart: where the body after that of the line's k-th opener starts, and whether that body ran past
// heredocMaxLines (the start is then where the cap stopped).
func (l *lineOpeners) nextStart(t *heredocText, k int) (int, bool) {
	s, lo := t.s, l.starts[k]
	word, j, ok := heredocOpenerWord(s, l.at[k])
	if lo >= len(s) || !ok || escapedHeredoc(s[j:l.end], word) {
		return lo, false
	}
	b := t.bodyEnd(lo, word, 0)
	if b.capped {
		return b.cutAt, true
	}
	return b.next, false
}

// escapedHeredoc: whether the rest of an opener's line holds the heredoc written with escaped line breaks (JSON:
// `<<EOF\nx\nEOF`), which its own reading reads: a `\n` then the word as a whole line (escaped tabs and blanks
// before it). A `\n` alone (`tr -d '\n'`) is no line break of the heredoc.
func escapedHeredoc(rest, word string) bool {
	if word == "" {
		return false
	}
	for k := strings.Index(rest, `\n`); k >= 0; {
		w := k + 2
		for {
			if strings.HasPrefix(rest[w:], `\t`) {
				w += 2
			} else if w < len(rest) && rest[w] == ' ' {
				w++
			} else {
				break
			}
		}
		if e := w + len(word); strings.HasPrefix(rest[w:], word) && !isWordByte(rest, e) {
			return true
		}
		n := strings.Index(rest[k+2:], `\n`)
		if n < 0 {
			return false
		}
		k += 2 + n
	}
	return false
}

// nextHeredocOpener: the first heredoc opener with a word in s[from:to], or -1.
func nextHeredocOpener(s string, from, to int) int {
	for i := from; i < to; i++ {
		if s[i] != '<' {
			continue
		}
		if isHeredocOpener(s, i) {
			if _, _, ok := heredocOpenerWord(s, i); ok {
				return i
			}
		}
		for i+1 < to && s[i+1] == '<' {
			i++
		}
	}
	return -1
}

// heredocOpenerWord: the word of the heredoc opener at i (`<<EOF`, `<<-'END'`, `<< EOF`, `<<\EOF`, `<<END-PW`, `<<!`)
// and where it ends (before a closing quote); false when there is no word or a quoted word does not close on its
// line. An unquoted word is a run of isWordByte.
func heredocOpenerWord(s string, i int) (string, int, bool) {
	j := i + 2
	if j < len(s) && (s[j] == '-' || s[j] == '~') {
		j++
	}
	j = lex.SkipBlanks(s, j)
	if j < len(s) && s[j] == '\\' {
		j++ // `<<\EOF`, a quoted word
	}
	var quote byte
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		quote = s[j]
		j++
	}
	w := j
	if quote != 0 {
		// A quoted word is every byte to its closing quote on the line (`'END-CERT'`); an empty one (`<<''`) ends at an
		// empty line.
		k := strings.IndexByte(s[j:lex.LineEnd(s, j)], quote)
		if k < 0 {
			return "", 0, false
		}
		return s[j : j+k], j + k, true
	}
	if j < len(s) && s[j] == '$' && isWordByte(s, j+1) {
		j++ // `<<$W`: bash takes the word as written
	}
	for isWordByte(s, j) {
		j++
	}
	if j == w {
		return "", 0, false
	}
	return s[w:j], j, true
}

// isWordByte: whether the byte at i belongs to an unquoted heredoc word: a letter, digit or one of `_-!@%` (`EOF`,
// `END-PW`, `!`). Anything else ends it, so a regex or code that only looks like an opener (`<<[-~]?`, `<<~EOS.strip`)
// opens no body, or one that ends at its word.
func isWordByte(s string, i int) bool {
	return i < len(s) && (lex.IsWordAt(s, i) || strings.IndexByte("_-!@%", s[i]) >= 0)
}

// bodyEnd: where a heredoc body ends (hi), where the line after its terminator starts (next), and where reading of
// the terminator's line goes on just past its word (resume); next and resume are the end of the text or the diff's
// next file when no terminator stands or heredocMaxLines ran out.
type bodyEnd struct {
	hi, next, resume int
	found            bool // whether a terminator line stood
	glued            bool // whether it was the word glued to a `$(`'s closer (`EOF)`); a backtick ends the body in every shell
	capped           bool // whether heredocMaxLines ran out first, at cutAt
	cutAt            int
}

// bodyEnd: where the heredoc body starting at lo ends, before its terminator line (a diff row's marker aside); at the
// end of the text or a diff's next file when none stands, or when none stands in heredocMaxLines lines: a body the cap
// cut is hidden to the end rather than sent.
func (t *heredocText) bodyEnd(lo int, word string, closer byte) bodyEnd {
	s, k := t.s, lo
	for n := 0; n < heredocMaxLines && k < len(s); n++ {
		if lex.FileHeaderAt(s, k) {
			// A diff's next file ends the body, as the text's end does: ScrubDiff reads each file apart.
			return bodyEnd{hi: bodyBeforeTerminator(s, lo, k), next: k, resume: k}
		}
		e := lex.LineEnd(s, k)
		if isTerminatorLine(s, k, e, word, closer) {
			return bodyEnd{hi: bodyBeforeTerminator(s, lo, k), next: min(e+1, len(s)),
				resume: k + strings.Index(s[k:e], word) + len(word), found: true,
				glued: closer == ')' && !isTerminatorLine(s, k, e, word, 0)}
		}
		if e >= len(s) {
			return bodyEnd{hi: len(s), next: len(s), resume: len(s)}
		}
		k = e + 1
	}
	end := len(s)
	if k < len(s) && !lex.FileHeaderAt(s, k) {
		end = t.fileEnd(k)
	} else if k < len(s) {
		end = k
	}
	hi := end
	if end < len(s) {
		hi = bodyBeforeTerminator(s, lo, end)
	}
	return bodyEnd{hi: hi, next: end, resume: end, capped: end > k, cutAt: k}
}

// isTerminatorLine: whether the line s[k:e] ends a heredoc of word (isTerminator), as written or as a diff row, its
// marker aside.
func isTerminatorLine(s string, k, e int, word string, closer byte) bool {
	line := strings.TrimSpace(s[k:e])
	return isTerminator(line, word, closer) || len(line) > 1 && strings.IndexByte("+- ", s[k]) >= 0 &&
		isTerminator(strings.TrimSpace(s[k+1:e]), word, closer)
}

// isTerminator: a trimmed line that ends a heredoc of word: the word alone, or, inside a command substitution, the
// word glued to the substitution's closer, the closer not glued to a word (`EOF)`, `EOF)"`, `EOF) | base64`).
func isTerminator(line, word string, closer byte) bool {
	rest, ok := strings.CutPrefix(line, word)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	return closer != 0 && rest[0] == closer && !lex.IsWordAt(rest, 1)
}

// bodyBeforeTerminator: the body's end when its terminator line starts at k.
func bodyBeforeTerminator(s string, lo, k int) int {
	if k > lo {
		// The last body line's break (and its carriage return) stays with the terminator.
		hi := k - 1
		if hi > lo && s[hi-1] == '\r' {
			hi--
		}
		return hi
	}
	return lo
}

// heredocMaxLines: a heredoc body is read this many lines at most.
const heredocMaxLines = 2000

// HeredocAt: a real heredoc opener at i (`<<EOF` then a line break), its body's span.
func HeredocAt(s string, i int) (bodyLo, bodyHi int, ok bool) {
	word, j, ok := heredocOpener(s, i)
	if !ok {
		return 0, 0, false
	}
	le := lex.LineEnd(s, j)
	rest := s[j:le]
	// An opener followed by an escaped line break is not one (JSON): the escaped heredoc.
	if strings.Contains(rest, `\n`) || le-j > 2000 || le >= len(s) {
		return 0, 0, false
	}
	body := le + 1
	return body, heredocLinesEnd(s, body, word), true
}

// heredocOpener: the terminator word a `<<` opener at i names (after an optional `-` or `~`,
// perhaps in matching quotes) and the end of the opener; not ok when no word follows or its
// quote is not closed.
func heredocOpener(s string, i int) (word string, end int, ok bool) {
	if !strings.HasPrefix(s[i:], "<<") {
		return "", 0, false
	}
	j := i + 2
	if j < len(s) && (s[j] == '-' || s[j] == '~') {
		j++
	}
	var quote byte
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		quote = s[j]
		j++
	}
	w := j
	for j < len(s) && lex.IsWordAt(s, j) {
		j++
	}
	if j == w {
		return "", 0, false
	}
	word = s[w:j]
	if quote != 0 {
		if j >= len(s) || s[j] != quote {
			return "", 0, false
		}
		j++
	}
	return word, j, true
}

// heredocLinesEnd: the end of a heredoc body that starts at body: before the first line that is
// word alone (blanks aside), before an unterminated last line, or after the 200th line; the last
// body line's break stays with the terminator.
func heredocLinesEnd(s string, body int, word string) int {
	k := body
	for n := 0; n < 200 && k < len(s); n++ {
		e := lex.LineEnd(s, k)
		line := strings.TrimRight(s[k:e], "\r")
		if strings.TrimSpace(line) == word {
			break
		}
		if e >= len(s) {
			break // a body line must end with its line break
		}
		k = e + 1
	}
	if k > body && s[k-1] == '\n' {
		k-- // the last body line's break stays with the terminator
	}
	return k
}

// escapedHeredocEnd: a heredoc written with escaped line breaks (`<<EOF\nx\nEOF`): one
// word to the next real space.
func escapedHeredocEnd(s string, i int) int {
	if !strings.HasPrefix(s[i:], "<<") {
		return i
	}
	le := lex.LineEnd(s, i)
	k := strings.Index(s[i:le], `\n`)
	if k < 0 {
		return i
	}
	j := i + k
	for j < le && !lex.IsSpaceByte(s[j]) && s[j] != '"' {
		if s[j] == '\\' && j+1 < le {
			j += 2
			continue
		}
		j++
	}
	return j
}

// heredocOpenerEnd: just past a heredoc's opener (`<<-"EOF"`) at i.
func heredocOpenerEnd(s string, i int) int {
	j := i + 2
	if j < len(s) && (s[j] == '-' || s[j] == '~') {
		j++
	}
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		j++
	}
	for j < len(s) && lex.IsWordAt(s, j) {
		j++
	}
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		j++
	}
	return j
}
