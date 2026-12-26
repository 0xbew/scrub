package detect

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/lex"
)

// heredocSubLines and heredocSubBytes: a credential's value holding a substitution is read over this many line
// breaks and bytes at most, its heredoc bodies aside.
const (
	heredocSubLines = 40
	heredocSubBytes = 8 << 10
	// heredocSubWords: runs of blanks a value is read through before its substitution opens (`Bearer $(cat <<EOF`).
	heredocSubWords = 4
)

// substitutionHeredocs: the bodies of every heredoc opened inside a command substitution in the value at v (`$(`, `<(`,
// a backtick; nested, in quotes, or after other text of the value), each body skipped as the shell skips it, so the
// substitution is read on past it (`EOF)$(cat <<B`, a second `cat <<B` below). Before any substitution opens, the
// value ends at a `;`, `&`, `|`, line break or fifth run of blanks outside quotes and frames, so a few words before
// one are read through (`Authorization: Bearer $(cat <<EOF`). A here-string's word read in a substitution is hidden
// too. Once one has, every opener up to the
// caps is the value's: no quote, comment or stray `)` read wrong can hide one, only make the read go on. Each value
// is read on its own, so one never stops another's read; the caps bound each, and a read ends as soon as no `<<` is
// left in its reach. Returns the stretch of the first opener's line from that opener that this read covered (lo -1
// when it found none): a read from a sign there would find nothing this one did not.
func substitutionHeredocs(t *heredocText, v int, prev cover) cover {
	s := t.s
	sr := subRead{s: s, angles: t.angles, text: t, covered: stretch{lo: -1, hi: -1}}
	sr.na, _ = slices.BinarySearch(t.angles, v)
	q := t.quotes.before(s, lex.BlanksBefore(s, v)) // the blanks after the sign are no quote's
	sr.r.quote, sr.r.tickBefore = q.quote, q.tick
	// A quote at the value's start closes one that opened at its name (`"TOKEN="$TOKEN`), but opens the value's own
	// after a stray one a blank stands after (`5" screen; password="x`).
	if s[v] == q.quote && q.quoteSpaced {
		sr.r.quote = 0
	}
	sr.r.tickBefore = q.tick && (s[v] != '`' || !q.tickSpaced)
	sr.r.start, sr.r.quoteBefore = v, sr.r.quote != 0
	i := v
	for i < len(s) {
		if nl := lineBreakAt(s, i); nl >= 0 && len(sr.line) > 0 {
			if next := sr.bodies(nl); next != nl {
				if next < len(s) && lex.FileHeaderAt(s, next) {
					break // a body ended at a diff's next file, and so does the value
				}
				i = next
				continue
			}
		}
		sr.freshCaps(i)
		next, at := sr.r.step(s, i)
		hs := sr.hereStringAt(i)
		if prev.has(at) || prev.has(hs) {
			sr.cut(i) // the previous read covered this line from here; openers read before it keep their bodies
			break
		}
		sr.saw(i, at)
		sr.hereString(hs)
		if sr.r.read += next - i; sr.stopped(i, next) {
			sr.covered.hi = min(sr.covered.hi, i)
			if z := sr.zshResume(next); z >= 0 {
				i = z
				continue
			}
			break
		}
		i = next
	}
	sr.covered.hi = min(sr.covered.hi, i)
	return cover{line: sr.covered, at: sr.coveredAt}
}

// cover: the stretch of a read's first opener line it covered, and the openers and here-strings it read there; a later
// read stops only on reaching one of those (one the read passed over, a backtick having closed, is not covered).
type cover struct {
	line stretch
	at   []int
}

// has: whether the read took the opener or here-string at i on its covered line.
func (c cover) has(i int) bool {
	if !c.line.holds(i) {
		return false
	}
	_, found := slices.BinarySearch(c.at, i) // at is in reading order, so sorted
	return found
}

// lineBreakAt: the line break at i, or after a backslash at i (a continuation, or a comment's `\` the reader cannot
// tell from one: a heredoc's body is read from the next line either way, hiding one line more at worst); -1 when
// none.
func lineBreakAt(s string, i int) int {
	switch {
	case s[i] == '\n':
		return i
	case s[i] == '\\' && i+1 < len(s) && s[i+1] == '\n':
		return i + 1
	}
	return -1
}

// subRead: one value's read: its reader, the openers read on the current line, and the stretch of the first
// opener's line it covered.
type subRead struct {
	s         string
	angles    []int
	na        int // the index in angles of the first `<<` at or after the read
	text      *heredocText
	r         valueReader
	line      []pendingOpener
	covered   stretch
	coveredAt []int // the openers and here-strings read on the covered line
	capsFrom  int   // where the caps start afresh: the first opener's line end (-1 once passed)
	zsh       []zshRead
	inZsh     bool // whether the read goes on as zsh reads past a glued `EOF)` (zshResume)
}

// zshRead: where zsh and dash read on past a glued `EOF)`'s bodies, with the reader as it stood at their opener's line
// break: the substitution `EOF)` closes in bash is still open there.
type zshRead struct {
	at int
	r  valueReader
}

// bodies reads the bodies of the current line's openers at its line break i; where reading goes on (i when none was
// read). When zsh and dash read the bodies further (a glued `EOF)`), their reading is kept for zshResume.
func (sr *subRead) bodies(i int) int {
	next, z := readBodies(sr.text, i, sr.line, false)
	sr.line = sr.line[:0]
	if z >= 0 && !lex.FileHeaderAt(sr.s, z) {
		sr.zsh = append(sr.zsh, zshRead{at: z, r: sr.r.fork()})
	}
	return next
}

// zshResume: where the read goes on once the value ended at next as bash reads it (next < 0, no cap): from a kept zsh
// reading, the reader as it stood there, its caps' counts carried on (-1 when none is kept). Past `EOF)` and the
// lines to the word alone, zsh and dash are still in the substitution, so its later openers are the value's.
func (sr *subRead) zshResume(next int) int {
	if next >= 0 || sr.r.capped != capNone || len(sr.zsh) == 0 {
		return -1
	}
	z := sr.zsh[0]
	sr.zsh = sr.zsh[1:]
	z.r.lines, z.r.read, z.r.words = sr.r.lines, sr.r.read, sr.r.words
	sr.r, sr.line, sr.inZsh = z.r, sr.line[:0], true
	sr.na, _ = slices.BinarySearch(sr.angles, z.at) // outOfReach finds the openers from there again
	return z.at
}

// hideRest hides the rest of the text from i, as a cap that ends a read still open does (heredocText.hideRest);
// zsh's read past a glued `EOF)` hides nothing past its caps, since a bash script below one never closes its
// substitution and would be hidden whole.
func (sr *subRead) hideRest(i int) {
	if !sr.inZsh {
		sr.text.hideRest(i)
	}
}

// saw records the opener read at i (at >= 0); the first one starts the covered stretch, the rest of its line (see
// overBytes). Arithmetic opened on that line ends the stretch, since a later read would not start in it.
func (sr *subRead) saw(i, at int) {
	if at >= 0 {
		sr.line = append(sr.line, pendingOpener{at: at, closer: sr.r.openCloser()})
		sr.startCover(at)
	}
	if top := len(sr.r.stack) - 1; top >= 0 && sr.r.stack[top].arith && i < sr.covered.hi {
		sr.covered.hi = i
	}
}

// stopped: whether the read ends at i, reading on at next. A read a cap ends while still open hides the rest of the
// text from the next opener (hideRest); so does one the words or bytes cap ends with a substitution ahead on its line
// (subAhead). A read with no opener left in reach reads on to its end or a cap, since only a cap can still hide
// something, within the text's budget for such reads (farRead), which ends it as the bytes cap does.
func (sr *subRead) stopped(i, next int) bool {
	switch {
	case next < 0:
		sr.cut(i)
		if sr.r.capped == capLines || sr.r.capped == capWords && sr.text.subAhead(i) {
			sr.hideRest(i)
		}
	case sr.overBytes():
		sr.cut(i)
		if sr.openPastCap(i) || sr.text.subAhead(i) {
			sr.hideRest(i) // a word not yet open (a long key) goes on only to its line's end
		}
	case sr.outOfReach(next):
		if sr.text.openerFrom(next) < 0 {
			break // nothing left in the file to read or hide
		}
		if sr.text.farRead(next - i) {
			return false
		}
		sr.cut(i)
		if sr.openPastCap(i) || sr.text.subAhead(i) {
			sr.hideRest(next) // the budget ends the read as the bytes cap would
		}
	default:
		return false
	}
	return true
}

// openPastCap: whether the read a cap cut at i would have read on (openPast), or, past a substitution that closed on
// this line, reached an opener the line still holds (`$(get) && … cat <<EOF`): that line was the value's.
func (sr *subRead) openPastCap(i int) bool {
	end := sr.text.lineEnd(i)
	if len(sr.r.stack) == 0 && sr.r.lastCloser != 0 {
		if k := sr.text.openerFrom(i); k >= 0 && k < end {
			return true
		}
	}
	return sr.r.openPast(sr.s, i, end)
}

// outOfReach: no opener is pending and no `<<` stands within the read's remaining bytes from next. The read moves
// forward between bodies, so the first `<<` at or after next is kept and only moved on.
func (sr *subRead) outOfReach(next int) bool {
	if len(sr.line) > 0 || next < 0 {
		return false
	}
	for sr.na < len(sr.angles) && sr.angles[sr.na] < next {
		sr.na++
	}
	reach := next + heredocSubBytes - sr.r.read
	if sr.covered.lo >= 0 && sr.capsFrom >= 0 {
		reach = sr.capsFrom + heredocSubBytes // the first opener's line has no cap
	}
	return sr.na >= len(sr.angles) || sr.angles[sr.na] >= reach
}

// freshCaps starts the caps afresh once the read reaches the first opener's line end, so the read reaches as far as a
// read from any later sign on that line would.
func (sr *subRead) freshCaps(i int) {
	if sr.covered.lo >= 0 && sr.capsFrom >= 0 && i >= sr.capsFrom {
		sr.r.lines, sr.r.read, sr.capsFrom = 0, 0, -1
	}
}

// startCover starts the covered stretch at the read's first opener or here-string at (see overBytes).
func (sr *subRead) startCover(at int) {
	if sr.covered.lo < 0 {
		sr.covered = stretch{lo: at, hi: lex.LineEnd(sr.s, at)}
		sr.capsFrom = sr.covered.hi
		sr.r.read = 0
	}
	if sr.covered.holds(at) {
		sr.coveredAt = append(sr.coveredAt, at)
	}
}

// overBytes: whether the read has passed its byte cap. The first opener's line has none: the read covers the rest
// of it for every later sign there, and a read from a sign before it stops on reaching that opener (prev).
func (sr *subRead) overBytes() bool {
	if sr.covered.lo >= 0 && sr.capsFrom >= 0 {
		return false
	}
	return sr.r.read > heredocSubBytes
}

// hereString hides the word of the here-string at i (-1: none) read in a substitution (`$(base64 -d <<<c2VjcmV0)`): it is the
// value's text as surely as a heredoc's body is. The word is a shell word, its quoted and substituted parts whole
// (`"a\"b"`, `"$(printf "a b")"`, `$'..'`, `$(..)`, `${..}`, backticks), to the end of the text when one does not
// close. A here-string inside a word already hidden is not read again, so nested ones stay linear.
func (sr *subRead) hereString(i int) {
	if i < 0 {
		return
	}
	lo := lex.SkipBlanks(sr.s, i+3)
	if !sr.text.word.holds(lo) {
		hi := shellWordEnd(sr.s, lo)
		sr.emitWord(lo, hi)
		sr.text.word = stretch{lo, hi}
	}
	sr.startCover(i)
}

// hereStringAt: i when a here-string's `<<<` read in a substitution stands there, else -1.
func (sr *subRead) hereStringAt(i int) int {
	if strings.HasPrefix(sr.s[i:], "<<<") && sr.r.inSub() {
		return i
	}
	return -1
}

// shellWordEnd: where the shell word at i ends: at a blank or operator outside its quoted and substituted parts.
func shellWordEnd(s string, i int) int {
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i += 2
		case c == '"':
			i = doubleQuotedEnd(s, i+1)
		case c == '`' || strings.HasPrefix(s[i:], "$'"):
			i = quotedEnd(s, i)
		case c == '\'':
			i = closeAt(s, i+1, '\'')
		case strings.HasPrefix(s[i:], "$("):
			i = substitutionEnd(s, i+2)
		case strings.HasPrefix(s[i:], "${"):
			i = expansionEnd(s, i+2)
		case strings.IndexByte(" \t\r\n;|&<>()", c) >= 0:
			return i
		default:
			i++
		}
	}
	return i
}

// quotedEnd: just past the quote closing the one at i (a backtick, or `$'`), backslash escapes skipped.
func quotedEnd(s string, i int) int {
	q := s[i]
	if q == '$' {
		i, q = i+1, '\''
	}
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i + 1
		}
	}
	return len(s)
}

// doubleQuotedEnd: just past the `"` closing a double-quoted part whose text starts at i. A substitution in it is read
// whole, its own quotes nested (`"$(printf '%s' "a b")"`), as the shell reads it.
func doubleQuotedEnd(s string, i int) int {
	for i < len(s) {
		switch {
		case s[i] == '\\':
			i += 2
		case s[i] == '"':
			return i + 1
		case strings.HasPrefix(s[i:], "$("):
			i = substitutionEnd(s, i+2)
		case strings.HasPrefix(s[i:], "${"):
			i = expansionEnd(s, i+2)
		case s[i] == '`':
			i = quotedEnd(s, i)
		default:
			i++
		}
	}
	return len(s)
}

// expansionEnd: just past the `}` closing a parameter expansion whose text starts at i, its quoted and substituted
// parts and nested braces read whole (`${PW:-"a b"}`, `${x:-$(cat)}`); the end of the text when none does.
func expansionEnd(s string, i int) int {
	depth := 1
	for i < len(s) {
		switch {
		case s[i] == '\\':
			i += 2
		case s[i] == '\'':
			i = closeAt(s, i+1, '\'')
		case s[i] == '"':
			i = doubleQuotedEnd(s, i+1)
		case s[i] == '`':
			i = quotedEnd(s, i)
		case strings.HasPrefix(s[i:], "$("):
			i = substitutionEnd(s, i+2)
		case strings.HasPrefix(s[i:], "${"):
			depth++
			i += 2
		case s[i] == '}':
			if depth--; depth == 0 {
				return i + 1
			}
			i++
		default:
			i++
		}
	}
	return len(s)
}

// substitutionEnd: just past the `)` closing a substitution whose text starts at i, its quoted parts, nested
// parentheses and its case patterns' `)` (`$(case a in a) echo x;; esac)`) read whole; the end of the text when none
// does.
func substitutionEnd(s string, i int) int {
	cases := []int{0} // per open parenthesis, from the substitution's own: its case commands open
	for i < len(s) {
		top := len(cases) - 1
		switch {
		case s[i] == '\\':
			i += 2
		case s[i] == '\'':
			i = closeAt(s, i+1, '\'')
		case s[i] == '"':
			i = doubleQuotedEnd(s, i+1)
		case s[i] == '`':
			i = quotedEnd(s, i)
		case s[i] == '$':
			i = dollarEnd(s, i)
		case s[i] == ')' && cases[top] > 0:
			i++
		case s[i] == ')':
			if cases = cases[:top]; len(cases) == 0 {
				return i + 1
			}
			i++
		case s[i] == '(':
			cases = append(cases, 0)
			i++
		case s[i] == '#' && wordStart(s, i):
			i = lex.LineEnd(s, i) // a comment: its `)` and quotes close nothing
		case caseAt(s, i) && commandStart(s, i, cases[top] > 0):
			cases[top]++
			i += len("case")
		case cases[top] > 0 && keywordAt(s, i, "esac") && commandStart(s, i, false):
			cases[top]--
			i += len("esac")
		default:
			i++
		}
	}
	return len(s)
}

// dollarEnd: just past a `${...}` or `$(...)` at i read whole, or past the `$` alone.
func dollarEnd(s string, i int) int {
	switch {
	case strings.HasPrefix(s[i:], "${"):
		return expansionEnd(s, i+2)
	case strings.HasPrefix(s[i:], "$("):
		return substitutionEnd(s, i+2)
	}
	return i + 1
}

// closeAt: just past the first c at or after i, or the end of the text.
func closeAt(s string, i int, c byte) int {
	if k := strings.IndexByte(s[i:], c); k >= 0 {
		return i + k + 1
	}
	return len(s)
}

// emitWord hides s[lo:hi] when it holds anything.
func (sr *subRead) emitWord(lo, hi int) {
	if hi > lo {
		sr.text.hide(lo, hi)
	}
}

// cut ends the read at i: the openers already read on its line still have their bodies read.
func (sr *subRead) cut(i int) {
	if le := lex.LineEnd(sr.s, i); len(sr.line) > 0 && le < len(sr.s) {
		sr.bodies(le)
	}
}

// stretch: [lo, hi) of the text.
type stretch struct{ lo, hi int }

// subFrame: one open substitution or group while a value is read: the byte that closes it, the quote open around it
// (restored when it closes, with whether it opened before the value), whether it is arithmetic (`$((`), whose `<<` is a shift, whether it is no substitution at
// all (`${`, an array's `(`), which only keeps its blanks from ending the value, and how many `case` commands are open
// in it, whose patterns' `)` close nothing.
type subFrame struct {
	closer, outerQuote byte
	arith, plain       bool
	outerBefore        bool
	cases              int
}

// valueReader: the substitutions and quotes open at a point of a value, the line breaks and bytes read so far, and
// the closer of the last substitution closed (0 while none has opened).
type valueReader struct {
	stack       []subFrame
	start       int  // where the value starts
	quote       byte // the open quote, one that opened before the value included (`echo "password=$PW"` closes one)
	quoteBefore bool // the open quote is the one that opened before the value
	tickBefore  bool // a backtick pair opened before the value (`Bearer $TOKEN` in inline code): the next backtick closes it
	lines, read int
	words       int // runs of blanks read outside quotes and frames before a substitution opened
	lastCloser  byte
	capped      readCap // the cap that ended the value, if one did
}

// readCap: which cap ended a value's read.
type readCap int

const (
	capNone  readCap = iota
	capLines         // heredocSubLines line breaks
	capWords         // heredocSubWords runs of blanks before a substitution opened
)

// open: whether a line break would not end the value here: a frame or a quote is open. A substitution that closed,
// closed: the value ends with its line, as the shell ends it, so the script after `TOKEN=$(gh auth token)` is not
// read as the value.
func (r *valueReader) open() bool {
	return len(r.stack) > 0 || r.quote != 0
}

// openPast: whether the value is still open past i, where a cap cut it, its line ending at end: a frame is open, or
// the line, read on for its quotes, ends inside one (a JSON string the cap fell in closes; `"…""` then a line break
// does not). A line that runs past the read's reach from i counts as open: hiding is safer than reading it all.
func (r *valueReader) openPast(s string, i, end int) bool {
	return len(r.stack) > 0 || end-i > heredocSubBytes || quoteAtEnd(s[i:end], r.quote) != 0
}

// quoteAtEnd: the quote open at the end of line, read from its start with q open, as the shell reads `"` and `'`.
func quoteAtEnd(line string, q byte) byte {
	for k := 0; k < len(line); k++ {
		c := line[k]
		switch {
		case c == '\\' && q != '\'':
			k++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		}
	}
	return q
}

// step reads at i: where reading goes on (-1 when the value ended), and a heredoc opener's index when one stands at
// i inside a substitution (-1 otherwise; reading then goes on past its word).
func (r *valueReader) step(s string, i int) (next, opener int) {
	ch := s[i]
	switch {
	case ch == '\n':
		return r.lineBreak(s, i), -1
	case ch == '\\' && i+1 < len(s):
		return i + 2, -1 // an escaped byte, or a continuation joining the next line
	case (ch == '<' || ch == '>') && i+1 < len(s) && s[i+1] == '(':
		r.push(')', false) // a process substitution
		return i + 2, -1
	case ch == '<':
		return r.angle(s, i)
	case ch == '`':
		r.backtick()
	case r.quote == '\'' && (strings.HasPrefix(s[i:], "$((") || strings.HasPrefix(s[i:], "${")):
		return i + 1, -1 // literal in single quotes; a frame here could only make an opener read as a shift
	case strings.HasPrefix(s[i:], "$(("):
		r.push(')', true)
		r.stack = append(r.stack, subFrame{closer: ')', arith: true})
		return i + 3, -1
	case strings.HasPrefix(s[i:], "$("):
		r.push(')', false)
		return i + 2, -1
	case strings.HasPrefix(s[i:], "${"):
		r.pushPlain('}')
		return i + 2, -1
	case r.quote != 0:
		if ch == r.quote {
			r.quote, r.quoteBefore = 0, false
		}
	case ch == '"' || ch == '\'':
		r.quote = ch
	case len(r.stack) > 0:
		return r.group(s, i), -1
	case ch == '(':
		r.pushPlain(')') // an array (`PASSWORDS=( "$(cat <<EOF"`)
	case ch == '#' && wordStart(s, i):
		return -1, -1 // a comment, after the value or its closed substitution (`$(gh auth token)  # don't log it`)
	case r.lastCloser == 0 && strings.IndexByte(";&|", ch) >= 0:
		return -1, -1 // a command's end
	case r.lastCloser == 0 && (ch == ' ' || ch == '\t'):
		if i > 0 && s[i-1] != ' ' && s[i-1] != '\t' {
			if r.words++; r.words > heredocSubWords {
				r.capped = capWords
				return -1, -1
			}
		}
	}
	return i + 1, -1
}

// lineBreak: a line break ends the value outside quotes and frames before any substitution has opened, any value
// before a diff's next file (ScrubDiff reads each file apart), and any value past heredocSubLines (capLines).
func (r *valueReader) lineBreak(s string, i int) int {
	r.lines++
	switch {
	case !r.open() || lex.FileHeaderAt(s, i+1) || r.hiddenInQuote(s, i):
		return -1
	case r.lines > heredocSubLines:
		r.capped = capLines
		return -1
	}
	return i + 1
}

// hiddenInQuote: whether the value up to i is only placeholders, in a quote that opened before it and nothing else
// open: a value hidden with the quote's close (`echo "password=<redacted>`), read again, ends with its line.
func (r *valueReader) hiddenInQuote(s string, i int) bool {
	return r.quoteBefore && len(r.stack) == 0 && r.lastCloser == 0 && lex.OnlyPlaceholders(s[r.start:i])
}

// openCloser: the byte closing the innermost open substitution; 0 when none is open (a heredoc below a closed one
// ends at its word alone).
func (r *valueReader) openCloser() byte {
	if top := len(r.stack) - 1; top >= 0 {
		return r.stack[top].closer
	}
	return 0
}

// angle: a heredoc opener with a word at i inside a substitution, or after one closed, quoted or not (a quote read
// wrong must not hide one), and reading goes on past its word; in arithmetic only when its word ends the line or a command (`$((cat <<EOF`, a substitution bash reads once
// the arithmetic fails), since `1<<2` is a shift. Otherwise the run of `<` (a here-string's `<<<` among them) is
// passed.
func (r *valueReader) angle(s string, i int) (next, opener int) {
	top := len(r.stack) - 1
	if r.inSub() && isHeredocOpener(s, i) {
		if _, j, ok := heredocOpenerWord(s, i); ok && (top < 0 || !r.stack[top].arith || wordEndsLine(s, j)) {
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				j++
			}
			return j, i
		}
	}
	j := i + 1
	for j < len(s) && s[j] == '<' {
		j++
	}
	return j, -1
}

// inSub: whether reading is inside a substitution, at any depth, or past one that closed (whatever frame a stray `)`
// or `${` left on top).
func (r *valueReader) inSub() bool {
	if r.lastCloser != 0 {
		return true
	}
	for _, f := range r.stack {
		if !f.plain {
			return true
		}
	}
	return false
}

// wordEndsLine: only blanks and a closing quote stand between j and the line's end, a pipe, redirect or list
// operator, or one `)` (`$((cat <<EOF | base64 -d)`, `$((cat <<EOF) | tr)`); `1<<n))` is a shift.
func wordEndsLine(s string, j int) bool {
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		j++
	}
	j = lex.SkipBlanks(s, j)
	return j >= len(s) || strings.IndexByte("\n\r|>;&", s[j]) >= 0 || s[j] == ')' && !strings.HasPrefix(s[j:], "))")
}

// fork: a copy of the reader whose frames are its own.
func (r *valueReader) fork() valueReader {
	c := *r
	c.stack = slices.Clone(r.stack)
	return c
}

// push opens a substitution closed by closer, keeping the quote open around it.
func (r *valueReader) push(closer byte, arith bool) {
	r.stack = append(r.stack, subFrame{closer: closer, outerQuote: r.quote, outerBefore: r.quoteBefore, arith: arith})
	r.quote, r.quoteBefore = 0, false
}

// pushPlain opens a frame that is no substitution, closed by closer.
func (r *valueReader) pushPlain(closer byte) {
	r.stack = append(r.stack, subFrame{closer: closer, outerQuote: r.quote, outerBefore: r.quoteBefore, plain: true})
	r.quote, r.quoteBefore = 0, false
}

// pop closes the innermost frame, back in the quote open around it.
func (r *valueReader) pop() {
	top := len(r.stack) - 1
	f := r.stack[top]
	r.quote, r.quoteBefore = f.outerQuote, f.outerBefore
	if !f.arith && !f.plain && f.closer == ')' {
		// A closed `$(` keeps its line read (`$(get) && cat <<EOF`); a closed backtick pair is as often inline code in
		// prose (`x`).
		r.lastCloser = f.closer
	}
	r.stack = r.stack[:top]
}

// backtick closes a backtick substitution, or the pair opened before the value, or opens one.
func (r *valueReader) backtick() {
	top := len(r.stack) - 1
	switch {
	case top >= 0 && r.stack[top].closer == '`':
		r.pop()
	case top < 0 && r.tickBefore:
		r.tickBefore = false
	default:
		r.push('`', false)
	}
}

// group reads the byte at i inside a frame; where reading goes on. A `(` opens a group its `)` closes, of its parent's
// kind; a `)` or `}` closes the innermost frame it is the closer of, unless it ends a pattern of a `case` open in it
// (`$(case $env in prod) cat <<EOF`). In a substitution, a `#` starting a word opens a comment, read to its line's
// end (its `)` and quotes are the comment's), and `case` and `esac` at a command's start open and close a case
// command.
func (r *valueReader) group(s string, i int) int {
	top := &r.stack[len(r.stack)-1]
	ch := s[i]
	switch {
	case ch == '(':
		r.stack = append(r.stack, subFrame{closer: ')', arith: top.arith, plain: top.plain})
	case ch == ')' && top.closer == ')' && top.cases > 0:
	case (ch == ')' || ch == '}') && top.closer == ch:
		r.pop()
	case top.arith || top.plain:
	case ch == '#' && wordStart(s, i):
		return commentEnd(s, i, top.closer)
	case caseAt(s, i) && commandStart(s, i, top.cases > 0):
		top.cases++
		return i + len("case")
	case top.cases > 0 && keywordAt(s, i, "esac") && commandStart(s, i, false):
		top.cases--
		return i + len("esac")
	}
	return i + 1
}

// commentEnd: where a `#` comment at i ends: its line's end, or a backtick substitution's closer before it (bash
// reads the backtick pair first).
func commentEnd(s string, i int, closer byte) int {
	end := lex.LineEnd(s, i)
	if closer == '`' {
		if k := strings.IndexByte(s[i:end], '`'); k >= 0 {
			return i + k
		}
	}
	return end
}

// caseAt: whether a case command's word stands at i, a blank after it (`case=x` assigns).
func caseAt(s string, i int) bool {
	return keywordAt(s, i, "case") && i+len("case") < len(s) && (s[i+len("case")] == ' ' || s[i+len("case")] == '\t')
}

// wordStart: whether a word starts at i, so a `#` there opens a comment: after a line break, escaped or not (a
// continuation is read as the blank it most often follows, `get \⏎#`), or after a blank, an operator or a `(` not
// escaped (`a\ #b` and `\;#` are one word), but for a zsh glob's flags (globFlags).
func wordStart(s string, i int) bool {
	if i == 0 || s[i-1] == '\n' {
		return true
	}
	return strings.IndexByte(" \t;(|&", s[i-1]) >= 0 && !escapedAt(s, i-1) && !globFlags(s, i)
}

// globFlags: whether the `#` at i begins a zsh glob's flags or qualifiers: `#`, then bytes that are no blank, quote,
// parenthesis or operator, then `)`, after a `(` glued to the word before it (`*(#q.)`, `x(#i)`, `--hide=(#i)*`).
// Anywhere else the `#` opens a comment, as bash reads it there (`$(# step`, `time -p (#c)`, `a=(#c)`, `]] (#c)`);
// zsh's `ls (#i)*` is hidden with its line.
func globFlags(s string, i int) bool {
	if s[i-1] != '(' || !gluedGlob(s[:i-1]) {
		return false
	}
	j := i + 1
	for j < len(s) && strings.IndexByte(" \t\r\n;|&<>()'\"`$#", s[j]) < 0 {
		j++
	}
	return j < len(s) && s[j] == ')'
}

// globGlueWords: the reserved words a `(` glued to opens no glob after, in bash or zsh (`time(`, `if(`).
var globGlueWords = []string{"!", "{", "}", "[[", "]]", "case", "coproc", "do", "done", "elif", "else", "end",
	"esac", "fi", "for", "foreach", "function", "if", "in", "repeat", "select", "then", "time", "until", "while"}

// gluedGlob: whether p, the text before a `(`, ends in a word a zsh glob's flags may follow: one that is not empty, a
// substitution's `$`, a word of globGlueWords, `time`'s `-p` or `--`, the name `function` or `coproc` takes (bash
// reads `function f(` as `function f (`; as an argument zsh reads a glob, hidden with its line) or an assignment's
// `=` (assignName).
func gluedGlob(p string) bool {
	w := lastWord(p)
	if w == "" || strings.HasSuffix(w, "$") || slices.Contains(globGlueWords, w) {
		return false
	}
	if v, ok := strings.CutSuffix(w, "="); ok {
		return !assignName(strings.TrimSuffix(v, "+"))
	}
	q := strings.TrimRight(p[:len(p)-len(w)], " \t")
	k := lastWord(q)
	switch {
	case k == "function" || k == "coproc":
		return false
	case w == "-p":
		return k != "time"
	case w == "--":
		return k != "time" && (k != "-p" || lastWord(strings.TrimRight(q[:len(q)-len(k)], " \t")) != "time")
	}
	return true
}

// assignName: whether v, a word's text before its `=`, names what an assignment sets: nothing (zsh's `=(`), a name or
// a digit run (zsh's `1=(`), or a subscript's tail (`a[1]`, or `"]` of `a["k -1"]`, cut at a blank); `--hide=(` and
// `./out=(` are globs. Any byte past ASCII counts as a name's: macOS bash checks a name byte by byte with Latin-1
// isalnum, so `a⪪=(` is an array there whose `#c)` is a comment, whatever zsh reads. A byte no shell takes in a name
// (`—x=(`) counts too: at a command's start the comment only hides more; as an argument it is zsh's glob, and an
// opener later on its line is sent, as `main` sends it.
func assignName(v string) bool {
	if v == "" || strings.Contains(v, "]") {
		return true
	}
	for i := 0; i < len(v); i++ {
		if b := v[i]; b < 0x80 && b != '_' && !lex.IsAlnumASCII(b) {
			return false
		}
	}
	return true
}

// lastWord: the run of bytes ending p that are no blank, line break, operator, parenthesis or backtick.
func lastWord(p string) string {
	return p[strings.LastIndexAny(p, " \t\r\n;|&<>()`")+1:]
}

// keywordAt: whether the word at i is word, whole.
func keywordAt(s string, i int, word string) bool {
	return strings.HasPrefix(s[i:], word) && (i == 0 || !isWordByte(s, i-1)) && !isWordByte(s, i+len(word))
}

// commandStart: whether a command starts at i: after an operator, a line break, a group's `(` or `{`, or a reserved
// word a command follows (`then`, `if`, `while`, `!`, …), blanks aside; after a pattern's `)` too when afterPattern.
func commandStart(s string, i int, afterPattern bool) bool {
	j := i
	for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if j == 0 || strings.IndexByte("(;|&\n{`", s[j-1]) >= 0 || afterPattern && s[j-1] == ')' {
		return true
	}
	for _, w := range []string{"then", "do", "else", "if", "elif", "while", "until", "time", "!"} {
		if strings.HasSuffix(s[:j], w) && (j == len(w) || !isWordByte(s, j-len(w)-1)) {
			return true
		}
	}
	return false
}
