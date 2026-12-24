package detect

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/lex"
)

// hideRest hides the text from the first heredoc opener or here-string at or after from to the end of the text, or
// to a diff's next file (ScrubDiff reads each file apart): a read a cap stopped could not tell which of them are the
// value's, and hiding them is safer than sending them.
func (t *heredocText) hideRest(from int) {
	if t.rest.holds(from) {
		return // an earlier read hid from before here to the same end
	}
	k := t.openerFrom(from)
	if k < 0 || t.rest.holds(k) {
		return // none, or already hidden to the same end by an earlier read
	}
	end := t.fileEnd(k)
	if t.s[end-1] == '\n' {
		end-- // the line break before the next file stays
	}
	t.hide(k, end)
	t.rest = stretch{k, end}
}

// hide emits s[lo:hi], unless a span already hidden ran to hi from lo or before: the spans that run to a file's end
// (a body no terminator ends, its zsh reading, the rest past a cap) come once per value that reads them, and each
// reader of the emits reads a span whole.
func (t *heredocText) hide(lo, hi int) {
	if from, ok := t.tails[hi]; ok && from <= lo {
		return
	}
	if t.tails == nil {
		t.tails = map[int]int{}
	}
	t.tails[hi] = lo
	t.emit(lo, hi)
}

// farRead: whether a read with no opener left in reach may read n more bytes on. Such reads share a budget of
// farReadBudget times the text's length, so values that each read 8 KiB of a long line stay linear; one that finds it
// spent ends as the bytes cap ends a read.
func (t *heredocText) farRead(n int) bool {
	t.far += n
	return t.far <= farReadBudget*len(t.s)+heredocSubBytes
}

// farReadBudget: how many times its length a text's reads with no opener in reach may read in all.
const farReadBudget = 4

// restHidesFrom: whether the next `<<` after v is inside the rest hideRest already hid, so a read from v could hide
// nothing more: every body it reads starts after an opener there, and it ends where that rest does.
func (t *heredocText) restHidesFrom(v int) bool {
	k := t.firstAngle(v)
	return k < len(t.angles) && t.rest.holds(t.angles[k])
}

// openerFrom: the first `<<` at or after from that opens a heredoc with a word or a here-string, before a diff's next
// file; -1 when none.
func (t *heredocText) openerFrom(from int) int {
	end := t.fileEnd(from)
	if t.opener.holds(from) {
		// The last search passed no opener between here and where it stopped.
		if t.opener.hi >= end {
			return -1
		}
		return t.opener.hi
	}
	k := end
	for n := t.firstAngle(from); n < len(t.angles) && t.angles[n] < end; n++ {
		if a := t.angles[n]; strings.HasPrefix(t.s[a:], "<<<") || isHeredocOpener(t.s, a) && hasOpenerWord(t.s, a) {
			k = a
			break
		}
	}
	t.opener = stretch{from, k}
	if k >= end {
		return -1
	}
	return k
}

// hasOpenerWord: whether the heredoc opener at i has a word.
func hasOpenerWord(s string, i int) bool {
	_, _, ok := heredocOpenerWord(s, i)
	return ok
}

// fileEnd: lex.FileEnd, kept for the diff file last asked about, so many cut reads in one file search it once.
func (t *heredocText) fileEnd(i int) int {
	if !t.file.holds(i) {
		t.file = stretch{i, lex.FileEnd(t.s, i)}
	}
	return t.file.hi
}

// lineEnd: lex.LineEnd, kept for the line last asked about, so the capped values of one long line search it once.
func (t *heredocText) lineEnd(i int) int {
	if !t.line.holds(i) {
		t.line = stretch{i, lex.LineEnd(t.s, i)}
	}
	return t.line.hi
}

// subAhead: whether a substitution opens (`$(`, `<(`, `>(`, a backtick) after i on its line, `\`-continued lines
// joined: a value the words or bytes cap cut could have read on to a `<<`. The line's end is kept, so the values of
// one long line search it once.
func (t *heredocText) subAhead(i int) bool {
	if t.subs == nil {
		t.subs = substitutionsIn(t.s)
	}
	if !t.logical.holds(i) {
		t.logical = stretch{i, logicalLineEnd(t.s, i, len(t.s))}
	}
	n, _ := slices.BinarySearch(t.subs, i)
	return n < len(t.subs) && t.subs[n] < t.logical.hi
}

// logicalLineEnd: the first line break at or after i that no `\` continues, or to when none stands before it.
func logicalLineEnd(s string, i, to int) int {
	for i < to {
		k := strings.IndexByte(s[i:to], '\n')
		if k < 0 {
			return to
		}
		if i+k == 0 || s[i+k-1] != '\\' {
			return i + k
		}
		i += k + 1
	}
	return to
}

// substitutionsIn: the index of every `$(`, `<(`, `>(` and backtick in s, in order (never nil).
func substitutionsIn(s string) []int {
	out := []int{}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '`':
			out = append(out, i)
		case '$', '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				out = append(out, i)
			}
		}
	}
	return out
}

// zshBody hides the body from lo as zsh and dash read it, to the word alone (a substitution's `EOF)` is a body line
// there), or to the end of the text or a diff's next file when none stands in heredocMaxLines lines, as a cut text
// leaves it; where the next body starts in that reading. A body inside the last one read for the same word would end
// where it did, so it is not read again, whatever other words were read between.
func (t *heredocText) zshBody(lo int, word string) int {
	if z, ok := t.zsh[word]; ok && z.span.holds(lo) {
		return z.next
	}
	b := t.bodyEnd(lo, word, 0)
	t.hide(lo, b.hi)
	if t.zsh == nil {
		t.zsh = map[string]zshSpan{}
	}
	t.zsh[word] = zshSpan{span: stretch{lo, b.hi}, next: b.next}
	return b.next
}

// zshSpan: the last body zshBody hid for a word, and where the body after it starts.
type zshSpan struct {
	span stretch
	next int
}

// lineQuotes: how far the line last asked about has been read for its quotes, and what is open there, read two
// ways (quoteScan), so the values of a long line read it once.
type lineQuotes struct {
	at          int
	read        bool // whether at holds a reading
	shell, bare quoteScan
}

// quoteScan: the quote and backtick pair open at a point of a line, read as the shell reads it, or, bare, with every
// `'` read as an apostrophe; and whether a blank stood in each since it opened (spaced: `5" screen;` is an inch mark
// more likely than a string, `"TOKEN=` a string).
type quoteScan struct {
	quote                   byte
	tick                    bool
	bare                    bool
	quoteSpaced, tickSpaced bool
}

// before: what is open at v, read from the start of its line: a value inside a string or inline code that opened
// before it (`curl -H "Authorization: Bearer $TOKEN"`, a backtick pair around `Authorization: Bearer $TOKEN` in
// Markdown) closes that quote rather than opening one. Where the shell's reading leaves a `'` open, the `'` is read
// as an apostrophe (prose: `it's`), as no quote. Values are asked about in order.
func (q *lineQuotes) before(s string, v int) quoteScan {
	if !q.read || v < q.at {
		q.at, q.read = lex.LineStart(s, v), true
		q.shell, q.bare = quoteScan{}, quoteScan{bare: true}
	}
	for ; q.at < v; q.at++ {
		c := s[q.at]
		if c == '\\' && q.at+1 < v && q.shell.quote != '\'' {
			q.at++
			continue
		}
		q.shell.read(c)
		q.bare.read(c)
	}
	if q.shell.quote == '\'' {
		return q.bare
	}
	return q.shell
}

// read takes in the line's next byte c.
func (r *quoteScan) read(c byte) {
	blank := c == ' ' || c == '\t'
	r.quoteSpaced = r.quoteSpaced || blank
	r.tickSpaced = r.tickSpaced || blank
	switch {
	case c == '\n':
		r.quote, r.tick = 0, false
	case r.quote == '\'':
		if c == '\'' {
			r.quote = 0
		}
	case c == '`':
		r.tick, r.tickSpaced = !r.tick, false
	case r.quote == '"':
		if c == '"' {
			r.quote = 0
		}
	case c == '"' || c == '\'' && !r.bare:
		r.quote, r.quoteSpaced = c, false
	}
}
