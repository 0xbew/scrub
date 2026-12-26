package lex

import "sort"

// The reads below keep an answer for one text, so a value on a long line, or on lines continued many times, is read
// once rather than once per value on it. Each holds no text: its owner keeps one per text and starts a new one for
// another text.

// WordRun keeps where a read of words stops, by each word end it stood on. The read goes on from a word's end the
// same way whatever came before it, so a later read that reaches one of those ends stops where the first did.
type WordRun struct {
	stops map[int]int
	path  []int
}

// Stop returns where the read standing at end stops. next gives the end of the word after end, or end itself where
// the read stops there.
func (w *WordRun) Stop(end int, next func(end int) int) int {
	path := w.path[:0]
	stop := end
	for {
		if known, ok := w.stops[stop]; ok {
			stop = known
			break
		}
		path = append(path, stop)
		e := next(stop)
		if e == stop {
			break
		}
		stop = e
	}
	if w.stops == nil {
		w.stops = map[int]int{}
	}
	for _, e := range path {
		w.stops[e] = stop
	}
	w.path = path[:0]
	return stop
}

// LineRead keeps the last read of a line on past its continuations (detect's ContLineEnd): a read from any byte of
// those lines before their end, other than a line break, takes the same steps once it reaches that byte's line, since
// the read looks only at each line's end and the backslashes before it.
type LineRead struct{ from, to int }

// End returns read(s, v), the last answer again when v stands on the lines that read covered.
func (r *LineRead) End(s string, v int, read func(s string, i int) int) int {
	if r.from <= v && v < r.to && s[v] != '\n' {
		return r.to
	}
	r.from, r.to = v, read(s, v)
	return r.to
}

// Steps keeps the last read that steps through a text a byte at a time, jumping over some parts (a quoted part, a
// continuation): a read started from any byte it stood on takes the same steps from there, to the same end, when the
// read looks only at the bytes it stands on. The read calls Start, Jump for each jump and End.
type Steps struct {
	from, to int
	jumps    []jump
}

// jump: the read went from one byte straight to a later one, over the bytes between.
type jump struct{ from, to int }

// Ended returns the last read's end, when that read stood on i; a nil r kept none.
func (r *Steps) Ended(i int) (int, bool) {
	if r == nil || i < r.from || i >= r.to {
		return 0, false
	}
	k := sort.Search(len(r.jumps), func(k int) bool { return r.jumps[k].from >= i })
	if k > 0 && i < r.jumps[k-1].to {
		return 0, false
	}
	return r.to, true
}

// Start begins a read from i; a nil r keeps nothing.
func (r *Steps) Start(i int) {
	if r != nil {
		r.from, r.to, r.jumps = i, i, r.jumps[:0]
	}
}

// Jump records that the read went from from straight to to.
func (r *Steps) Jump(from, to int) {
	if r != nil {
		r.jumps = append(r.jumps, jump{from, to})
	}
}

// End records where the read ended, and returns it.
func (r *Steps) End(to int) int {
	if r != nil {
		r.to = to
	}
	return to
}
