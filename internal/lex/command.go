package lex

import (
	"slices"
	"strings"
)

// A command's words: each position after a space or tab up to an unquoted `|` `;` `&` or the line end (continuations
// join), quoted arguments read whole. A redirection's `&` or `|` (`2>&1`, `&>f`, `>|f`) ends no command. The scrubber's
// option readers and the audit's read a program's arguments this way.

// CommandArgs returns where each argument of the command whose program, program, is mentioned at p starts.
func CommandArgs(s string, p int, program string) []int {
	return readCommand(s, p, p+len(program), false).args
}

// CommandEnd returns the end of the command that starts at p: the first line break, `;`, or `|` or `&` (not a
// redirection's) outside a quoted argument closed on its line (`-e "use x; select 1" -pSECRET`), continuations joined.
func CommandEnd(s string, p int) int {
	end := p
	for end < len(s) {
		if n := ContAt(s, end); n > 0 {
			end += n
			continue
		}
		if CommandBreakAt(s, end) {
			break
		}
		end = commandArgSkip(s, end)
	}
	return min(end, len(s))
}

// CommandsAt returns the arguments (CommandArgs) of the command of program at each of mentions, in their order, but
// none for a mention whose own reading would start at a position where a command read before it read too: from there
// on its reading is that command's, so its arguments are the last ones of that command's, read with it. A reader of
// each argument alone finds nothing new in them, and neither does one that reads them in order (a config command's
// key and then its value, a host and then its `user:password`, echo's options and then what it prints): it finds no
// more in a command's last arguments than in all of them. A mention that is an argument of the command before it is
// one (`git config k v git config k v`); `/git config k/git config k` is another. A line repeating a command is read
// once, so it stays linear.
func CommandsAt(s, program string, mentions []int) [][]int {
	var out [][]int
	var open []commandReading // the commands read so far whose reading may hold the next mention's start
	for _, p := range mentions {
		from := p + len(program)
		open = slices.DeleteFunc(open, func(r commandReading) bool { return r.end < from })
		if slices.ContainsFunc(open, func(r commandReading) bool { return r.readAt(from) }) {
			continue
		}
		r := readCommand(s, p, from, true)
		open = append(open, r)
		out = append(out, r.args)
	}
	return out
}

// commandReading is what reading one command found: where reading started (from) and stopped (end), where each
// argument starts, and each span it stepped over whole (a quoted argument, an escaped byte, a continuation) as
// (lo, hi): it read lo, then went on at hi, reading no position between.
type commandReading struct {
	from, end int
	args      []int
	jumps     [][2]int
}

// readAt reports whether the reading read position i: from there on, a reading that starts at i steps as it did.
func (r commandReading) readAt(i int) bool {
	if i < r.from || i > r.end {
		return false
	}
	// The last span stepped over that starts before i holds i when it goes on past it.
	k, _ := slices.BinarySearchFunc(r.jumps, i, func(j [2]int, i int) int { return j[0] - i })
	return k == 0 || r.jumps[k-1][1] <= i
}

// readCommand reads the command whose program is mentioned at p and whose words are read from from on; it keeps the
// spans it steps over when jumps is true.
func readCommand(s string, p, from int, jumps bool) commandReading {
	r := commandReading{from: from}
	i := from
	for i < len(s) {
		next := i + ContAt(s, i)
		switch {
		case next > i:
		case CommandBreakAt(s, i):
			r.end = i
			return r
		default:
			if (i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || (i >= 2 && s[i-1] == '\n' && s[i-2] == '\\')) && i > p {
				r.args = append(r.args, i)
			}
			next = commandArgSkip(s, i)
		}
		if jumps && next > i+1 {
			r.jumps = append(r.jumps, [2]int{i, next})
		}
		i = next
	}
	r.end = i
	return r
}

// commandArgSkip returns where reading goes on after the byte at i of a command: past an escaped byte, or past a
// quoted argument closed on its line, else the next byte.
func commandArgSkip(s string, i int) int {
	switch s[i] {
	case '\\':
		i += 2
	case '\'':
		if k := strings.IndexByte(s[i+1:LineEnd(s, i+1)], '\''); k >= 0 {
			i += k + 2
		} else {
			i++
		}
	case '"':
		e := DqEndLine(s, i)
		if e > i+1 && s[e-1] == '"' {
			i = e
		} else {
			i++
		}
	default:
		i++
	}
	return i
}

// CommandBreakAt reports whether the byte at i ends a command: a line break, `;`, or a `|` or `&` that is no
// redirection's.
func CommandBreakAt(s string, i int) bool {
	switch s[i] {
	case '\n', ';':
		return true
	case '|':
		return !RedirectionPipe(s, i)
	case '&':
		return !RedirectionAmp(s, i)
	}
	return false
}
