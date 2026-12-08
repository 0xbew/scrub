package audit

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/detect"
	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// configSets: a live credential given as a config command's argument: after a key that names one
// (vocab.ConfigCommands), as the password of a `user:password` after a host (vocab.HostCredentialCommands), and
// piped by `echo` or `printf` into an option that reads one from standard input.
func (a *auditor) configSets() {
	for _, cc := range vocab.ConfigCommands {
		a.configCommand(cc, a.keyValues)
	}
	for _, cc := range vocab.HostCredentialCommands {
		a.configCommand(cc, a.hostPasswords)
	}
	a.stdinPipes()
}

// configCommand: read reads the keys and values of each command of cc.
func (a *auditor) configCommand(cc vocab.ConfigCommand, read func(args []int)) {
	for _, args := range keyArgs(a.s, cc.Program, cc.Sub) {
		read(args)
	}
}

// keyValues: the live arguments after the first key in args that names a credential (vocab.IsConfigCredentialKey),
// options included: one may stand between the key and its value.
func (a *auditor) keyValues(args []int) {
	for i, k := range args {
		if vocab.IsConfigCredentialKey(crudeWord(a.s, k)) {
			for _, v := range args[i+1:] {
				a.liveArg(v, v)
			}
			return
		}
	}
}

// hostPasswords: a live password in a `user:password` argument after any key but a list's (vocab.ColonListKeys).
func (a *auditor) hostPasswords(args []int) {
	for i := 1; i < len(args); i++ {
		if !vocab.ColonListKeys[strings.ToLower(crudeWord(a.s, args[i-1]))] {
			a.hostPassword(args[i])
		}
	}
}

// keyArgs: for each command of program in s, its arguments after the first one that is sub (its keys and values).
// A mention that is an argument of the command before it is skipped: that command's arguments already hold its own,
// and one long line repeating the command stays linear.
func keyArgs(s, program, sub string) [][]int {
	var out [][]int
	var prev []int
	for _, p := range detect.Programs(s, program) {
		if _, found := slices.BinarySearch(prev, p); found {
			continue
		}
		prev = detect.CommandArgs(s, p, program)
		for i, at := range prev {
			if crudeWord(s, at) == sub {
				out = append(out, prev[i+1:])
				break
			}
		}
	}
	return out
}

// crudeWord: the argument at at, read with the audit's own extent, its quotes trimmed.
func crudeWord(s string, at int) string {
	lo, hi := lex.CrudeValue(s, at)
	// A key is one word: a quoted span read whole (`--password-file x`, in backticks) is not one key.
	w, _, _ := strings.Cut(strings.Trim(s[lo:hi], "\"'`"), " ")
	return w
}

// liveArg: a hit when the argument at at, read from v on, is live.
func (a *auditor) liveArg(at, v int) {
	_, hi := lex.CrudeValue(a.s, at)
	if v < hi && live(a.s[v:hi]) {
		a.hitAt("secret:flag-value", v, hi)
	}
}

// hostPassword: the argument at at, when it is `user:password` with a live password.
func (a *auditor) hostPassword(at int) {
	w := crudeWord(a.s, at)
	k := strings.IndexByte(w, ':')
	if k <= 0 || k+1 >= len(w) || strings.Contains(w[:k], "/") || w[k+1] == '/' {
		return
	}
	a.liveArg(at, strings.IndexByte(a.s[at:], ':')+at+1)
}

// stdinPipes: for each option that reads a credential from standard input, standing as a word of its own (no name
// character glued to it), the arguments of an `echo` or `printf` that pipes (`|` or `|&`) into its command: no `;`,
// `&` or line break but a continuation between.
func (a *auditor) stdinPipes() {
	s := a.s
	for _, opt := range vocab.StdinSecretOptions {
		from := 0
		for at := strings.Index(s, opt); at >= 0; at = lex.NextByte(s, opt[0], at+1) {
			e := at + len(opt)
			if !strings.HasPrefix(s[at:], opt) || (at > 0 && lex.IsNameChar(s[at-1])) || (e < len(s) && lex.IsNameChar(s[e])) {
				continue
			}
			// Only a pipe after the option before this one is new: an earlier one was read for that option.
			k := strings.LastIndexByte(s[from:at], '|')
			pipe := from + k
			from = at
			if k < 0 || commandBreak(s, pipe+1, at) || bareLineBreak(s[pipe:at]) {
				continue
			}
			a.pipedEchoes(pipedCommandStart(s, pipe), pipe)
		}
	}
}

// pipedEchoes: the live arguments of an `echo` or `printf` in s[lo:hi], the command before a pipe.
func (a *auditor) pipedEchoes(lo, hi int) {
	head := a.s[lo:hi]
	for _, prog := range []string{"echo", "printf"} {
		// The first mention's words run to the pipe, so they hold every later one's.
		if ps := detect.Programs(head, prog); len(ps) > 0 {
			p := ps[0]
			args := detect.CommandArgs(head, p, prog)
			// A redirection's `&` (`echo 2>&1 X`) stops the argument reader; the words after it are the echo's too.
			for k := lex.NextByte(head, '&', p); k >= 0; k = lex.NextByte(head, '&', k+1) {
				if redirAmp(head, k) {
					args = append(args, detect.CommandArgs(head, k+1, "")...)
				}
			}
			words := make([]string, len(args))
			for i, at := range args {
				// The whole quoted span, not crudeWord's first word: echo prints `"-n Kq9Lm2"` as it is.
				wlo, whi := lex.CrudeValue(head, at)
				words[i] = strings.Trim(head[wlo:whi], "\"'`")
			}
			for _, at := range args[vocab.EchoOptions(prog, words):] {
				a.liveArg(lo+at, lo+at)
			}
		}
	}
}

// bareLineBreak: seg holds a line break that is no continuation (`\` right before it, a carriage return between).
func bareLineBreak(seg string) bool {
	for i := strings.IndexByte(seg, '\n'); i >= 0; i = lex.NextByte(seg, '\n', i+1) {
		j := i
		if j > 0 && seg[j-1] == '\r' {
			j--
		}
		if j == 0 || seg[j-1] != '\\' {
			return true
		}
	}
	return false
}

// pipedCommandStart: where the command that ends at the pipe at pipe starts: after the `|`, `;`, `&` or line break
// before it, read back past a redirection's `&` (`2>&1`, `&>f`), which ends no command.
func pipedCommandStart(s string, pipe int) int {
	k := strings.LastIndexAny(s[:pipe], "|;&\n")
	for k > 0 && redirAmp(s, k) {
		k = strings.LastIndexAny(s[:k], "|;&\n")
	}
	return k + 1
}

// commandBreak: s[lo:hi], the text after a pipe, holds a `;` or an `&` that ends a command (not `|&`'s, not a
// redirection's).
func commandBreak(s string, lo, hi int) bool {
	for k := lo; k < hi; k++ {
		if s[k] == ';' || (s[k] == '&' && k != lo && !redirAmp(s, k)) {
			return true
		}
	}
	return false
}

// redirAmp: the `&` at k is a redirection's (`>&`, `<&`, `&>`).
func redirAmp(s string, k int) bool {
	return k > 0 && s[k] == '&' && (s[k-1] == '>' || s[k-1] == '<' || (k+1 < len(s) && s[k+1] == '>'))
}
