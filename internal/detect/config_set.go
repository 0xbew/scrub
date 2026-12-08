package detect

import (
	"slices"
	"strings"

	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/vocab"
)

// configSets: a config command's key that names a credential, then its value as the next argument
// (`git config --global credential.password VALUE`, `aws configure set aws_secret_access_key VALUE`), and what
// `echo` or `printf` pipes into a command that reads a credential from standard input. A host's `user:password` is
// read after any key but a list's (vocab.ColonListKeys), so `without development:test` stays.
func (c *Scan) configSets() {
	s := c.S
	for _, cc := range vocab.ConfigCommands {
		for _, args := range commandsOf(s, cc.Program) {
			for _, v := range configValueArgs(s, subArgs(s, args, cc.Sub)) {
				c.hideValue(v, lex.ValueEnd(s, v))
			}
		}
	}
	for _, cc := range vocab.HostCredentialCommands {
		for _, args := range commandsOf(s, cc.Program) {
			sa := subArgs(s, args, cc.Sub)
			for i := 1; i < len(sa); i++ {
				if !vocab.ColonListKeys[strings.ToLower(shellWord(s, sa[i-1]))] && userPasswordArg(shellWord(s, sa[i])) {
					c.userPassword(sa[i])
				}
			}
		}
	}
	c.stdinSecrets()
}

// commandsOf: the arguments (CommandArgs) of each command of program in s, but none for a mention that is itself an
// argument of the command before it (`git config k v git config k v` on one line): that command's arguments
// already end with its own, and reading each again would take time growing with the square of the line.
func commandsOf(s, program string) [][]int {
	var out [][]int
	var prev []int
	for _, p := range Programs(s, program) {
		if _, found := slices.BinarySearch(prev, p); found {
			continue
		}
		prev = CommandArgs(s, p, program)
		out = append(out, prev)
	}
	return out
}

// subArgs: the arguments (args, from CommandArgs) after the first one that is the subcommand sub; none when
// no argument is.
func subArgs(s string, args []int, sub string) []int {
	at := slices.IndexFunc(args, func(a int) bool { return shellWord(s, a) == sub })
	if at < 0 {
		return nil
	}
	return args[at+1:]
}

// userPasswordArg: a `user:password` argument: a user with no `/` and something after its colon that does
// not start with one (a URL's `https://host` is no user and password).
func userPasswordArg(w string) bool {
	k := strings.IndexByte(w, ':')
	return k > 0 && k+1 < len(w) && !strings.Contains(w[:k], "/") && w[k+1] != '/'
}

// configValueArgs: the arguments of a config command after its subcommand (args) that may hold a credential: every
// one after the first key that names one (vocab.IsConfigCredentialKey). Options may stand between a key and its value
// (`aws configure set KEY --profile ci VALUE`), and which of them take a word is each program's own, so none is
// exempt; a value may start with a dash too.
func configValueArgs(s string, args []int) []int {
	for i, a := range args {
		if vocab.IsConfigCredentialKey(shellWord(s, a)) {
			return args[i+1:]
		}
	}
	return nil
}

var shellQuotes = strings.NewReplacer(`"`, "", `'`, "", "`", "")

// shellWord: the shell word at a as its program reads it, its quotes (and a prose's backticks) removed.
func shellWord(s string, a int) string { return shellQuotes.Replace(s[a:lex.ValueEnd(s, a)]) }

// stdinSecrets: every argument from the first printed one (vocab.EchoOptions) of an `echo` or `printf` piped into a
// command that reads a credential from standard input (`echo TOKEN | gh auth login --with-token`).
func (c *Scan) stdinSecrets() {
	s := c.S
	ends := map[int]int{}
	read := map[int]bool{} // a redirection's `&` whose words are read: the chain after it is read too
	for _, prog := range []string{"echo", "printf"} {
		for _, args := range commandsOf(s, prog) {
			// With no argument there is nothing to hide; from its last one the command ends where it does from its start.
			if len(args) == 0 || !pipesToStdinSecret(s, pipedCommandEnd(s, args[len(args)-1], ends), ends) {
				continue
			}
			// A redirection's `&` (`echo 2>&1 X`) stops CommandArgs; the words after it are the echo's too.
			for k := commandEnd(s, args[len(args)-1]); !read[k] && redirectionAmp(s, k); k = commandEnd(s, k+1) {
				args = append(args, CommandArgs(s, k+1, "")...)
				read[k] = true
			}
			words := make([]string, len(args))
			for i, a := range args {
				words[i] = shellWord(s, a)
			}
			for _, a := range args[vocab.EchoOptions(prog, words):] {
				c.hideValue(a, lex.ValueEnd(s, a))
			}
		}
	}
}

// pipedCommandEnd: commandEnd of the command at p, read on past each redirection's `&` (`2>&1`, `0<&-`, `&>f`),
// which ends no command. ends keeps the end read on from each such `&`, so a text of many is read once.
func pipedCommandEnd(s string, p int, ends map[int]int) int {
	end := commandEnd(s, p)
	var seen []int
	for redirectionAmp(s, end) {
		if e, ok := ends[end]; ok {
			end = e
			break
		}
		seen = append(seen, end)
		end = commandEnd(s, end+1)
	}
	for _, k := range seen {
		ends[k] = end
	}
	return end
}

// redirectionAmp: the `&` at k is a redirection's (`>&`, `<&`, `&>`), not one that ends a command.
func redirectionAmp(s string, k int) bool {
	return k > 0 && k < len(s) && s[k] == '&' && (s[k-1] == '>' || s[k-1] == '<' || (k+1 < len(s) && s[k+1] == '>'))
}

// pipesToStdinSecret: a command ending at end pipes (`|` or `|&`, not `||`) into one that holds an option of
// vocab.StdinSecretOptions as a word of its own.
func pipesToStdinSecret(s string, end int, ends map[int]int) bool {
	if end >= len(s) || s[end] != '|' || (end+1 < len(s) && s[end+1] == '|') {
		return false
	}
	start := end + 1
	if start < len(s) && s[start] == '&' { // `|&` pipes standard error too
		start++
	}
	next := s[start:pipedCommandEnd(s, start, ends)]
	return slices.ContainsFunc(vocab.StdinSecretOptions, func(opt string) bool { return hasOptionWord(next, opt) })
}

// hasOptionWord: opt stands in cmd as a word of its own: no name character glued before or after it (a quote, `)` or
// `=` may be).
func hasOptionWord(cmd, opt string) bool {
	for at := 0; ; {
		k := strings.Index(cmd[at:], opt)
		if k < 0 {
			return false
		}
		p := at + k
		e := p + len(opt)
		if (p == 0 || !lex.IsNameChar(cmd[p-1])) && (e == len(cmd) || !lex.IsNameChar(cmd[e])) {
			return true
		}
		at = p + 1
	}
}
