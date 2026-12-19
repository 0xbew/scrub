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
		for _, args := range c.commandsOf(cc.Program) {
			for _, v := range configValueArgs(s, subArgs(s, args, cc.Sub)) {
				c.hideValue(v, lex.ValueEnd(s, v))
			}
		}
	}
	for _, cc := range vocab.HostCredentialCommands {
		for _, args := range c.commandsOf(cc.Program) {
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

// commandsOf: the arguments of each command of program in c.S that no command before it already read (lex.CommandsAt).
func (c *Scan) commandsOf(program string) [][]int {
	return lex.CommandsAt(c.S, program, Programs(c.S, c.lowered(), program))
}

// subArgs: the arguments (args, from lex.CommandArgs) after the first one that is the subcommand sub; none when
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
	for _, prog := range []string{"echo", "printf"} {
		for _, args := range c.commandsOf(prog) {
			// With no argument there is nothing to hide; from its last one the command ends where it does from its start.
			if len(args) == 0 || !pipesToStdinSecret(s, lex.CommandEnd(s, args[len(args)-1])) {
				continue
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

// pipesToStdinSecret: a command ending at end pipes (`|` or `|&`, not `||`) into one that holds an option of
// vocab.StdinSecretOptions as a word of its own.
func pipesToStdinSecret(s string, end int) bool {
	if end >= len(s) || s[end] != '|' || (end+1 < len(s) && s[end+1] == '|') {
		return false
	}
	start := end + 1
	if start < len(s) && s[start] == '&' { // `|&` pipes standard error too
		start++
	}
	next := s[start:lex.CommandEnd(s, start)]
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
