package vocab

import (
	"strings"

	"github.com/0xbew/scrub/internal/lex"
)

// The credential-name vocabulary. A name is a credential's when one of its words says so;
// `key` and `pass` alone are ordinary words in code, so they count only in capitals, after a
// word that owns a key, or (pass) as the last word.

var singularWords = []string{"password", "passwd", "passphrase", "pwd", "secret", "secrets", "token", "credential",
	"credentials", "dsn", "pat", "auth", "authorization", "apikey", "privatekey", "accesskey", "secretkey", "passcode",
	"pincode", "otp", "totp", "hotp"}

// `pats` is not a name: `pat` is a GitHub token abbreviation, its plural an ordinary word.
var pluralExempt = map[string]bool{"pat": true}

var credentialWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range singularWords {
		m[w] = true
		if !pluralExempt[w] {
			m[w+"s"] = true
		}
	}
	return m
}()

// CodeOwners: `code` holds a credential only after one of these (mfa_code, backup_code).
var CodeOwners = []string{"mfa", "2fa", "recovery", "backup", "verification", "security", "pin", "otp", "auth", "sms",
	"pass", "authentication", "oauth"}

var codeOwners = lex.SetOf(CodeOwners...)

var credentialEndings = func() []string {
	out := []string{"password", "passwd", "secret", "token", "apikey"}
	for _, o := range CodeOwners {
		out = append(out, strings.TrimLeft(o, "0123456789")+"code")
	}
	n := len(out)
	for _, e := range out[:n] {
		out = append(out, e+"s")
	}
	return out
}()

// `tokens` after a word that counts them is LLM tokens: max_tokens, prompt_tokens.
var quantityWords = lex.SetOf("max", "min", "num", "total", "input", "output", "prompt", "completion", "cache", "reasoning",
	"avg", "mean", "estimated", "n", "cached", "new", "stop", "special")

var passWords = lex.SetOf("bypass", "compass", "surpass", "overpass", "underpass", "trespass", "encompass")

// KeyOwners: a word that owns a `key` (api_key, ssh_key).
var KeyOwners = []string{"api", "access", "secret", "private", "signing", "sign", "encryption", "client", "app", "master",
	"license", "service", "auth", "ssh", "deploy", "hmac", "webhook", "session", "publishable", "admin", "account",
	"consumer", "subscription", "integration", "gpg", "pgp", "jwt", "root"}

var keyOwners = lex.SetOf(KeyOwners...)

// A last word that makes the name describe a credential rather than hold one: token_count, password_file.
var aboutACredential = lex.SetOf("id", "ids", "count", "counts", "type", "kind", "name", "names", "len", "length", "size",
	"limit", "max", "min", "url", "uri", "endpoint", "file", "path", "dir", "env", "var", "mode", "scheme", "expiry",
	"expires", "ttl", "budget", "usage", "version", "index", "enabled", "required")

var usageWords = lex.SetOf("used", "remaining", "left")

// NameWords splits a name the way `[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+` finds words: an
// acronym, a capitalised or lowercase word, a number. Anything else separates.
func NameWords(name string) []string {
	var out []string
	i, n := 0, len(name)
	for i < n {
		c := name[i]
		switch {
		case lex.IsUpperASCII(c):
			i, out = upperWords(name, i, out)
		case lex.IsLowerASCII(c):
			j := i
			for j < n && lex.IsLowerASCII(name[j]) {
				j++
			}
			out = append(out, name[i:j])
			i = j
		case lex.IsDigitASCII(c):
			j := i
			for j < n && lex.IsDigitASCII(name[j]) {
				j++
			}
			out = append(out, name[i:j])
			i = j
		default:
			i++
		}
	}
	return out
}

// upperWords: out with the words of the capitals at i appended: an acronym, or one before a
// capitalised word and that word; and where they end.
func upperWords(name string, i int, out []string) (int, []string) {
	n := len(name)
	j := i
	for j < n && lex.IsUpperASCII(name[j]) {
		j++
	}
	if j < n && lex.IsLowerASCII(name[j]) {
		if j-i >= 2 {
			out = append(out, name[i:j-1])
			i = j - 1
		}
		// [A-Z]?[a-z]+
		k := i + 1
		for k < n && lex.IsLowerASCII(name[k]) {
			k++
		}
		out = append(out, name[i:k])
		i = k
		return i, out
	}
	out = append(out, name[i:j])
	i = j
	return i, out
}

func hasAnySuffix(w string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(w, s) {
			return true
		}
	}
	return false
}

// IsCredentialName reports whether a NAME in `NAME=value`, `"name": value` or `name: value`
// holds a credential.
func IsCredentialName(name string) bool {
	words := NameWords(name)
	lowered := make([]string, len(words))
	for i, w := range words {
		lowered[i] = strings.ToLower(w)
	}
	if len(words) > 1 && aboutACredential[lowered[len(words)-1]] {
		return false
	}
	usage := len(words) > 1 && usageWords[lowered[len(words)-1]]
	for i := range words {
		if credentialWordAt(words, lowered, i, usage) {
			return true
		}
	}
	return false
}

// credentialWordAt: the name's i-th word (lowered: every word in lower case) makes it a
// credential's; usage: the name ends in a word of usage, so a bare `tokens` counts them.
func credentialWordAt(words, lowered []string, i int, usage bool) bool {
	raw := words[i]
	word := lowered[i]
	if (word == "code" || word == "codes") && i > 0 && codeOwners[lowered[i-1]] {
		return true
	}
	if word == "fa" && i > 0 && lowered[i-1] == "2" {
		return true
	}
	if word == "pin" && i == len(words)-1 {
		return true
	}
	counted := tokensCounted(lowered, i, usage)
	if (credentialWords[word] || hasAnySuffix(word, credentialEndings)) && !counted {
		return true
	}
	if word == "key" || word == "keys" || word == "pass" {
		if keyOrPassCredential(words, lowered, i, raw) {
			return true
		}
	}
	if word == "pass" && i == len(words)-1 {
		return true
	}
	if strings.HasSuffix(word, "pass") && !passWords[word] {
		return true
	}
	return false
}

// tokensCounted: the word at i is `tokens` that counts them: after a quantity word, or as the
// first word of a name of usage.
func tokensCounted(lowered []string, i int, usage bool) bool {
	word := lowered[i]
	counted := false
	if word == "tokens" {
		if i > 0 {
			counted = quantityWords[lowered[i-1]]
		} else {
			counted = usage
		}
	}
	return counted
}

// keyOrPassCredential: the `key`, `keys` or `pass` at i (raw as written) is a credential's: in
// capitals, after a key's owner, or `pass` alone.
func keyOrPassCredential(words, lowered []string, i int, raw string) bool {
	word := lowered[i]
	if strings.ToUpper(raw) == raw && strings.ToLower(raw) != raw {
		return true
	}
	if i > 0 && keyOwners[lowered[i-1]] {
		return true
	}
	if len(words) == 1 && word == "pass" {
		return true
	}
	return false
}

// strongEndings: a credential name's last word that holds nothing but the credential itself (`password`, `DB_PASSWORD`,
// `SLACK_BOT_TOKEN`, `client_secret`); `auth`, `dsn`, `pat` or `otp` may as well name a setting.
var strongEndings = []string{"password", "passwd", "passphrase", "pwd", "passcode", "secret", "token", "apikey",
	"secretkey", "privatekey", "accesskey"}

// strongKeyOwners: `key` after one of these is the credential itself (api_key, AWS_SECRET_ACCESS_KEY).
var strongKeyOwners = lex.SetOf("api", "secret", "private", "access")

// StrongCredentialName: a credential's name whose last word is the credential itself. After it mid-sentence a plain
// word is the value (`see password: letmein here`), where after a weaker name it is read as the sentence going on.
func StrongCredentialName(name string) bool {
	if !IsCredentialName(name) {
		return false
	}
	words := NameWords(name)
	if len(words) == 0 {
		return false
	}
	last := strings.ToLower(words[len(words)-1])
	// `PWD` alone, in capitals, is the shell's working directory; `pwd` is a password's label too.
	if name == "PWD" {
		return false
	}
	if last == "key" {
		return len(words) > 1 && strongKeyOwners[strings.ToLower(words[len(words)-2])]
	}
	return hasAnySuffix(last, strongEndings)
}

// ConfigCommand is a command that sets a configuration key to the arguments after it: Program, then Sub, the word
// right before the keys, among its arguments (`git config KEY VALUE`, `aws configure set KEY VALUE`).
type ConfigCommand struct{ Program, Sub string }

// ConfigCommands are the commands whose key, when it names a credential, sends the credential as the argument
// after it, a blank between and no `=` or option for a rule to read. Sub is the verb that sets (`set`, not
// `configure`), so another subcommand's arguments (`aws configure export-credentials --format x`) are no keys.
var ConfigCommands = []ConfigCommand{
	{"git", "config"}, {"npm", "set"}, {"yarn", "set"}, {"pnpm", "set"}, {"pip", "set"}, {"pip3", "set"},
	{"aws", "set"}, {"poetry", "config"}, {"kubectl", "set"}, {"composer", "config"}, {"dotnet", "set"},
}

// HostCredentialCommands are the config commands whose key names a host and whose value is `user:password`
// (`bundle config set rubygems.pkg.github.com USER:PASSWORD`), so no credential's name says one follows.
var HostCredentialCommands = []ConfigCommand{{"bundle", "config"}}

// ColonListKeys are the keys of HostCredentialCommands whose value is a list joined by colons, not a user and
// password (`bundle config set --local without development:test`).
var ColonListKeys = map[string]bool{"with": true, "without": true, "only": true}

// StdinSecretOptions are the options that read a credential from standard input, so whatever `echo` or `printf`
// pipes into their command is one (`echo TOKEN | gh auth login --with-token`).
var StdinSecretOptions = []string{"--with-token", "--password-stdin"}

// EchoOptions says how many of the words given to prog, `echo` or `printf`, are options it prints nothing for: echo's
// leading `-n`, `-e` and `-E`, alone or joined (`-ne`). printf's are hidden with what it prints (its `-v NAME` costs
// nothing to hide). Every word from the first other one on is printed, a dash-led one too (`printf '%s' -n`,
// `echo hi -n`, `echo -- -n`, `echo --Kq9Lm2`), so it may be the credential.
func EchoOptions(prog string, words []string) int {
	if prog != "echo" {
		return 0
	}
	for i, w := range words {
		if len(w) < 2 || len(w) > len("-neE") || w[0] != '-' || strings.Trim(w[1:], "neE") != "" {
			return i
		}
	}
	return len(words)
}

// configSecretSections: a key's first segment that holds a credential under the name of what it is for
// (composer's `github-oauth.github.com TOKEN`), though the segment names no credential.
var configSecretSections = map[string]bool{"http-basic": true, "github-oauth": true, "gitlab-oauth": true,
	"bitbucket-oauth": true, "bearer": true}

// IsConfigCredentialKey says a config command's key's value, in the arguments after it, is a credential. The key names
// one when its last segment does (`credential.password`, `//registry/:_authToken`) or its first does
// (`pypi-token.pypi`, `http-basic.pypi USER PASS`), except git's `credential.` section, whose keys are settings
// (`credential.helper`). A key written with its value (`_authToken=VALUE`) takes no argument after it: its value is
// its own.
func IsConfigCredentialKey(key string) bool {
	segs := strings.FieldsFunc(key, func(r rune) bool { return r == '.' || r == '/' || r == ':' })
	if len(segs) == 0 || strings.ContainsRune(key, '=') {
		return false
	}
	first := strings.ToLower(segs[0])
	return first == "http-basic" || configSecretSections[first] || IsCredentialName(segs[len(segs)-1]) ||
		(len(segs) > 1 && first != "credential" && IsCredentialName(segs[0]))
}
