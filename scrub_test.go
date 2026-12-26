package scrub

import (
	"math"
	"strings"
	"testing"
)

// Classifier cases are the names and values from harness failures; each expected value is the
// Python oracle's (scrub_names.is_credential_name, looks_secret), not this package's.
func TestClassifiersAgreeWithTheOracle(t *testing.T) {
	names := []struct {
		name string
		want bool
	}{
		{"accesskey", true}, {"ACCESSKEYS", true}, {"credentialss", true}, {"hotp", true}, {"DSNS", true},
		{"auths", true}, {"authorization", true}, {"passwd", true}, {"api_key", true}, {"pin", true}, {"otp", true},
		{"n", false}, {"tokenizer", false}, {"author", false}, {"spinner", false}, {"password-file", false},
		{"cookie", false}, {"secret_name", false}, {"keyboard", false},
	}
	for _, c := range names {
		if got := IsCredentialName(c.name); got != c.want {
			t.Errorf("IsCredentialName(%q) = %v, oracle %v", c.name, got, c.want)
		}
	}
	values := []struct {
		value string
		want  bool
	}{
		{"aB3dE5gH7jK9mN1p", true}, {"Qa7mXv2pL9Rb8nYw", true}, {"abcdefghijklmnop1234", true},
		{"fe5f80f77d5fa3be", true}, {"2026-11-04T00:00:00Z", true},
		{"Vq7zLmQ", false}, {"Zq9Kx7LmQw", false}, {"hunter2", false}, {"<redacted>", false},
		{"hello world", false}, {"hello_world_config", false}, {"/usr/local/bin/python3", false},
	}
	for _, c := range values {
		if got := LooksSecret(c.value); got != c.want {
			t.Errorf("LooksSecret(%q) = %v, oracle %v", c.value, got, c.want)
		}
	}
}

// Phase-3 leak classes on real data, as synthetic shapes. Each failed on the previous code: its
// output was refused by Python's audit (the oracle) or by this package's own. The expected
// output is the Python oracle's, except where noted.
func TestOutputsThePythonAuditPasses(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// A quoted assignment inside another quoted word, rendered `'pin=<redacted> "<redacted>"'`:
		// Python's audit reads the quote between two placeholders as part of the value.
		{"quoted assignment re-read", `for v in ['pin=1234','"otp": "123456"']: pass`, `for v in ['pin=<redacted>']: pass`},
		// A password-family flag's value is the word at a here-string or heredoc operator.
		{"here-string operator", `f('--token <<< ', n)`, `f('--token <redacted> <redacted>`},
		{"heredoc opener on one line", "a = f('--token <<EOF ', n),\nb = 2", "a = f('--token <redacted> ', n),\nb = 2"},
		// Go-stricter than Python, which sends it: the shell word `X-Token:'zq9xk'` holds the value,
		// and this package's audit refused the old output.
		{"unquoted header opening a quoted part", `curl -H X-Token:'zq9xk'`, `curl -H X-Token:'<redacted>'`},
		// Go-stricter than Python, which sends it: mid-sentence after a strong credential name a plain word is
		// the value (an owner decision; a weaker name keeps it as prose).
		{"plain word after a strong name mid-sentence", `see password: letmein here`, `see password: <redacted> here`},
	}
	for _, c := range cases {
		got := Scrub(c.in, NoDenylist, 4000)
		if got != c.want {
			t.Errorf("%s: Scrub = %q, want %q", c.name, got, c.want)
		}
		if hits := Audit(got, NoDenylist); len(hits) > 0 {
			t.Errorf("%s: own audit refuses the output: %v", c.name, hits)
		}
	}
}

// Audit false positives on scrubbed text, where the Python oracle's audit passes. Both refused a
// clean output on real data, so the send was blocked for nothing.
func TestAuditPassesWhatThePythonAuditPasses(t *testing.T) {
	cases := []struct{ name, in string }{
		// `---DSN` is a separator line, not a flag: a name must follow the dashes.
		{"three dashes", `echo "---DSN start---"`},
		// A backtick value across diff rows: a line break and the next row's marker hold nothing.
		{"value across diff rows", "api_key = <redacted>`<redacted>\n+<redacted>`"},
		// A list one file of a diff leaves open ends at the next file's header: the next file's rows were read as
		// `git config`'s key and value.
		{"list open at a file's end", "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,2 @@\n a = 1\n" +
			"+cmd = [\"git\", \"config\",\ndiff --git a/y.py b/y.py\n--- a/y.py\n+++ b/y.py\n@@ -1,1 +1,3 @@\n b = 2\n" +
			"+    \"user.password\", read_it(),\n+]\n"},
		// A keyword argument whose call the scrubber hid to its row's end is read in its diff's side: as written, the
		// later `+` rows went on with it, up to another statement's literal.
		{"keyword value at a row's end", "diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -1,0 +1,4 @@\n+def client():\n" +
			"+    return Client(api_key=<redacted>\n+\n+LABEL = \"hello world\"\n"},
	}
	for _, c := range cases {
		if hits := Audit(c.in, NoDenylist); len(hits) > 0 {
			t.Errorf("%s: Audit = %v, want none", c.name, hits)
		}
	}
}

// Values the audit refuses must be values the scrubber hides, or the send is blocked with the
// value still in it. Review findings: the previous scrubber kept each of these.
func TestScrubberHidesWhatItsAuditRefuses(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// A receiver reads `--passwd` inside `---passwd` (the Python oracle hides it too).
		{"more dashes before a password flag", `---passwd zq9xkT7w-x`, `---passwd <redacted>`},
		// A truncated quoted header whose value opens the other quote.
		{"unclosed outer quote", `curl -H 'X-Api-Key:"zq9xkT7w1"`, `curl -H 'X-Api-Key:"<redacted>"`},
		// A quoted name and a literal inside another quoted word.
		{"quoted name argument in a quoted word", `echo '"password", "zq9xkT7w"'`, `echo '"password", "<redacted>"'`},
		// A heredoc after a credential's `NAME=` or `name:`: its body was sent, a blank first line or not.
		{"heredoc after a name and =", "DB_PASSWORD=<<EOF\n\nzq9xkT7w\nEOF", "DB_PASSWORD=<redacted>\n<redacted>\nEOF"},
		{"heredoc after a name and a colon", "token: <<EOF\nzq9xkT7w\nEOF", "token: <redacted>\n<redacted>\nEOF"},
		// A heredoc read by a command substitution opening the value: the scrubber hid `$(cat` and sent the body.
		{"heredoc in a command substitution", "password=$(cat <<EOF\nzq9xkT7w\nEOF\n)", "password=<redacted> <<EOF\n<redacted>\nEOF\n)"},
		{"heredoc in backticks, closed on its terminator's line", "export DB_PASSWORD=`cat <<-'EOF'\n\tzq9xkT7w\n\tEOF`\necho ok",
			"export DB_PASSWORD=<redacted> <<-'EOF'\n<redacted>\n\tEOF`\necho ok"},
		// A here-string's word with quotes nested in its substitution: the read stopped at the inner quote's blank.
		{"here-string with nested quotes", `password=$(base64 -d <<<"$(printf '%s' "alpha zq9xkT7w")")`, "password=<redacted> -d <<<<redacted>)"},
		// `EOF)` ends the body in bash only; zsh and dash read on to the word alone, so the lines between were sent.
		{"body past a substitution's EOF) to the word alone", "password=$(cat <<EOF\nfirst\nEOF)\nzq9xkT7w\nEOF\n)", "password=<redacted> <<EOF\n<redacted>\nEOF\n)"},
		// There the substitution is still open past the word alone: the next opener's body was sent.
		{"opener after the word alone past EOF)", "password=$(cat <<EOF\nfirst\nEOF)\nEOF\ncat <<B\nzq9xkT7w\nB\n)", "password=<redacted> <<EOF\n<redacted>\nEOF\ncat <<B\n<redacted>\nB\n)"},
		// Past a cap the reader cannot tell which openers are the value's: 40 line breaks into an open substitution, four
		// runs of blanks with one ahead on the line, and an earlier body on the line past 2,000 lines each sent the body.
		{"past the lines cap in an open substitution", "password=$(\n" + strings.Repeat(": step\n", 41) + "cat <<EOF\nzq9xkT7w\nEOF\n)",
			"password=<redacted>\n" + strings.Repeat(": step\n", 41) + "cat <redacted>"},
		{"past the words cap with a substitution ahead", "password: a b c d e f $(cat <<EOF\nzq9xkT7w\nEOF\n)", "password: <redacted>"},
		{"past an earlier body's cap on the line", "cat <<A >f; PASSWORD=$(cat <<EOF\nEOF\n" + strings.Repeat("\n", 2001) + "A\nzq9xkT7w\nEOF\n)",
			"cat <<A >f; PASSWORD=<redacted> <<EOF\nEOF\n" + strings.Repeat("\n", 1999) + "<redacted>"},
		// The rest hidden past a cap ends at a diff's next file, which is read on its own.
		{"a value in the file after a hidden rest", "diff --git a/a.sh b/a.sh\n+password=$(\n" + strings.Repeat("+: step\n", 41) + "+cat <<EOF\n+x\n+EOF\n+)\n" +
			"diff --git a/b.sh b/b.sh\n+TOKEN=$(cat <<EOF\n+zq9xkT7w\n+EOF\n+)",
			"diff --git a/a.sh b/a.sh\n+password=<redacted>\n" + strings.Repeat("+: step\n", 41) + "+cat <redacted>\n" +
				"diff --git a/b.sh b/b.sh\n+TOKEN=<redacted> <<EOF\n<redacted>\n+EOF\n+)"},
		// A `)` a case pattern or a comment holds closes no substitution: the opener on a later line was sent.
		{"case pattern on its own line", "PASSWORD=$(case \"$env\" in\n  prod)\n    cat <<EOF\nzq9xkT7w\nEOF\n;; esac)",
			"PASSWORD=<redacted> \"$env\" in\n  prod)\n    cat <<EOF\n<redacted>\nEOF\n;; esac)"},
		{"here-string word holding a case pattern", "password=$(base64 -d <<<$(case a in a) echo zq9xkT7w;; esac))", "password=<redacted> -d <<<<redacted>)"},
		{"comment closing a paren", "PASSWORD=$( # step 1)\ncat <<EOF\nzq9xkT7w\nEOF\n)", "PASSWORD=<redacted> # step 1)\ncat <<EOF\n<redacted>\nEOF\n)"},
		// A `#` after an escaped blank or operator is the word's text, no comment: bash, zsh and dash read on. After a `(`
		// zsh may read glob flags or qualifiers, and the opener after them.
		{"# after an escaped blank past a closed substitution", "PASSWORD=$(get)\\ #$(cat <<EOF\nzq9xkT7w\nEOF\n)", "PASSWORD=<redacted> <<EOF\n<redacted>\nEOF\n)"},
		{"# after an escaped operator past a closed substitution", "PASSWORD=$(get)\\;#$(cat <<EOF\nzq9xkT7w\nEOF\n)", "PASSWORD=<redacted> <<EOF\n<redacted>\nEOF\n)"},
		{"# after an escaped blank in a substitution", "PASSWORD=$(echo a\\ #b; cat <<EOF\nzq9xkT7w\nEOF\n)", "PASSWORD=<redacted> a\\ #b; cat <<EOF\n<redacted>\nEOF\n)"},
		{"zsh glob qualifiers in a substitution", "PASSWORD=$(ls *(#q.); cat <<EOF\nzq9xkT7w\nEOF\n)", "PASSWORD=<redacted> *(#q.); cat <<EOF\n<redacted>\nEOF\n)"},
		// An array's `=(` or a function body's `(` is no glob: its `#c)` is a comment in bash and zsh, so the substitution
		// stays open.
		{"comment after an array's =(", "password=$(a=(#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted>\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		{"comment after a non-ASCII name's =(", "password=$(café=(#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted>\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		{"comment after a name with a non-letter rune's =(", "password=$(a⪪=(#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted>\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		{"comment opening a function body", "password=$(f() (#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted> (#c)\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		// A `(` after a blank is no glob in bash, whatever word comes before it: `time -p (` and zsh's `if [[ … ]] (`
		// open a subshell whose `#c)` is a comment.
		{"comment after time -p", "password=$(time -p (#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted> -p (#c)\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		{"comment after a zsh short if", "password=$(if [[ x ]] (#c)\nx)\ncat <<EOF\nzq9xkT7w\nEOF\necho)", "password=<redacted> [[ x ]] (#c)\nx)\ncat <<EOF\n<redacted>\nEOF\necho)"},
		// A hex value was kept as a commit id after a segment that only ends in `tree` and on a host merely named `git…`.
		{"hex after a lookalike segment or host",
			"https://github.com/acme/x-tree/3f9a2c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39 https://acme.github.io/tree/3f9a2c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39",
			"https://github.com/acme/x-<long-token> https://acme.github.<long-token>"},
		// A long run cut into short parts was kept after a kept link (`_`-joined after a post or commit link, `/`-joined after
		// a post link): each part read as a word.
		{"short parts after a kept link",
			"https://x.com/acme/status/1234567890123456789/k3x_9ab_2cd_5ef_8gh_1ij_4kl_7mn_0op_3qr https://github.com/acme/x/commit/3f9a2c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39/k3x_9ab_2cd_5ef_8gh_1ij_4kl_7mn_0op_3qr " +
				"https://x.com/acme/status/1234567890123456789/k3x/9ab/2cd/5ef/8gh/1ij/4kl/7mn/0op/3qr",
			"https://x.<long-token> https://github.<long-token> https://x.<long-token>"},
	}
	for _, c := range cases {
		got := Scrub(c.in, NoDenylist, 4000)
		if got != c.want {
			t.Errorf("%s: Scrub = %q, want %q", c.name, got, c.want)
		}
		if hits := Audit(c.in, NoDenylist); len(hits) == 0 {
			t.Errorf("%s: the audit passes the raw text", c.name)
		}
		if hits := Audit(got, NoDenylist); len(hits) > 0 {
			t.Errorf("%s: own audit refuses the output: %v", c.name, hits)
		}
	}
}

// Each row is a way a caller got a clean or whole answer for something that was not checked or kept readable
// (found by reading the code against the README's contract).
func TestEdgesRefuseOrKeepReadable(t *testing.T) {
	d := fakeDenylist(t)
	token := "ghp_" + "aB3dE5gH7jK9mN1pQrStUvWxYz0123456789" // split so the release secret scan does not flag a fake token
	t.Run("a typed map is audited as JSON", func(t *testing.T) {
		if hits := AuditValue(map[string]string{"k": token}, d); len(hits) == 0 {
			t.Error("a token in a map[string]string passed the audit")
		}
		if hits := AuditValue([]string{token}, d); len(hits) == 0 {
			t.Error("a token in a []string passed the audit")
		}
	})
	t.Run("a value with no JSON encoding is refused", func(t *testing.T) {
		if hits := AuditValue(make(chan int), d); len(hits) != 1 || hits[0] != "unreadable" {
			t.Errorf("got %v, want [unreadable]", hits)
		}
	})
	t.Run("text over the cap is refused", func(t *testing.T) {
		if hits := Audit(strings.Repeat("a", MaxAuditBytes+1), d); len(hits) != 1 || hits[0] != "unreadable" {
			t.Errorf("got %v, want [unreadable]", hits)
		}
	})
	t.Run("the README's payload with a version parses", func(t *testing.T) {
		if _, err := ParseDenylist([]byte(`{"version": 1, "identities": [{"literal": "Zoë Quillfen", "role": "owner"}], "vendors": []}`), 1); err != nil {
			t.Error(err)
		}
		if _, err := ParseDenylist([]byte(`{"version": 2, "identities": [{"literal": "Zoë Quillfen", "role": "owner"}], "vendors": []}`), 1); err == nil {
			t.Error("a payload version that differs from the one given was accepted")
		}
	})
	t.Run("a backslash ending the text after an open quote does not panic", func(t *testing.T) {
		// The open string's end was read one byte past the text: every entry point panicked.
		for _, in := range []string{`passwd:'\`, `passwd:'zq9xkT7w\`, ` 0Apikey:"zq9xkT7w\`} {
			_ = Audit(in, d) // the raw text's audit panicked too
			for _, out := range []string{Scrub(in, d, 4000), ScrubDiff(in, d, 4000), Redact(in, 4000)} {
				if strings.Contains(out, "zq9xkT7w") {
					t.Errorf("%q: the value survives in %q", in, out)
				}
				if hits := Audit(out, d); len(hits) > 0 {
					t.Errorf("%q: the audit refuses the output %q: %v", in, out, hits)
				}
			}
		}
	})
	t.Run("a limit below the marker sends nothing, and a huge one does not overflow", func(t *testing.T) {
		if got := Scrub("hello world, this is long enough to cut", d, 3); got != "" {
			t.Errorf("limit 3: got %q, want empty", got)
		}
		if got := Scrub("hello world", d, math.MaxInt); got != "hello world" {
			t.Errorf("limit MaxInt: got %q", got)
		}
	})
}
