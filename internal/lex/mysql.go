package lex

import "strings"

// MySQLLongPasswordAt returns where the value starts after the `=` of a MySQL client's long password option whose
// text (after its `--`) starts at n: `password`, a prefix of it from `pa` (a client takes a prefix no other of its
// options shares; one that another option shares is read too), `password1` to `password3`, perhaps behind `loose-` or
// `loose_`. It returns -1 for any other option. The scrubber and the audit's net both read the option this way.
func MySQLLongPasswordAt(s string, n int) int {
	if strings.HasPrefix(s[n:], "loose-") || strings.HasPrefix(s[n:], "loose_") {
		n += len("loose-")
	}
	e := n
	for e < len(s) && IsLowerASCII(s[e]) {
		e++
	}
	if name := s[n:e]; len(name) < len("pa") || !strings.HasPrefix("password", name) {
		return -1
	}
	if e < len(s) && s[e] >= '1' && s[e] <= '3' && e-n == len("password") {
		e++
	}
	if e < len(s) && s[e] == '=' {
		return e + 1
	}
	return -1
}
