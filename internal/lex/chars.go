package lex

import (
	"strings"
	"unicode/utf8"
)

func SetOf(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

func IsUpperASCII(c byte) bool { return c >= 'A' && c <= 'Z' }

func IsLowerASCII(c byte) bool { return c >= 'a' && c <= 'z' }

func IsDigitASCII(c byte) bool { return c >= '0' && c <= '9' }

func IsAlnumASCII(c byte) bool { return IsUpperASCII(c) || IsLowerASCII(c) || IsDigitASCII(c) }

func RuneLen(s string) int { return len([]rune(s)) }

// IsASCII reports whether every byte of s is below 0x80.
func IsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// LowerHasPrefix reports whether strings.ToLower(s) starts with prefix. Only s's first len(prefix) runes are lowered:
// each rune lowers to one or more bytes, so they hold the prefix's bytes, and the rest of a long text is never copied.
func LowerHasPrefix(s, prefix string) bool {
	return strings.HasPrefix(strings.ToLower(leadingRunes(s, len(prefix))), prefix)
}

// UpperHasPrefix reports whether strings.ToUpper(s) starts with prefix, upper-casing only s's first len(prefix) runes
// (see LowerHasPrefix).
func UpperHasPrefix(s, prefix string) bool {
	return strings.HasPrefix(strings.ToUpper(leadingRunes(s, len(prefix))), prefix)
}

// leadingRunes returns s's first n runes, an invalid byte counting as one, as strings.Map reads them.
func leadingRunes(s string, n int) string {
	i := 0
	for ; n > 0 && i < len(s); n-- {
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
	}
	return s[:i]
}
