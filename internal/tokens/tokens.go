package tokens

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/0xbew/scrub/internal/anchor"
	"github.com/0xbew/scrub/internal/gate"
	"github.com/0xbew/scrub/internal/lex"
)

// Vendor token formats: a fixed prefix and the body after it, wherever they stand. The table
// is generated from gitleaks' catalogue (tokens.json), plus the rows its `local` map names and explains.

//go:embed tokens.json
var TokensJSON []byte

type tokenFormat struct {
	rule string
	key  string // the first fixed text, lowercased: a text without it cannot hold the token
	rx   *anchor.Regexp
	// startable: the format's starts are found from its key (starts): each key and the lead bytes before it.
	startable, hasLead bool
	lead               [256]bool
	// folds: the key is case-free and holds k or s, which anchor.Kelvin and anchor.LongS fold to.
	folds bool
}

type TokenSegment struct {
	Text       *string `json:"text"`
	IgnoreCase bool    `json:"ignore_case"`
	Chars      *string `json:"chars"`
	Min        *int    `json:"min"`
	Max        *int    `json:"max"`
}

var (
	tokenFormats  []tokenFormat
	IdentPrefixes []string
	// keysByFirst: the formats whose key starts with each byte; keyPairs: the two bytes a key may start with (any
	// second byte after a one-byte key).
	keysByFirst [256][]int
	keyPairs    [256 * 256]bool
)

const contRx = `(?:\\\r?\n)*`

func charClass(chars string) string {
	var b strings.Builder
	b.WriteByte('[')
	for _, c := range chars {
		if c < 128 && lex.IsAlnumASCII(byte(c)) {
			b.WriteRune(c)
		} else {
			b.WriteByte('\\')
			b.WriteRune(c)
		}
	}
	b.WriteByte(']')
	return b.String()
}

func init() {
	var table struct {
		Formats []struct {
			ID       string         `json:"id"`
			Segments []TokenSegment `json:"segments"`
		} `json:"formats"`
	}
	if err := json.Unmarshal(TokensJSON, &table); err != nil {
		panic("scrub: tokens.json is unreadable: " + err.Error())
	}
	prefixes := map[string]bool{}
	for _, f := range table.Formats {
		pattern, key := formatPattern(f.Segments)
		if key == "" {
			panic("scrub: tokens.json: format " + f.ID + " has no fixed text")
		}
		tokenFormats = append(tokenFormats, newFormat(f.ID, pattern, key, f.Segments))
		if p, ok := identPrefix(f.Segments[0]); ok {
			prefixes[p] = true
		}
	}
	for p := range prefixes {
		IdentPrefixes = append(IdentPrefixes, p)
	}
	for i, f := range tokenFormats {
		keysByFirst[f.key[0]] = append(keysByFirst[f.key[0]], i)
		for c := range 256 {
			if len(f.key) == 1 || f.key[1] == byte(c) {
				keyPairs[int(f.key[0])<<8|c] = true
			}
		}
	}
	sort.Strings(IdentPrefixes)
}

func newFormat(rule, pattern, key string, segs []TokenSegment) tokenFormat {
	f := tokenFormat{rule: rule, key: key, rx: anchor.MustCompile(pattern, nil)}
	f.lead, f.startable = leadBytes(key, segs)
	f.hasLead = slices.Contains(f.lead[:], true)
	for _, seg := range segs {
		if seg.Text != nil {
			f.folds = seg.IgnoreCase && strings.ContainsAny(key, "ks")
			break
		}
	}
	return f
}

// formatPattern builds one format's regex and its key: the first fixed text, lowercased ("" when it has none).
func formatPattern(segs []TokenSegment) (string, string) {
	var b strings.Builder
	// A format that opens with its body (`<id>:A…`, `<14>.atlasv1.…`) has no word start to
	// anchor on: the body may be glued to a word (`bot123456:A…` in a Telegram URL).
	if segs[0].Text != nil && !gluedFormat(segs) {
		b.WriteString(`\b`)
	}
	key := ""
	for i, seg := range segs {
		if seg.Text != nil {
			if key == "" {
				key = strings.ToLower(*seg.Text)
			}
			b.WriteString(textPattern(i, seg))
			continue
		}
		b.WriteString(runPattern(i, seg))
	}
	return b.String(), key
}

// textPattern: a fixed text, quoted, case-folded when the format says so; a continuation may sit before any but the first.
func textPattern(i int, seg TokenSegment) string {
	t := regexp.QuoteMeta(*seg.Text)
	if seg.IgnoreCase {
		t = "(?i:" + t + ")"
	}
	if i > 0 {
		return contRx + t
	}
	return t
}

// runPattern: a run of the segment's characters, between its bounds; after the first segment a continuation may
// sit before any of them.
func runPattern(i int, seg TokenSegment) string {
	lo := 0
	if seg.Min != nil {
		lo = *seg.Min
	}
	count := "{" + strconv.Itoa(lo) + ","
	if seg.Max != nil {
		count += strconv.Itoa(*seg.Max)
	}
	count += "}"
	if i == 0 {
		return charClass(*seg.Chars) + count
	}
	// A continuation may sit before any character after the prefix.
	return "(?:" + contRx + charClass(*seg.Chars) + ")" + count
}

// identPrefix: the prefix a format opens with, as it would read inside an identifier (lowercased when case-free,
// `-` and `.` as `_`); false when the format opens with its body or the prefix cannot stand in a name.
func identPrefix(seg TokenSegment) (string, bool) {
	if seg.Text == nil {
		return "", false
	}
	p := *seg.Text
	if seg.IgnoreCase {
		p = strings.ToLower(p)
	}
	p = strings.NewReplacer("-", "_", ".", "_").Replace(p)
	if identPrefixRx.MatchString(p) {
		return p, true
	}
	return "", false
}

// gluedFormat: a format distinctive enough to read even glued to a word before it (`prod_AKIA…`, `x_sk_live_…`,
// `checkedglpat-…`): a prefix of five or more characters holding `_` or `-`, or of four that opens with two capitals
// (`AKIA`, `ASIA`), written in one case, with no `.` `/` `~` `=` that a path or a URL could hold; runs of a fixed
// length between, and a last run of ten or more. The body's exact shape keeps a word that happens to end in the
// prefix from reading as a token.
var gluedVendors = map[string]bool{"xoxb-": true, "xoxp-": true, "sk_live_": true, "rk_live_": true, "glpat-": true}

func gluedFormat(segs []TokenSegment) bool {
	p := segs[0].Text
	if p == nil || segs[0].IgnoreCase || strings.ContainsAny(*p, "./~=") {
		return false
	}
	t := *p
	if gluedVendors[t] {
		// Slack's and Stripe's and GitLab's own prefixes, whatever the runs after them: twenty characters or more.
		n := 0
		for _, seg := range segs {
			if seg.Text != nil {
				n += len(*seg.Text)
			} else if seg.Min != nil {
				n += *seg.Min
			}
		}
		return n >= 20
	}
	switch {
	case len(t) >= 5 && strings.ContainsAny(t, "_-"):
	case len(t) == 4 && lex.IsUpperASCII(t[0]) && lex.IsUpperASCII(t[1]):
	default:
		return false
	}
	last := segs[len(segs)-1]
	if last.Chars == nil || last.Min == nil || *last.Min < 10 {
		return false
	}
	for _, seg := range segs[1 : len(segs)-1] {
		if seg.Chars != nil && (seg.Min == nil || seg.Max == nil || *seg.Min != *seg.Max) {
			return false
		}
	}
	return true
}

var identPrefixRx = regexp.MustCompile(`^[a-z0-9_]+_$`)

// An escape written out (`\n`, `\x41`, `é`, `\101`) glues its last letter to a prefix
// after it, so `\b` never fires there; this reading blanks each one at the same length.
var writtenEscapeRx = regexp.MustCompile(`\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[0-7]{1,3}|[A-Za-z])`)

func blankEscapes(s string) string {
	return writtenEscapeRx.ReplaceAllStringFunc(s, func(m string) string { return strings.Repeat(" ", len(m)) })
}

// tokenSpans: every vendor token format's matches in s, and in s with written escapes
// blanked. Overlaps are kept: the union is hidden.
// An option letter attached to its value (`-d` then a token) glues the letter to the token's prefix too; this
// reading blanks a one-letter option at a word's start at the same length.
// The option is `-` and a letter, then a letter or digit, at the text's start or after a blank (as RE2's `\s`
// reads one), a quote, `=` or `(`. No two overlap: none of the three can stand before another.
func blankShortOptions(s string) string {
	var b []byte
	for i := strings.IndexByte(s, '-'); i >= 0; i = lex.NextByte(s, '-', i+1) {
		if i+2 >= len(s) || !lex.IsUpperASCII(s[i+1]) && !lex.IsLowerASCII(s[i+1]) || !lex.IsAlnumASCII(s[i+2]) {
			continue
		}
		if i > 0 && strings.IndexByte("\t\n\f\r '\"=(", s[i-1]) < 0 {
			continue
		}
		if b == nil {
			b = []byte(s)
		}
		b[i], b[i+1] = ' ', ' '
	}
	if b == nil {
		return s
	}
	return string(b)
}

func TokenSpans(s string, emit func(lo, hi int)) {
	scanTokens(s, func(lo, hi int) bool {
		emit(lo, hi)
		return true
	})
}

// HasToken reports whether TokenSpans finds anything in s.
func HasToken(s string) bool {
	found := false
	scanTokens(s, func(_, _ int) bool {
		found = true
		return false
	})
	return found
}

// scanTokens emits what TokenSpans emits, in the same order, until emit returns false.
func scanTokens(s string, emit func(lo, hi int) bool) {
	if gate.Off(gate.Tokens) {
		return
	}
	lowered := lex.AsciiLower(s)
	readings := []string{s}
	// Each blanking reading is the text itself when the text holds nothing it blanks.
	if strings.IndexByte(s, '\\') >= 0 {
		if b := blankEscapes(s); b != s {
			readings = append(readings, b)
		}
	}
	if b := blankShortOptions(s); b != s {
		readings = append(readings, b)
	}
	folded := anchor.Folds(s)
	offsets := keyOffsets(lowered)
	for i := range tokenFormats {
		keys := offsets[i]
		if len(keys) == 0 {
			continue
		}
		f := &tokenFormats[i]
		starts := f.starts(keys, folded)
		for _, r := range readings {
			if !f.rx.EachIndex(r, starts, emit) {
				return
			}
		}
	}
	stopped := false
	hashSpans(s, func(lo, hi int) {
		if !stopped {
			stopped = !emit(lo, hi)
		}
	})
}
