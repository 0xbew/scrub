package denylist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0xbew/scrub/internal/gate"
	"github.com/0xbew/scrub/internal/lex"
	"github.com/0xbew/scrub/internal/span"
)

const minVendorChars = 3

// Error: the denylist cannot be used. The message never quotes an entry or a path.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

// ErrMissing: there is no local copy.
var ErrMissing = &Error{"no local denylist"}

type Identity struct {
	Rule    string
	Rx      *regexp.Regexp
	Literal bool
	kind    span.Kind
	lead    leadWord
}

// Matches reports whether Rx matches s, a literal only with no letter or digit on either side (MatchesWithBoundary).
func (id Identity) Matches(s string) bool {
	found := false
	identityMatches(id.Rx, id.lead, s, id.Literal, func(_, _ int) { found = true })
	return found
}

type vendor struct {
	Rule string
	Rx   *regexp.Regexp
}

// List is a compiled identity and vendor list, applied whole or refused whole.
type List struct {
	Version    int
	Identities []Identity
	Vendors    []vendor
}

// None: the shapes and secrets only, for a sender that has decided it may send
// without the identity list. Explicit, so nobody reaches it by passing nil.
var None = &List{}

func roleKind(role string) span.Kind {
	switch role {
	case "owner":
		return span.KindOwner
	case "teammate":
		return span.KindTeammate
	}
	return span.KindPerson
}

// literalSep: what may join a literal's words. Every dash (\p{Pd}, `-` among them) and the minus sign, because a name
// joined by an en dash or a Unicode hyphen is still the name; an invisible format character (\p{Cf}: a soft hyphen,
// a zero-width space), because the name reads as written without it.
const literalSep = `[\s\x{0B}\p{Z}\x{85}._\p{Pd}\x{2212}\p{Cf}]*`

// isLiteralSep: a character literalSep matches, so a literal written with one (`Ann-Marie Example`) is split there
// and matches with any other joiner.
func isLiteralSep(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.Z, r) || r == '.' || r == '_' || unicode.Is(unicode.Pd, r) ||
		r == '\u2212' || unicode.Is(unicode.Cf, r)
}

func literalPattern(text string) string {
	parts := strings.FieldsFunc(text, isLiteralSep)
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return `(?i)` + strings.Join(parts, literalSep)
}

func usable(rx *regexp.Regexp, literal bool, where string) error {
	if MatchesWithBoundary(rx, "", literal) {
		return &Error{where + " matches empty text, so it would match everywhere"}
	}
	for _, p := range lex.PlaceholderWords {
		if MatchesWithBoundary(rx, p, literal) {
			return &Error{fmt.Sprintf("%s matches the placeholder %s, so every scrubbed record would be refused", where, p)}
		}
	}
	return nil
}

func MatchesWithBoundary(rx *regexp.Regexp, s string, literal bool) bool {
	found := false
	identityMatches(rx, leadWord{}, s, literal, func(_, _ int) { found = true })
	return found
}

// alnumBefore / alnumAfter: a letter or digit in any script (`_` is a boundary).
func alnumBefore(s string, i int) bool {
	if i <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsNumber(r) || unicode.Is(unicode.Mn, r)
}

func alnumAfter(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsNumber(r) || unicode.Is(unicode.Mn, r)
}

// identityMatches: every match; a literal only with no letter or digit on either side. lead finds a literal's
// matches where its first word stands (the zero leadWord scans with rx).
func identityMatches(rx *regexp.Regexp, lead leadWord, s string, literal bool, emit func(lo, hi int)) {
	if gate.Off(gate.Denylist) {
		return
	}
	if !literal {
		if s == "" {
			if rx.MatchString("") {
				emit(0, 0)
			}
			return
		}
		for _, m := range rx.FindAllStringIndex(s, -1) {
			if m[1] > m[0] {
				emit(m[0], m[1])
			}
		}
		return
	}
	lead = lead.forText(s)
	at := 0
	for at <= len(s) {
		lo, hi, ok := lead.next(rx, s, at)
		if !ok {
			return
		}
		if hi > lo && !alnumBefore(s, lo) && !alnumAfter(s, hi) {
			emit(lo, hi)
			at = hi
			continue
		}
		// Retry one rune later: a shorter or later match may stand.
		_, sz := utf8.DecodeRuneInString(s[lo:])
		if sz == 0 {
			sz = 1
		}
		at = lo + sz
	}
}

// Parse: the secret's payload (JSON) and its version, or a DenylistError.
func Parse(payload []byte, version int) (*List, error) {
	if version < 1 {
		return nil, &Error{"the version must be a whole number of 1 or more"}
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(payload, &data); err != nil {
		return nil, &Error{"the denylist must be an object with identities and vendors"}
	}
	if payloadVer, present := takeVersion(data); present && payloadVer != version {
		return nil, &Error{"the payload's version is not the version given"}
	}
	return parseFields(data, version)
}

func parseFields(data map[string]json.RawMessage, version int) (*List, error) {
	unknown := 0
	for k := range data {
		if k != "identities" && k != "vendors" {
			unknown++
		}
	}
	if unknown > 0 {
		return nil, &Error{fmt.Sprintf("%d unknown key(s): only identities and vendors are allowed", unknown)}
	}
	var ids []json.RawMessage
	var vendors []json.RawMessage
	if json.Unmarshal(data["identities"], &ids) != nil || json.Unmarshal(data["vendors"], &vendors) != nil ||
		data["identities"] == nil || data["vendors"] == nil || bytes.Equal(bytes.TrimSpace(data["identities"]), []byte("null")) ||
		bytes.Equal(bytes.TrimSpace(data["vendors"]), []byte("null")) {
		return nil, &Error{"identities and vendors must both be lists"}
	}
	if len(ids) == 0 {
		return nil, &Error{"no identities: a denylist that names nobody scrubs nobody"}
	}
	d := &List{Version: version}
	for i, raw := range ids {
		id, err := parseIdentity(i, raw)
		if err != nil {
			return nil, err
		}
		d.Identities = append(d.Identities, id)
	}
	for j, raw := range vendors {
		v, err := parseVendor(j, raw)
		if err != nil {
			return nil, err
		}
		d.Vendors = append(d.Vendors, v)
	}
	return d, nil
}

// parseIdentity: the i-th identity entry: one literal or regex, a known role, and a pattern
// that compiles and is usable.
func parseIdentity(i int, raw json.RawMessage) (Identity, error) {
	where := fmt.Sprintf("identities[%d]", i)
	var entry map[string]json.RawMessage
	if json.Unmarshal(raw, &entry) != nil || entry == nil {
		return Identity{}, &Error{where + " must be an object"}
	}
	extra := 0
	for k := range entry {
		if k != "literal" && k != "regex" && k != "role" {
			extra++
		}
	}
	if extra > 0 {
		return Identity{}, &Error{fmt.Sprintf("%s has %d unknown key(s): only literal, regex and role are allowed", where, extra)}
	}
	_, hasLit := entry["literal"]
	_, hasRx := entry["regex"]
	if hasLit == hasRx {
		return Identity{}, &Error{where + " needs exactly one of literal or regex"}
	}
	var role string
	if json.Unmarshal(entry["role"], &role) != nil || !knownRole(role) {
		return Identity{}, &Error{where + " role must be one of owner, teammate, person"}
	}
	kind := "literal"
	if hasRx {
		kind = "regex"
	}
	var value string
	if json.Unmarshal(entry[kind], &value) != nil || strings.TrimSpace(value) == "" {
		return Identity{}, &Error{fmt.Sprintf("%s %s is empty or not text", where, kind)}
	}
	rx, err := identityPattern(kind, value, where)
	if err != nil {
		return Identity{}, err
	}
	if err := usable(rx, kind == "literal", where); err != nil {
		return Identity{}, err
	}
	id := Identity{Rule: fmt.Sprintf("identity[%d]:%s", i, role), Rx: rx, Literal: kind == "literal", kind: roleKind(role)}
	if id.Literal {
		id.lead = leadOf(value)
	}
	return id, nil
}

// knownRole: role is owner, teammate or person.
func knownRole(role string) bool { return role == "owner" || role == "teammate" || role == "person" }

// identityPattern: the pattern of an identity's value: a literal's, or the regex compiled
// case-insensitive.
func identityPattern(kind, value, where string) (*regexp.Regexp, error) {
	var rx *regexp.Regexp
	if kind == "literal" {
		if len(strings.FieldsFunc(value, isLiteralSep)) == 0 {
			// Its pattern would be empty, and an empty match never stands for a literal: an entry that hides nothing.
			return nil, &Error{where + " literal has no words, only separators"}
		}
		rx = regexp.MustCompile(literalPattern(value))
	} else {
		var err error
		rx, err = regexp.Compile(`(?i)` + value)
		if err != nil {
			// Never the pattern: the compiler's message can quote it.
			return nil, &Error{where + " regex does not compile"}
		}
	}
	return rx, nil
}

// parseVendor: the j-th vendor: text of at least minVendorChars characters whose pattern is usable.
func parseVendor(j int, raw json.RawMessage) (vendor, error) {
	where := fmt.Sprintf("vendors[%d]", j)
	var name string
	if json.Unmarshal(raw, &name) != nil || lex.RuneLen(strings.TrimSpace(name)) < minVendorChars {
		return vendor{}, &Error{fmt.Sprintf("%s must be text of at least %d characters", where, minVendorChars)}
	}
	rx := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(strings.TrimSpace(name)))
	if err := usable(rx, false, where); err != nil {
		return vendor{}, err
	}
	return vendor{fmt.Sprintf("vendor[%d]", j), rx}, nil
}

// takeVersion removes the payload's `version` key and returns it: 0 when it is not a whole
// number. A number, never a string that holds one: `"1"` is a list written wrong, and a wrong
// list is refused whole.
func takeVersion(data map[string]json.RawMessage) (version int, present bool) {
	v, ok := data["version"]
	if !ok {
		return 0, false
	}
	if bytes.HasPrefix(bytes.TrimSpace(v), []byte(`"`)) {
		// Left in place, so the unknown key refuses the list too.
		return 0, true
	}
	delete(data, "version")
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	if dec.Decode(&n) != nil {
		return 0, true
	}
	iv, err := n.Int64()
	if err != nil || strings.ContainsAny(n.String(), ".eE") {
		return 0, true
	}
	return int(iv), true
}

// Load reads the local copy: the secret's payload plus its `version`.
func Load(path string) (*List, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrMissing
		}
		return nil, &Error{"the local denylist is unreadable: OSError"}
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(raw, &data); err != nil {
		var anyv any
		if json.Unmarshal(raw, &anyv) == nil {
			return nil, &Error{"the local denylist is not a JSON object"}
		}
		return nil, &Error{"the local denylist is unreadable: JSONDecodeError"}
	}
	if data == nil {
		return nil, &Error{"the local denylist is not a JSON object"}
	}
	version, _ := takeVersion(data)
	if version < 1 {
		return nil, &Error{"the version must be a whole number of 1 or more"}
	}
	return parseFields(data, version)
}

func (d *List) Apply(s string, out *span.Set) {
	if d == nil || gate.Off(gate.Denylist) {
		return
	}
	for _, id := range d.Identities {
		identityMatches(id.Rx, id.lead, s, id.Literal, func(lo, hi int) { out.Add(lo, hi, id.kind) })
	}
	for _, v := range d.Vendors {
		for _, m := range v.Rx.FindAllStringIndex(s, -1) {
			out.Add(m[0], m[1], span.KindVendor)
		}
	}
}
