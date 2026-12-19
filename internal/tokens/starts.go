package tokens

import (
	"strings"

	"github.com/0xbew/scrub/internal/anchor"
	"github.com/0xbew/scrub/internal/lex"
)

// A format's match holds its key (its first fixed text), and only the bytes its leading runs allow stand between the
// match's start and that key. So the offsets where a match may start are each key's, and the run of those bytes
// before it (anchor reads the format only there).

// leadBytes: the bytes that may stand between a format's match start and its key, and whether the format's starts
// can be found from its key at all: false for a key or a leading run outside ASCII, or a key holding a space (a
// blanking reading could make one).
func leadBytes(key string, segs []TokenSegment) ([256]bool, bool) {
	var lead [256]bool
	if !lex.IsASCII(key) || strings.IndexByte(key, ' ') >= 0 {
		return lead, false
	}
	for i, seg := range segs {
		if seg.Text != nil {
			if i > 0 {
				// A continuation may sit before any segment after the first.
				lead['\\'], lead['\r'], lead['\n'] = true, true, true
			}
			return lead, true
		}
		if seg.Chars == nil || !lex.IsASCII(*seg.Chars) {
			return lead, false
		}
		for _, c := range []byte(*seg.Chars) {
			lead[c] = true
		}
	}
	return lead, false
}

// keyOffsets: for each format, every offset of its key in lowered, overlapping ones included, read in one pass.
func keyOffsets(lowered string) [][]int {
	out := make([][]int, len(tokenFormats))
	for i := 0; i < len(lowered); i++ {
		if i+1 < len(lowered) && !keyPairs[int(lowered[i])<<8|int(lowered[i+1])] {
			continue
		}
		for _, f := range keysByFirst[lowered[i]] {
			if strings.HasPrefix(lowered[i:], tokenFormats[f].key) {
				out[f] = append(out[f], i)
			}
		}
	}
	return out
}

// starts: where f's matches may start in a reading r of the text whose key offsets are keys (a reading's own keys
// stand at some of them): each key, and the lead bytes before it, each offset listed once. False when f's starts
// cannot be found from its key, or folded (the text holds anchor.Kelvin or anchor.LongS) and f's key may be written
// with one.
func (f *tokenFormat) starts(keys []int, folded bool) anchor.Starts {
	return func(r string) ([]int, bool) {
		if !f.startable || folded && f.folds {
			return nil, false
		}
		if !f.hasLead {
			return keys, true
		}
		var out []int
		listed := 0 // every offset before it is listed
		for _, k := range keys {
			q := k
			for q > listed && f.lead[r[q-1]] {
				q--
			}
			for ; q <= k; q++ {
				out = append(out, q)
			}
			listed = k + 1
		}
		return out, true
	}
}
