package denylist

import (
	"reflect"
	"testing"
)

// Guards: a literal identity whose match can start where its first word's search does not look is found less often
// than by its pattern read across the whole text, and the name goes out. The expected value is that whole-text read.
func FuzzLiteralLeadMatchesTheScan(f *testing.F) {
	for _, s := range []string{
		"thanks Scout Finch", "SCOUT\u00a0FINCH", "scout-finch scoutfinch", "ſcrub scrub", "\u212aelvin Smith", "aaa b",
		"Zoë Quillfen", "o'neil", "x scrubber scrub",
	} {
		f.Add(s)
	}
	var ids []Identity
	for _, lit := range []string{"Scout Finch", "scrub", "Zoë Quillfen", "Kelvin Smith", "aa b", "o'neil"} {
		id, err := parseIdentity(0, []byte(`{"literal": "`+lit+`", "role": "person"}`))
		if err != nil {
			f.Fatal(err)
		}
		ids = append(ids, id)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, id := range ids {
			var got, want [][2]int
			identityMatches(id.Rx, id.lead, s, true, func(lo, hi int) { got = append(got, [2]int{lo, hi}) })
			identityMatches(id.Rx, leadWord{}, s, true, func(lo, hi int) { want = append(want, [2]int{lo, hi}) })
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s in %q: got %v, the scan finds %v", id.Rx, s, got, want)
			}
		}
	})
}
