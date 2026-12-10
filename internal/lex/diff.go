package lex

import (
	"strconv"
	"strings"
)

// A unified diff is read one side at a time, as its file holds it: the new side is the
// context and added rows in order, the old side the context and removed rows, markers
// stripped. Each side is a reading whose bytes map back to the diff, so a secret continued
// onto the next row is hidden there too, and every row keeps its marker and line ending.

type DiffLine struct {
	Start, End int // the line, its ending included
	Body       int // end of the body (before the line ending)
}

func DiffLines(s string) []DiffLine {
	var out []DiffLine
	i := 0
	for i < len(s) {
		e := LineEnd(s, i)
		end := e
		if e < len(s) {
			end = e + 1
		}
		body := e
		if body > i && s[body-1] == '\r' && e < len(s) {
			body--
		}
		out = append(out, DiffLine{i, end, body})
		i = end
	}
	return out
}

// HunkHeader: `@@ -a[,b] +c[,d] @@` at a line's start: the old and new counts and its end.
func HunkHeader(s string) (oldN, newN, end int, ok bool) {
	if !strings.HasPrefix(s, "@@ -") {
		return 0, 0, 0, false
	}
	oldN, i, ok := hunkRange(s, 4)
	if !ok {
		return 0, 0, 0, false
	}
	if !strings.HasPrefix(s[i:], " +") {
		return 0, 0, 0, false
	}
	newN, i, ok = hunkRange(s, i+2)
	if !ok {
		return 0, 0, 0, false
	}
	if !strings.HasPrefix(s[i:], " @@") {
		return 0, 0, 0, false
	}
	return oldN, newN, i + 3, true
}

// hunkRange: a hunk header's `a[,b]` at i: the count b (1 when it is left out) and its end;
// not ok when a or b is not such a number.
func hunkRange(s string, i int) (count, end int, ok bool) {
	if _, j, ok := hunkNum(s, i); ok {
		i = j
	} else {
		return 0, 0, false
	}
	count = 1
	if i < len(s) && s[i] == ',' {
		i++
		n, j, ok := hunkNum(s, i)
		if !ok {
			return 0, 0, false
		}
		count, i = n, j
	}
	return count, i, true
}

// hunkNum: a number of at most 18 ASCII digits at i, with no digit after it: its value and end.
func hunkNum(s string, i int) (n, end int, ok bool) {
	j := i
	for j < len(s) && IsDigitASCII(s[j]) && j-i < 18 {
		j++
	}
	if j == i || (j < len(s) && IsDigitASCII(s[j])) {
		return 0, i, false
	}
	n, err := strconv.Atoi(s[i:j])
	return n, j, err == nil
}

// maxListNumber: the most digits a numbered list's marker holds (CommonMark's limit).
const maxListNumber = 9

// ListMarkerEnd returns where the Markdown list marker at i in s ends (`*`, or a number then `.` or `)`, with a
// blank after it); i when none stands there. A pasted diff's rows may stand on a list's items (`* +`, `1. +`).
func ListMarkerEnd(s string, i int) int {
	j := i
	for j < len(s) && j-i < maxListNumber && IsDigitASCII(s[j]) {
		j++
	}
	switch {
	case j == i && j < len(s) && s[j] == '*':
		j++
	case j > i && j < len(s) && (s[j] == '.' || s[j] == ')'):
		j++
	default:
		return i
	}
	if j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		return j
	}
	return i
}

// listMarkerStart: where the list marker (ListMarkerEnd) that ends at i in s starts; i when none ends there.
func listMarkerStart(s string, i int) int {
	if i <= 0 || i >= len(s) || s[i] != ' ' && s[i] != '\t' {
		return i
	}
	if s[i-1] == '*' {
		return i - 1
	}
	if s[i-1] != '.' && s[i-1] != ')' {
		return i
	}
	j := i - 1
	for j > 0 && i-1-j < maxListNumber && IsDigitASCII(s[j-1]) {
		j--
	}
	if j == i-1 {
		return i
	}
	return j
}
