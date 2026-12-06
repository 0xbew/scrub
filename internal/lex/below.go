package lex

import "strings"

// ValueLinesBelow returns where each line of a value written below its name starts, when the colon at p ends its line
// (perhaps after blanks and a comment) and the name at start stands first on its line (after blanks, a diff marker, a
// list dash, an opening quote or its dotted owners): YAML's plain scalar on the next line (`password:` then
// `  hunter2`), a sequence of them (`- hunter2`, read from after the dash), or a value an object literal breaks onto
// the next line. The value's lines are the non-blank ones indented past the name's line, or sequence items at its
// indent when the name is no item itself (`  api_keys:` then `  - …`), comments skipped, up to the first that is
// neither or that is a key. None when the first is a key (`type: string`, `- name: x`): a nested mapping's
// names are read by their own colons. Each block ends at a key, and a name whose colon ends its line is one, so no
// line is read for two names.
func ValueLinesBelow(s string, start, p int) []int {
	if !colonEndsLine(s, p) || !nameFirstOnLine(s, start) {
		return nil
	}
	ls := LineStart(s, start)
	depth, text, _ := lineIndent(s, ls)
	// A dash opening the name's text makes it an item; a dash at the line's start may be a removed diff row's
	// (`-  api_keys:` then `-  - …`), so it makes it one only for a line whose own item dash is at its start too
	// (`- password:` then `- email`).
	headItem, headRowDash := dashAt(s, text), dashAt(s, ls)
	var out []int
	for le := LineEnd(s, p); le < len(s); le = LineEnd(s, le+1) {
		indent, v, item := lineIndent(s, le+1)
		e := LineEnd(s, v)
		switch {
		case strings.TrimRight(s[v:e], " \t\r") == "", s[v] == '#':
			continue
		case indent < depth, indent == depth && (headItem || !item || headRowDash && !dashAt(s, v)):
			return out
		}
		if v = listItemValue(s, v, e); v < 0 {
			continue
		}
		if yamlKeyAt(s, v, e) {
			return out
		}
		out = append(out, v)
	}
	return out
}

// colonEndsLine: after the colon at p, only blanks, then perhaps a comment after a blank, to the line's end.
func colonEndsLine(s string, p int) bool {
	k := SkipBlanks(s, p+1)
	if k < len(s) && s[k] == '#' && k > p+1 {
		k = LineEnd(s, k)
	}
	if k < len(s) && s[k] == '\r' {
		k++
	}
	return k < len(s) && s[k] == '\n'
}

// nameFirstOnLine: before the name at start, an opening quote or its dotted owners, then only blanks, diff markers
// or a list dash to the line's start.
func nameFirstOnLine(s string, start int) bool {
	j := start
	if j > 0 && (s[j-1] == '"' || s[j-1] == '\'') {
		j--
	} else if k, ok := ownersStart(s, j); ok {
		j = k
	} else {
		return false
	}
	for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '+' || s[j-1] == '-') {
		j--
	}
	return j == 0 || s[j-1] == '\n'
}

// lineIndent: the blanks that open the line at i, past one diff marker or a list dash written at its start, where the
// line's text starts, and whether the line is a sequence item (that dash, or one opening its text, before a blank).
func lineIndent(s string, i int) (indent, text int, item bool) {
	j := i
	if j < len(s) && (s[j] == '+' || s[j] == '-') {
		j++
	}
	text = SkipBlanks(s, j)
	return text - j, text, dashAt(s, i) || dashAt(s, text)
}

// dashAt: a sequence item's dash at i, before a blank or the line's end.
func dashAt(s string, i int) bool {
	return i < len(s) && s[i] == '-' && (i+1 == len(s) || IsSpaceByte(s[i+1]))
}

// listItemValue: past a sequence item's dash and its blanks, when the line at v (ending at e) opens with one; v when
// it does not; -1 for a dash alone.
func listItemValue(s string, v, e int) int {
	if s[v] != '-' || v+1 < e && s[v+1] != ' ' && s[v+1] != '\t' && s[v+1] != '\r' {
		return v
	}
	k := SkipBlanks(s, v+1)
	if k >= e || s[k] == '\r' {
		return -1
	}
	return k
}

// yamlKeyAt: the text at v (its line ending at e) is a mapping's key: a quoted string or a run of non-blanks, then a
// colon before a blank or the line's end.
func yamlKeyAt(s string, v, e int) bool {
	k := v
	if q := s[k]; q == '"' || q == '\'' {
		c := strings.IndexByte(s[k+1:e], q)
		if c < 0 {
			return false
		}
		k += c + 2
	} else {
		for k < e && !IsSpaceByte(s[k]) && s[k] != ':' {
			k++
		}
	}
	k = SkipBlanks(s, k)
	return k < e && s[k] == ':' && (k+1 == e || IsSpaceByte(s[k+1]))
}

// LineEndBeforeCR returns the end of the line at i, before a carriage return that ends it.
func LineEndBeforeCR(s string, i int) int {
	e := LineEnd(s, i)
	if e > i && s[e-1] == '\r' {
		e--
	}
	return e
}
