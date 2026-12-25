package gateway

import "bytes"

// pageScanner tells where a byte of an HTML page is: in the value of an
// attribute, or in the text of a <textarea> or <option>. It reads the page once, forward,
// and keeps no list, so its cost does not depend on what the page contains.
type pageScanner struct {
	b   []byte
	end int // of the current token

	// The current token.
	attr    string // it is an attribute: its name in lower case
	value   int    // where the value of the attribute starts, after its quote
	element string // it is the text of this element

	tag string // open tag being read, or ""
	raw string // element whose text comes next, up to its end tag

	option bool // inside an <option>
}

// at returns the attribute, or the raw text element or <option>, that holds the byte i. i
// must not go down from one call to the next.
func (s *pageScanner) at(i int) (attr, element string) {
	for s.end <= i && s.end < len(s.b) {
		s.next()
	}
	return s.attr, s.element
}

func (s *pageScanner) next() {
	s.attr, s.element = "", ""
	rest := s.b[s.end:]
	switch {
	case s.tag != "":
		s.attribute()
	case s.raw != "":
		s.element, s.raw = s.raw, ""
		s.end += textEnd(rest, s.element)
	case rest[0] != '<':
		if i := bytes.IndexByte(rest, '<'); i >= 0 {
			s.end += i
		} else {
			s.end = len(s.b)
		}
		if s.option {
			s.element = "option"
		}
	case bytes.HasPrefix(rest, []byte("<!--")):
		if i := bytes.Index(rest[2:], []byte("-->")); i >= 0 {
			s.end += 2 + i + 3
		} else {
			s.end = len(s.b)
		}
	default:
		n := 1
		if n < len(rest) && rest[n] == '/' {
			n++
		}
		if n >= len(rest) || !isLetter(rest[n]) {
			s.end++ // a "<" in the text
			return
		}
		for n < len(rest) && !isSpace(rest[n]) && rest[n] != '/' && rest[n] != '>' {
			n++
		}
		s.tag = shortName(rest[1:n])
		s.end += n
	}
}

// attribute reads the next attribute of the open tag, or the end of the tag.
func (s *pageScanner) attribute() {
	b, i := s.b, s.end
	for i < len(b) && (isSpace(b[i]) || b[i] == '/') {
		i++
	}
	if i < len(b) && b[i] == '>' {
		switch s.tag {
		case "script", "style", "textarea", "title":
			s.raw = s.tag
		case "option":
			s.option = true
		case "/option", "optgroup", "/optgroup", "/select", "/datalist":
			s.option = false
		}
		s.tag, s.end = "", i+1
		return
	}
	name := i
	if i < len(b) {
		i++ // the first character is part of the name, even "="
	}
	for i < len(b) && !isSpace(b[i]) && b[i] != '/' && b[i] != '>' && b[i] != '=' {
		i++
	}
	s.attr, s.value = shortName(b[name:i]), -1
	s.end = i
	i = skipSpace(b, i)
	if i >= len(b) || b[i] != '=' {
		return
	}
	i = skipSpace(b, i+1)
	s.value = i
	if i < len(b) && (b[i] == '"' || b[i] == '\'') {
		s.value++
		if n := bytes.IndexByte(b[i+1:], b[i]); n >= 0 {
			s.end = i + 1 + n + 1
		} else {
			s.end = len(b)
		}
		return
	}
	for i < len(b) && !isSpace(b[i]) && b[i] != '>' {
		i++
	}
	s.end = i
}

// textEnd returns the index of the end tag of name in b, or len(b).
func textEnd(b []byte, name string) int {
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte("</"))
		if i < 0 {
			return len(b)
		}
		i += off
		off = i + 2
		end := off + len(name)
		if end < len(b) && string(asciiLower(b[off:end])) == name && (isSpace(b[end]) || b[end] == '/' || b[end] == '>') {
			return i
		}
	}
}

// shortName returns name in lower case. No name that matters is long.
func shortName(name []byte) string {
	if len(name) > 16 {
		return "?"
	}
	return string(asciiLower(name))
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && isSpace(b[i]) {
		i++
	}
	return i
}

func isLetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
