package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Limits of what the parsers read. The text comes from a client that proved
// itself, but a deep or long expression must not cost more than a plain one.
const (
	maxFilterBytes = 1024
	maxFilterDepth = 8
)

// errSyntax marks text that is not a filter or a path.
var errSyntax = errors.New("syntax error")

// Path names an attribute: attr, or attr.sub, optionally after the URN of its
// schema. Attr and Sub are in lower case, because names are case insensitive.
type Path struct {
	URN, Attr, Sub string
}

func (p Path) String() string {
	s := p.Attr
	if p.URN != "" {
		s = p.URN + ":" + s
	}
	if p.Sub != "" {
		s += "." + p.Sub
	}
	return s
}

// Node is a filter expression: Compare, And, Or, Not or Bracket.
type Node interface{ node() }

// Compare is "path op value", or "path pr" (Op "pr", no value).
type Compare struct {
	Path  Path
	Op    string
	Value any // string, bool, nil (null) or json.Number
	// HasValue is false for pr.
	HasValue bool
}

// And, Or and Not combine expressions.
type (
	And struct{ L, R Node }
	Or  struct{ L, R Node }
	Not struct{ X Node }
	// Bracket is a filter on the elements of a multi-valued attribute:
	// emails[type eq "work"].
	Bracket struct {
		Path   Path
		Filter Node
	}
)

func (Compare) node() {}
func (And) node()     {}
func (Or) node()      {}
func (Not) node()     {}
func (Bracket) node() {}

var compareOps = map[string]bool{"eq": true, "ne": true, "co": true, "sw": true, "ew": true, "gt": true, "ge": true, "lt": true, "le": true, "pr": true}

// ParseFilter reads a filter of RFC 7644, section 3.4.2.2.
func ParseFilter(s string) (Node, error) {
	p, err := newParser(s)
	if err != nil {
		return nil, err
	}
	n, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if p.skip(); p.i != len(p.s) {
		return nil, p.fail("unexpected text")
	}
	return n, nil
}

// PatchPath is the path of an operation of a PATCH request: an attribute, a
// sub-attribute, or the elements of a multi-valued attribute that match a
// filter, with a sub-attribute of them, as in emails[type eq "work"].value.
type PatchPath struct {
	Path
	// Filter selects elements of Attr, if there is one.
	Filter Node
}

// ParsePath reads the path of an operation of a PATCH request (RFC 7644,
// section 3.5.2).
func ParsePath(s string) (PatchPath, error) {
	p, err := newParser(s)
	if err != nil {
		return PatchPath{}, err
	}
	path, filter, err := p.path(true, 0)
	if err != nil {
		return PatchPath{}, err
	}
	if p.i != len(p.s) {
		return PatchPath{}, p.fail("unexpected text")
	}
	return PatchPath{Path: path, Filter: filter}, nil
}

type parser struct {
	s string
	i int
}

func newParser(s string) (*parser, error) {
	if len(s) > maxFilterBytes || !utf8.ValidString(s) {
		return nil, fmt.Errorf("%w: the text is longer than %d bytes or not UTF-8", errSyntax, maxFilterBytes)
	}
	return &parser{s: s}, nil
}

func (p *parser) fail(msg string) error {
	return fmt.Errorf("%w: %s at position %d", errSyntax, msg, p.i)
}

func (p *parser) skip() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

// word reads a run of letters, digits and the characters of names and URNs.
func (p *parser) word() string {
	start := p.i
	for p.i < len(p.s) && isNameByte(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_$-.:", c) >= 0
}

// keyword consumes the word kw, in any case, if it stands there as a whole word.
func (p *parser) keyword(kw string) bool {
	p.skip()
	end := p.i + len(kw)
	if end > len(p.s) || !strings.EqualFold(p.s[p.i:end], kw) || end < len(p.s) && (isNameByte(p.s[end])) {
		return false
	}
	p.i = end
	return true
}

func (p *parser) or(depth int) (Node, error) {
	left, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("or") {
		right, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		left = Or{left, right}
	}
	return left, nil
}

func (p *parser) and(depth int) (Node, error) {
	left, err := p.unary(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("and") {
		right, err := p.unary(depth)
		if err != nil {
			return nil, err
		}
		left = And{left, right}
	}
	return left, nil
}

func (p *parser) unary(depth int) (Node, error) {
	if depth >= maxFilterDepth {
		return nil, p.fail("the expression is nested too deep")
	}
	p.skip()
	negate := false
	save := p.i
	if p.keyword("not") {
		p.skip()
		if p.i < len(p.s) && p.s[p.i] == '(' {
			negate = true
		} else {
			p.i = save // an attribute that is called "not..."
		}
	}
	p.skip()
	if p.i < len(p.s) && p.s[p.i] == '(' {
		p.i++
		inner, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.skip(); p.i >= len(p.s) || p.s[p.i] != ')' {
			return nil, p.fail("missing )")
		}
		p.i++
		if negate {
			return Not{inner}, nil
		}
		return inner, nil
	}
	path, filter, err := p.path(false, depth)
	if err != nil {
		return nil, err
	}
	if filter != nil {
		return Bracket{Path: path, Filter: filter}, nil
	}
	return p.compare(path)
}

// path reads an attribute path. A filter in brackets may follow, and after it,
// if sub is true, a sub-attribute.
func (p *parser) path(sub bool, depth int) (Path, Node, error) {
	p.skip()
	word := p.word()
	if word == "" {
		return Path{}, nil, p.fail("an attribute name is missing")
	}
	path, err := splitPath(word)
	if err != nil {
		return Path{}, nil, err
	}
	if p.i >= len(p.s) || p.s[p.i] != '[' {
		return path, nil, nil
	}
	if path.Sub != "" {
		return Path{}, nil, p.fail("a filter in brackets follows an attribute, not a sub-attribute")
	}
	if depth >= maxFilterDepth {
		return Path{}, nil, p.fail("the expression is nested too deep")
	}
	p.i++
	filter, err := p.or(depth + 1)
	if err != nil {
		return Path{}, nil, err
	}
	if p.skip(); p.i >= len(p.s) || p.s[p.i] != ']' {
		return Path{}, nil, p.fail("missing ]")
	}
	p.i++
	if sub && p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		name := p.word()
		if !validName(name) {
			return Path{}, nil, p.fail("the sub-attribute is not a name")
		}
		path.Sub = strings.ToLower(name)
	}
	return path, filter, nil
}

// splitPath reads "urn:...:attr.sub", where the urn and the sub-attribute are
// optional. A URN holds dots too, so the attribute starts after its last colon.
func splitPath(word string) (Path, error) {
	var p Path
	if i := strings.LastIndexByte(word, ':'); i >= 0 {
		p.URN, word = strings.ToLower(word[:i]), word[i+1:]
		if p.URN == "" {
			return Path{}, fmt.Errorf("%w: the schema URN is empty", errSyntax)
		}
	}
	attr, sub, hasSub := strings.Cut(word, ".")
	if !validName(attr) || hasSub && !validName(sub) {
		return Path{}, fmt.Errorf("%w: %q is not an attribute name", errSyntax, word)
	}
	p.Attr, p.Sub = strings.ToLower(attr), strings.ToLower(sub)
	return p, nil
}

func validName(s string) bool {
	if s == "" || (s[0] < 'A' || s[0] > 'Z' && s[0] < 'a' || s[0] > 'z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !isNameByte(c) || c == '.' || c == ':' {
			return false
		}
	}
	return true
}

func (p *parser) compare(path Path) (Node, error) {
	p.skip()
	start := p.i
	op := strings.ToLower(p.word())
	if !compareOps[op] {
		p.i = start
		return nil, p.fail("a comparison operator is missing")
	}
	if op == "pr" {
		return Compare{Path: path, Op: op}, nil
	}
	p.skip()
	value, err := p.value()
	if err != nil {
		return nil, err
	}
	return Compare{Path: path, Op: op, Value: value, HasValue: true}, nil
}

func (p *parser) value() (any, error) {
	if p.i >= len(p.s) {
		return nil, p.fail("a value is missing")
	}
	if p.s[p.i] == '"' {
		end := p.i + 1
		for end < len(p.s) && p.s[end] != '"' {
			if p.s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(p.s) {
			return nil, p.fail("the string is not closed")
		}
		var s string
		if err := json.Unmarshal([]byte(p.s[p.i:end+1]), &s); err != nil {
			return nil, p.fail("the string is not valid")
		}
		p.i = end + 1
		return s, nil
	}
	start := p.i
	for p.i < len(p.s) && strings.IndexByte(" )]", p.s[p.i]) < 0 {
		p.i++
	}
	switch word := p.s[start:p.i]; word {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	default:
		var n json.Number
		if err := json.Unmarshal([]byte(word), &n); err != nil || word[0] == '"' {
			p.i = start
			return nil, p.fail("the value is not a string, number, true, false or null")
		}
		return json.Number(word), nil
	}
}
