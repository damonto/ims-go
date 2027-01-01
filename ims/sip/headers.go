package sip

import (
	"fmt"
	"strings"
)

type Header struct {
	Name  string
	Value string
}

type Headers []Header

func (hs Headers) Get(name string) string {
	for _, header := range hs {
		if strings.EqualFold(header.Name, name) {
			return header.Value
		}
	}
	return ""
}

func (hs Headers) Values(name string) []string {
	values := make([]string, 0, 1)
	for _, header := range hs {
		if strings.EqualFold(header.Name, name) {
			values = append(values, header.Value)
		}
	}
	return values
}

func (hs Headers) Has(name string) bool {
	for _, header := range hs {
		if strings.EqualFold(header.Name, name) {
			return true
		}
	}
	return false
}

func (hs Headers) Clone() Headers {
	if len(hs) == 0 {
		return nil
	}
	cloned := make(Headers, len(hs))
	copy(cloned, hs)
	return cloned
}

func (hs *Headers) Add(name, value string) {
	*hs = append(*hs, Header{Name: name, Value: value})
}

func (hs *Headers) Set(name, value string) {
	hs.Del(name)
	hs.Add(name, value)
}

func (hs *Headers) Del(name string) {
	if len(*hs) == 0 {
		return
	}
	dst := (*hs)[:0]
	for _, header := range *hs {
		if strings.EqualFold(header.Name, name) {
			continue
		}
		dst = append(dst, header)
	}
	*hs = dst
}

// URIScheme is the case-insensitive scheme of a URI in a SIP message.
type URIScheme string

const (
	SchemeSIP  URIScheme = "sip"
	SchemeSIPS URIScheme = "sips"
	SchemeTEL  URIScheme = "tel"
)

// CutURIScheme splits at the first colon, preserving the rest of the URI.
// A missing or empty scheme returns the original value as the remainder.
func CutURIScheme(uri string) (URIScheme, string) {
	scheme, rest, ok := strings.Cut(uri, ":")
	if !ok || scheme == "" {
		return "", uri
	}
	return URIScheme(strings.ToLower(scheme)), rest
}

// IsSIP reports whether the scheme identifies a SIP or SIPS URI.
func (scheme URIScheme) IsSIP() bool {
	return scheme == SchemeSIP || scheme == SchemeSIPS
}

func AddressURI(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if left, right, ok := nameAddrBounds(value); ok {
		return strings.TrimSpace(value[left+1 : right])
	}
	if idx := strings.IndexByte(value, ';'); idx >= 0 {
		return strings.TrimSpace(value[:idx])
	}
	return value
}

// AddressURIAndParams returns the address URI and header parameters from a SIP
// name-addr or addr-spec value.
func AddressURIAndParams(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	if left, right, ok := nameAddrBounds(value); ok {
		return strings.TrimSpace(value[left+1 : right]), value[right+1:]
	}
	if semi := strings.IndexByte(value, ';'); semi >= 0 {
		return strings.TrimSpace(value[:semi]), value[semi:]
	}
	return value, ""
}

// SplitHeaderList splits comma-separated SIP header values without splitting
// inside quoted strings or name-addr brackets.
func SplitHeaderList(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := make([]string, 0, 1)
	start := 0
	inQuote := false
	escaped := false
	angleDepth := 0
	commentDepth := 0
	for i := range len(value) {
		if escaped {
			escaped = false
			continue
		}
		switch value[i] {
		case '\\':
			if inQuote || commentDepth > 0 {
				escaped = true
			}
		case '"':
			if commentDepth == 0 {
				inQuote = !inQuote
			}
		case '(':
			if !inQuote {
				commentDepth++
			}
		case ')':
			if !inQuote && commentDepth > 0 {
				commentDepth--
			}
		case '<':
			if !inQuote && commentDepth == 0 {
				angleDepth++
			}
		case '>':
			if !inQuote && commentDepth == 0 && angleDepth > 0 {
				angleDepth--
			}
		case ',':
			if !inQuote && commentDepth == 0 && angleDepth == 0 {
				part := strings.TrimSpace(value[start:i])
				if part != "" {
					parts = append(parts, part)
				}
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(value[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

// HeaderParam returns a semicolon parameter value using SIP's case-insensitive
// parameter names.
func HeaderParam(params, name string) string {
	value, _ := headerParam(params, name)
	return value
}

func headerParam(params, name string) (string, bool) {
	for _, part := range splitSemicolonParams(params) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), name) {
			continue
		}
		return unquoteSIPString(strings.TrimSpace(value)), true
	}
	return "", false
}

func HeaderTag(value string) string {
	_, params := AddressURIAndParams(value)
	return HeaderParam(params, "tag")
}

func WithTag(headerValue, fallbackURI, tag string) string {
	base := strings.TrimSpace(headerValue)
	if base == "" {
		base = fmt.Sprintf("<%s>", fallbackURI)
	}
	if _, ok := headerParam(addressHeaderParams(base), "tag"); ok {
		return base
	}
	return base + ";tag=" + tag
}

func UpsertHeader(headers Headers, name, value string) Headers {
	for i, header := range headers {
		if strings.EqualFold(header.Name, name) {
			headers[i].Value = value
			return headers
		}
	}
	return append(headers, Header{Name: name, Value: value})
}

func TokenListContains(value, want string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), want) {
			return true
		}
	}
	return false
}

func (hs Headers) validate() error {
	for _, header := range hs {
		if !isSIPToken(header.Name) {
			return fmt.Errorf("marshaling SIP header %q: invalid name", header.Name)
		}
		if strings.ContainsAny(header.Value, "\r\n") {
			return fmt.Errorf("marshaling SIP header %q: value contains CR or LF", header.Name)
		}
	}
	return nil
}

func isSIPToken(value string) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if b <= 0x20 || b >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={} ", rune(b)) {
			return false
		}
	}
	return true
}

func addressHeaderParams(value string) string {
	_, params := AddressURIAndParams(value)
	return params
}

func nameAddrBounds(value string) (left, right int, ok bool) {
	inQuote := false
	escaped := false
	commentDepth := 0
	left = -1
	for i := range len(value) {
		if escaped {
			escaped = false
			continue
		}
		switch value[i] {
		case '\\':
			if inQuote || commentDepth > 0 {
				escaped = true
			}
		case '"':
			if commentDepth == 0 {
				inQuote = !inQuote
			}
		case '(':
			if !inQuote {
				commentDepth++
			}
		case ')':
			if !inQuote && commentDepth > 0 {
				commentDepth--
			}
		case '<':
			if !inQuote && commentDepth == 0 && left < 0 {
				left = i
			}
		case '>':
			if !inQuote && commentDepth == 0 && left >= 0 {
				return left, i, true
			}
		}
	}
	return 0, 0, false
}

func splitSemicolonParams(value string) []string {
	parts := make([]string, 0, 2)
	start := 0
	inQuote := false
	escaped := false
	for i := range len(value) {
		if escaped {
			escaped = false
			continue
		}
		switch value[i] {
		case '\\':
			if inQuote {
				escaped = true
			}
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				parts = append(parts, value[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, value[start:])
}
