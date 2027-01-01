// Package sip parses and serializes SIP messages and headers.
package sip

import (
	"encoding"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"strconv"
	"strings"
)

type Message struct {
	StartLine string
	Headers   Headers
	Body      []byte
}

// Method identifies a SIP request method, including extension methods.
type Method string

const (
	MethodACK       Method = "ACK"
	MethodBYE       Method = "BYE"
	MethodCancel    Method = "CANCEL"
	MethodInfo      Method = "INFO"
	MethodInvite    Method = "INVITE"
	MethodMessage   Method = "MESSAGE"
	MethodNotify    Method = "NOTIFY"
	MethodOptions   Method = "OPTIONS"
	MethodPRACK     Method = "PRACK"
	MethodPublish   Method = "PUBLISH"
	MethodRegister  Method = "REGISTER"
	MethodSubscribe Method = "SUBSCRIBE"
	MethodUpdate    Method = "UPDATE"
)

// NewRequest builds a request with this method on the start line.
func (method Method) NewRequest(uri string) Message {
	return NewRequest(string(method), uri)
}

// Canonical returns the uppercase spelling used for case-insensitive dispatch.
func (method Method) Canonical() Method {
	return Method(strings.ToUpper(string(method)))
}

var (
	_ encoding.TextMarshaler   = Headers{}
	_ encoding.TextUnmarshaler = (*Headers)(nil)
	_ encoding.TextAppender    = Headers{}
	_ io.WriterTo              = Headers{}

	_ encoding.BinaryAppender    = Message{}
	_ encoding.BinaryMarshaler   = Message{}
	_ encoding.BinaryUnmarshaler = (*Message)(nil)
	_ io.WriterTo                = Message{}
)

func NewRequest(method, uri string) Message {
	return Message{StartLine: fmt.Sprintf("%s %s SIP/2.0", method, uri)}
}

func NewResponse(code int, reason string) Message {
	return Message{StartLine: fmt.Sprintf("SIP/2.0 %d %s", code, reason)}
}

func (m Message) Method() string {
	method, _, _ := strings.Cut(m.StartLine, " ")
	return method
}

// RequestMethod returns the uppercase request method for dispatch or an empty value for a response.
func (m Message) RequestMethod() Method {
	method := m.Method()
	if strings.EqualFold(method, "SIP/2.0") {
		return ""
	}
	return Method(method).Canonical()
}

// CSeqMethod returns the uppercase method from the CSeq header.
func (m Message) CSeqMethod() Method {
	return Method(CSeqMethod(m.Header("CSeq"))).Canonical()
}

// SetRequestCSeq sets a request's CSeq using the method spelling on its start line.
func (m *Message) SetRequestCSeq(number int64) {
	m.Headers.Set("CSeq", strconv.FormatInt(number, 10)+" "+m.Method())
}

func (m Message) IsRequest() bool {
	return !strings.EqualFold(m.Method(), "SIP/2.0")
}

func (m Message) StatusCode() int {
	if m.IsRequest() {
		return 0
	}
	parts := strings.SplitN(m.StartLine, " ", 3)
	if len(parts) < 2 {
		return 0
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0
	}
	return code
}

func (m Message) ReasonPhrase() string {
	if m.IsRequest() {
		return ""
	}
	parts := strings.SplitN(m.StartLine, " ", 3)
	if len(parts) < 3 {
		return ""
	}
	return strings.TrimSpace(parts[2])
}

func (m Message) Header(name string) string {
	return m.Headers.Get(name)
}

func (m Message) HeadersByName(name string) []string {
	return m.Headers.Values(name)
}

// HeaderHasToken reports whether any occurrence of a comma-separated header
// contains want. SIP permits list-valued fields to be split across lines.
func (m Message) HeaderHasToken(name, want string) bool {
	for _, value := range m.Headers.Values(name) {
		if TokenListContains(value, want) {
			return true
		}
	}
	return false
}

// HeaderList returns all comma-separated values for a list-valued field in
// wire order, including values spread across repeated header lines.
func (m Message) HeaderList(name string) []string {
	headers := m.Headers.Values(name)
	values := make([]string, 0, len(headers))
	for _, value := range headers {
		values = append(values, SplitHeaderList(value)...)
	}
	return values
}

// Validate checks the core fields required before a SIP message enters
// transaction processing. Parsing and validation stay separate so callers can
// still inspect a syntactically readable malformed message.
func (m Message) Validate() error {
	if err := validateStartLine(m.StartLine); err != nil {
		return err
	}
	required := []string{"Via", "From", "To", "Call-ID", "CSeq"}
	request := m.IsRequest()
	if request {
		required = append(required, "Max-Forwards")
	}
	for _, name := range required {
		values := m.Headers.Values(name)
		if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
			return fmt.Errorf("validating SIP message: missing %s header", name)
		}
		if name != "Via" && len(values) != 1 {
			return fmt.Errorf("validating SIP message: multiple %s headers", name)
		}
	}
	seq, err := ParseCSeq(m.Header("CSeq"))
	if err != nil {
		return err
	}
	if seq.Number >= 1<<31 {
		return fmt.Errorf("validating SIP CSeq %d: sequence number must be less than 2^31", seq.Number)
	}
	if request {
		if _, err := strconv.ParseUint(strings.TrimSpace(m.Header("Max-Forwards")), 10, 32); err != nil {
			return fmt.Errorf("validating SIP Max-Forwards %q: %w", m.Header("Max-Forwards"), err)
		}
		if seq.Method.Canonical() != m.RequestMethod() {
			return fmt.Errorf("validating SIP message: CSeq method %q does not match %q", seq.Method, m.Method())
		}
	}
	return nil
}

func PendingKey(msg Message) string {
	if branch := TopViaBranch(msg.Header("Via")); branch != "" {
		if method := CSeqMethod(msg.Header("CSeq")); method != "" {
			return branch + "|" + method
		}
	}
	return msg.Header("Call-ID") + "|" + msg.Header("CSeq")
}

func ResponseHeaders(req Message, code int) Headers {
	to := req.Header("To")
	if code != 100 && to != "" {
		to = WithTag(to, "", ResponseTag(req))
	}
	vias := req.HeadersByName("Via")
	headers := make(Headers, 0, len(vias)+4)
	for _, via := range vias {
		headers = append(headers, Header{Name: "Via", Value: via})
	}
	headers = append(headers,
		Header{Name: "From", Value: req.Header("From")},
		Header{Name: "To", Value: to},
		Header{Name: "Call-ID", Value: req.Header("Call-ID")},
		Header{Name: "CSeq", Value: req.Header("CSeq")},
	)
	return headers
}

// DialogResponseHeaders builds the common headers for a response that
// establishes or confirms a dialog. It preserves the request's Record-Route
// values and their order as required by RFC 3261 section 12.1.1.
// The caller supplies the Contact header.
func DialogResponseHeaders(req Message, code int) Headers {
	headers := ResponseHeaders(req, code)
	for _, route := range req.HeadersByName("Record-Route") {
		headers.Add("Record-Route", route)
	}
	return headers
}

func ResponseTag(req Message) string {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(req.Method()))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(req.Header("Via")))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(req.Header("Call-ID")))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(req.Header("CSeq")))
	return fmt.Sprintf("%016x", hash.Sum64())
}

func RequestURI(msg Message) string {
	parts := strings.SplitN(msg.StartLine, " ", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func SetRequestURI(msg *Message, uri string) {
	parts := strings.SplitN(msg.StartLine, " ", 3)
	if len(parts) != 3 {
		return
	}
	parts[1] = uri
	msg.StartLine = strings.Join(parts, " ")
}

// CSeq pairs a sequence number with the case-sensitive method from the wire.
type CSeq struct {
	Number uint32
	Method Method
}

// ParseCSeq parses the header field syntax in RFC 3261 section 20.16.
// Message.Validate also applies the sequence limit in section 8.1.1.5.
func ParseCSeq(value string) (CSeq, error) {
	fields := strings.Fields(value)
	if len(fields) != 2 {
		return CSeq{}, fmt.Errorf("parsing SIP CSeq %q: expected number and method", value)
	}
	number, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return CSeq{}, fmt.Errorf("parsing SIP CSeq %q: %w", value, err)
	}
	if !isSIPToken(fields[1]) {
		return CSeq{}, fmt.Errorf("parsing SIP CSeq: invalid method %q", fields[1])
	}
	return CSeq{Number: uint32(number), Method: Method(fields[1])}, nil
}

// AppendText appends the sequence number and the original method spelling.
func (seq CSeq) AppendText(dst []byte) ([]byte, error) {
	if !isSIPToken(string(seq.Method)) {
		return nil, fmt.Errorf("encoding SIP CSeq: invalid method %q", seq.Method)
	}
	dst = strconv.AppendUint(dst, uint64(seq.Number), 10)
	dst = append(dst, ' ')
	return append(dst, seq.Method...), nil
}

func CSeqNumber(value string) int64 {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func CSeqMethod(value string) string {
	fields := strings.Fields(value)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

func validateStartLine(line string) error {
	if strings.ContainsAny(line, "\r\n") {
		return errors.New("parsing SIP message: invalid start line")
	}
	if strings.HasPrefix(strings.ToUpper(line), "SIP/2.0 ") {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			return fmt.Errorf("parsing SIP status line %q: invalid status line", line)
		}
		if len(parts[1]) != 3 {
			return fmt.Errorf("parsing SIP status code %q: expected three digits", parts[1])
		}
		if _, err := strconv.Atoi(parts[1]); err != nil {
			return fmt.Errorf("parsing SIP status code %q: %w", parts[1], err)
		}
		return nil
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !isSIPToken(parts[0]) || parts[1] == "" || strings.ContainsAny(parts[1], "\x00\r\n\t") || !strings.EqualFold(parts[2], "SIP/2.0") {
		return fmt.Errorf("parsing SIP request line %q: invalid request line", line)
	}
	return nil
}

func validateCRLFBlock(data []byte) error {
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '\r':
			if i+1 >= len(data) || data[i+1] != '\n' {
				return errors.New("parsing SIP headers: CR is not followed by LF")
			}
			i++
		case '\n':
			return errors.New("parsing SIP headers: LF is not preceded by CR")
		}
	}
	return nil
}
