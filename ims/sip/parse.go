package sip

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func ParseMessage(data []byte) (Message, error) {
	var msg Message
	if err := msg.UnmarshalBinary(data); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// ParseMessagePartial preserves a syntactically valid start-line and header
// section when body framing fails. It is intended for protocol error responses;
// callers must not dispatch a message returned with a non-nil error.
func ParseMessagePartial(data []byte) (Message, error) {
	var msg Message
	err := msg.parseBytes(data)
	return msg, err
}

// ReadMessage reads exactly one Content-Length-framed SIP message from r.
func (m *Message) ReadMessage(r io.Reader) (int64, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		// A temporary buffered reader must not read into the next SIP message.
		// Limiting each underlying read keeps unread bytes with the caller.
		br = bufio.NewReader(&singleByteReader{r: r})
	}
	startLine, headers, n, err := readHeaderSection(br)
	if err != nil {
		return n, err
	}
	body, bodyN, err := readBody(br, headers)
	n += bodyN
	if err != nil {
		return n, err
	}
	m.StartLine = startLine
	m.Headers = headers
	m.Body = body
	return n, nil
}

func (m *Message) parseBytes(data []byte) error {
	data = trimLeadingCRLF(data)
	headerBlock, body, err := splitMessageSections(data)
	if err != nil {
		return err
	}
	startLine, headers, err := parseMessageHeaderBlock(headerBlock)
	if err != nil {
		return err
	}
	if err := validateStartLine(startLine); err != nil {
		return err
	}
	m.StartLine = startLine
	m.Headers = headers
	body, err = bodyFromContentLength(body, headers)
	if err != nil {
		return err
	}
	m.Body = append([]byte(nil), body...)
	return nil
}

func splitMessageSections(data []byte) ([]byte, []byte, error) {
	parts := bytes.SplitN(data, []byte("\r\n\r\n"), 2)
	if len(parts) != 2 {
		return nil, nil, errors.New("parsing SIP message: missing header separator")
	}
	return parts[0], parts[1], nil
}

func parseHeaderBlock(data []byte) (Headers, error) {
	if err := validateCRLFBlock(data); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1024), max(64*1024, len(data)+1))
	headers := make(Headers, 0, 8)
	for scanner.Scan() {
		var err error
		headers, err = appendParsedHeader(headers, scanner.Text())
		if err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parsing SIP headers: %w", err)
	}
	return headers, nil
}

func parseMessageHeaderBlock(data []byte) (string, Headers, error) {
	if err := validateCRLFBlock(data); err != nil {
		return "", nil, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1024), max(64*1024, len(data)+1))
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", nil, fmt.Errorf("parsing SIP message: %w", err)
		}
		return "", nil, errors.New("parsing SIP message: missing start line")
	}
	startLine := scanner.Text()
	headers := make(Headers, 0, 8)
	for scanner.Scan() {
		var err error
		headers, err = appendParsedHeader(headers, scanner.Text())
		if err != nil {
			return "", nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return "", nil, fmt.Errorf("parsing SIP headers: %w", err)
	}
	return startLine, headers, nil
}

func appendParsedHeader(headers Headers, line string) (Headers, error) {
	if line == "" {
		return headers, nil
	}
	if line[0] == ' ' || line[0] == '\t' {
		if len(headers) == 0 {
			return nil, fmt.Errorf("parsing SIP header %q: missing previous header", line)
		}
		headers[len(headers)-1].Value += " " + strings.TrimSpace(line)
		return headers, nil
	}
	rawName, rawValue, found := strings.Cut(line, ":")
	// RFC 3261 HCOLON permits SP and HTAB immediately before the colon.
	name := strings.TrimRight(rawName, " \t")
	if !found || !isSIPToken(name) {
		return nil, fmt.Errorf("parsing SIP header %q: invalid header", line)
	}
	value := strings.TrimSpace(rawValue)
	return append(headers, Header{Name: expandedHeaderName(name), Value: value}), nil
}

func expandedHeaderName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "a":
		return "Accept-Contact"
	case "b":
		return "Referred-By"
	case "c":
		return "Content-Type"
	case "d":
		return "Request-Disposition"
	case "e":
		return "Content-Encoding"
	case "f":
		return "From"
	case "i":
		return "Call-ID"
	case "j":
		return "Reject-Contact"
	case "k":
		return "Supported"
	case "l":
		return "Content-Length"
	case "m":
		return "Contact"
	case "o":
		return "Event"
	case "r":
		return "Refer-To"
	case "s":
		return "Subject"
	case "t":
		return "To"
	case "u":
		return "Allow-Events"
	case "v":
		return "Via"
	case "x":
		return "Session-Expires"
	default:
		return name
	}
}

func readHeaderSection(br *bufio.Reader) (string, Headers, int64, error) {
	var total int64
	var startLine string
	for startLine == "" {
		line, n, err := readLine(br)
		total += n
		if err != nil {
			if err == io.EOF {
				return "", nil, total, errors.New("parsing SIP message: missing start line")
			}
			return "", nil, total, fmt.Errorf("parsing SIP message: %w", err)
		}
		startLine = line
	}
	if err := validateStartLine(startLine); err != nil {
		return "", nil, total, err
	}
	headers := make(Headers, 0, 8)
	for {
		line, lineN, err := readLine(br)
		total += lineN
		if err != nil {
			return "", nil, total, fmt.Errorf("parsing SIP headers: %w", err)
		}
		if line == "" {
			return startLine, headers, total, nil
		}
		headers, err = appendParsedHeader(headers, line)
		if err != nil {
			return "", nil, total, err
		}
	}
}

func readLine(br *bufio.Reader) (string, int64, error) {
	line, err := br.ReadString('\n')
	consumed := int64(len(line))
	if err != nil {
		return "", consumed, err
	}
	if !strings.HasSuffix(line, "\r\n") {
		return "", consumed, errors.New("line is not terminated by CRLF")
	}
	return strings.TrimSuffix(line, "\r\n"), consumed, nil
}

func readBody(br *bufio.Reader, headers Headers) ([]byte, int64, error) {
	length, ok, err := contentLength(headers)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		return nil, 0, errors.New("parsing SIP stream: missing Content-Length")
	}
	body := make([]byte, length)
	n, err := io.ReadFull(br, body)
	if err != nil {
		return nil, int64(n), err
	}
	return body, int64(n), nil
}

func bodyFromContentLength(body []byte, headers Headers) ([]byte, error) {
	length, ok, err := contentLength(headers)
	if err != nil {
		return nil, err
	}
	if !ok {
		return body, nil
	}
	if length > len(body) {
		return nil, fmt.Errorf("parsing SIP body: Content-Length %d exceeds available body %d", length, len(body))
	}
	return body[:length], nil
}

func contentLength(headers Headers) (int, bool, error) {
	values := headers.Values("Content-Length")
	if len(values) == 0 {
		return 0, false, nil
	}
	if len(values) > 1 {
		return 0, true, errors.New("parsing SIP headers: multiple Content-Length fields")
	}
	lengthValue := strings.TrimSpace(values[0])
	if lengthValue == "" {
		return 0, true, errors.New("parsing Content-Length: empty value")
	}
	length, err := strconv.Atoi(lengthValue)
	if err != nil {
		return 0, true, fmt.Errorf("parsing Content-Length %q: %w", lengthValue, err)
	}
	if length < 0 {
		return 0, true, fmt.Errorf("parsing Content-Length %q: negative value", lengthValue)
	}
	return length, true, nil
}

type singleByteReader struct {
	r io.Reader
}

func (r *singleByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.r.Read(p)
}

func trimLeadingCRLF(data []byte) []byte {
	for bytes.HasPrefix(data, []byte("\r\n")) {
		data = data[2:]
	}
	return data
}
