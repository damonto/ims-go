package sip

import (
	"io"
	"strconv"
	"strings"
)

func (hs Headers) MarshalText() ([]byte, error) {
	return hs.AppendText(nil)
}

func (hs Headers) AppendText(dst []byte) ([]byte, error) {
	if err := hs.validate(); err != nil {
		return nil, err
	}
	for _, header := range hs {
		dst = append(dst, header.Name...)
		dst = append(dst, ':', ' ')
		dst = append(dst, header.Value...)
		dst = append(dst, '\r', '\n')
	}
	return dst, nil
}

func (hs *Headers) UnmarshalText(text []byte) error {
	parsed, err := parseHeaderBlock(text)
	if err != nil {
		return err
	}
	*hs = parsed
	return nil
}

func (hs Headers) WriteTo(w io.Writer) (int64, error) {
	if err := hs.validate(); err != nil {
		return 0, err
	}
	counter := writeCounter{w: w}
	for _, header := range hs {
		if err := counter.writeHeader(header); err != nil {
			return counter.n, err
		}
	}
	return counter.n, nil
}

func (m Message) MarshalBinary() ([]byte, error) {
	return m.AppendBinary(nil)
}

func (m Message) AppendBinary(dst []byte) ([]byte, error) {
	if err := validateStartLine(m.StartLine); err != nil {
		return nil, err
	}
	headers := m.serializedHeaders()
	if err := headers.validate(); err != nil {
		return nil, err
	}
	dst = append(dst, m.StartLine...)
	dst = append(dst, '\r', '\n')
	dst, err := headers.AppendText(dst)
	if err != nil {
		return nil, err
	}
	dst = append(dst, '\r', '\n')
	dst = append(dst, m.Body...)
	return dst, nil
}

func (m *Message) UnmarshalBinary(data []byte) error {
	return m.parseBytes(data)
}

func (m Message) WriteTo(w io.Writer) (int64, error) {
	if err := validateStartLine(m.StartLine); err != nil {
		return 0, err
	}
	headers := m.serializedHeaders()
	if err := headers.validate(); err != nil {
		return 0, err
	}
	counter := writeCounter{w: w}
	if err := counter.writeString(m.StartLine); err != nil {
		return counter.n, err
	}
	if err := counter.writeString("\r\n"); err != nil {
		return counter.n, err
	}
	if _, err := headers.WriteTo(&counter); err != nil {
		return counter.n, err
	}
	if err := counter.writeString("\r\n"); err != nil {
		return counter.n, err
	}
	if err := counter.writeBytes(m.Body); err != nil {
		return counter.n, err
	}
	return counter.n, nil
}

func (m Message) serializedHeaders() Headers {
	headers := make(Headers, 0, len(m.Headers)+1)
	found := false
	for _, header := range m.Headers {
		if strings.EqualFold(expandedHeaderName(header.Name), "Content-Length") {
			if found {
				continue
			}
			header.Value = strconv.Itoa(len(m.Body))
			found = true
		}
		headers = append(headers, header)
	}
	if found {
		return headers
	}
	return append(headers, Header{Name: "Content-Length", Value: strconv.Itoa(len(m.Body))})
}

type writeCounter struct {
	w io.Writer
	n int64
}

func (w *writeCounter) Write(data []byte) (int, error) {
	written, err := w.w.Write(data)
	w.n += int64(written)
	return written, err
}

func (w *writeCounter) writeString(value string) error {
	written, err := io.WriteString(w.w, value)
	w.n += int64(written)
	return err
}

func (w *writeCounter) writeBytes(value []byte) error {
	written, err := w.w.Write(value)
	w.n += int64(written)
	return err
}

func (w *writeCounter) writeHeader(header Header) error {
	if err := w.writeString(header.Name); err != nil {
		return err
	}
	if err := w.writeString(": "); err != nil {
		return err
	}
	if err := w.writeString(header.Value); err != nil {
		return err
	}
	return w.writeString("\r\n")
}
