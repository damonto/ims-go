// Package payload encodes and decodes AMR single-frame payloads.
package payload

import (
	"fmt"
	"io"
)

const (
	headerFollowFlag     = 0x80
	headerTypeShift      = 3
	headerTypeMask       = 0x0f
	headerQualityFlag    = 0x04
	headerPaddingBitMask = 0x03
)

// Spec describes the codec-specific parts of one AMR single-frame payload.
// FrameBytes returns the speech byte count or an error for an unsupported mode.
type Spec[M ~int] struct {
	Codec      string
	FrameBytes func(mode M) (int, error)
}

// Header is one AMR ToC byte without the follow bit.
type Header[M ~int] struct {
	Mode    M
	Quality bool
}

// Frame is one AMR access unit without an RTP CMR byte.
type Frame[M ~int] struct {
	Mode    M
	Quality bool
	Data    []byte
}

// AppendHeader appends one AMR ToC byte to dst.
func (s Spec[M]) AppendHeader(dst []byte, h Header[M]) ([]byte, error) {
	if _, err := s.frameBytes(h.Mode); err != nil {
		return nil, err
	}
	return append(dst, h.octet()), nil
}

func (h Header[M]) octet() byte {
	header := byte(h.Mode) << headerTypeShift
	if h.Quality {
		header |= headerQualityFlag
	}
	return header
}

// WriteHeader writes one AMR ToC byte to w.
func (s Spec[M]) WriteHeader(w io.Writer, h Header[M]) (int64, error) {
	if _, err := s.frameBytes(h.Mode); err != nil {
		return 0, err
	}
	return writeBytes(w, []byte{h.octet()})
}

// DecodeHeader decodes one AMR ToC byte.
func (s Spec[M]) DecodeHeader(data []byte) (Header[M], error) {
	h, err := s.parseHeader(data)
	if err != nil {
		return Header[M]{}, err
	}
	if _, err := s.frameBytes(h.Mode); err != nil {
		return Header[M]{}, err
	}
	return h, nil
}

func (s Spec[M]) parseHeader(data []byte) (Header[M], error) {
	if len(data) != 1 {
		return Header[M]{}, fmt.Errorf("unmarshaling %s frame header: byte count %d, want 1", s.codec(), len(data))
	}
	header := data[0]
	if header&headerFollowFlag != 0 {
		return Header[M]{}, fmt.Errorf("unmarshaling %s frame header: follow bit is set", s.codec())
	}
	if header&headerPaddingBitMask != 0 {
		return Header[M]{}, fmt.Errorf("unmarshaling %s frame header: padding bits are set", s.codec())
	}
	return Header[M]{
		Mode:    M((header >> headerTypeShift) & headerTypeMask),
		Quality: header&headerQualityFlag != 0,
	}, nil
}

// ReadHeader reads one AMR ToC byte and reports the number of bytes consumed.
func (s Spec[M]) ReadHeader(r io.Reader) (Header[M], int64, error) {
	h, n, err := s.readHeader(r)
	if err != nil {
		return Header[M]{}, n, err
	}
	if _, err := s.frameBytes(h.Mode); err != nil {
		return Header[M]{}, n, err
	}
	return h, n, nil
}

func (s Spec[M]) readHeader(r io.Reader) (Header[M], int64, error) {
	var data [1]byte
	n, err := io.ReadFull(r, data[:])
	if err != nil {
		return Header[M]{}, int64(n), fmt.Errorf("reading %s frame header: %w", s.codec(), err)
	}
	h, err := s.parseHeader(data[:])
	return h, int64(n), err
}

// AppendFrame appends the AMR ToC byte and speech bytes for f.
func (s Spec[M]) AppendFrame(dst []byte, f Frame[M]) ([]byte, error) {
	if err := s.checkFrameSize(f.Mode, len(f.Data)); err != nil {
		return nil, err
	}
	header := Header[M]{Mode: f.Mode, Quality: f.Quality}
	dst = append(dst, header.octet())
	return append(dst, f.Data...), nil
}

// WriteFrame writes one AMR binary frame to w.
func (s Spec[M]) WriteFrame(w io.Writer, f Frame[M]) (int64, error) {
	if err := s.checkFrameSize(f.Mode, len(f.Data)); err != nil {
		return 0, err
	}
	header := Header[M]{Mode: f.Mode, Quality: f.Quality}
	n, err := writeBytes(w, []byte{header.octet()})
	if err != nil || len(f.Data) == 0 {
		return n, err
	}
	written, err := writeBytes(w, f.Data)
	return n + written, err
}

// DecodeFrame decodes a ToC byte followed by speech, reusing dst for frame data.
func (s Spec[M]) DecodeFrame(dst, data []byte) (Frame[M], error) {
	if len(data) == 0 {
		return Frame[M]{}, fmt.Errorf("unmarshaling %s frame: frame is empty", s.codec())
	}
	h, err := s.parseHeader(data[:1])
	if err != nil {
		return Frame[M]{}, err
	}
	if err := s.checkFrameSize(h.Mode, len(data)-1); err != nil {
		return Frame[M]{}, err
	}
	return Frame[M]{Mode: h.Mode, Quality: h.Quality, Data: append(dst[:0], data[1:]...)}, nil
}

// ReadFrame reads one binary frame and reports the bytes consumed. It reuses dst
// for speech data when possible. A short speech read can overwrite part of dst.
func (s Spec[M]) ReadFrame(r io.Reader, dst []byte) (Frame[M], int64, error) {
	h, n, err := s.readHeader(r)
	if err != nil {
		return Frame[M]{}, n, err
	}
	size, err := s.frameBytes(h.Mode)
	if err != nil {
		return Frame[M]{}, n, err
	}
	if cap(dst) < size {
		dst = make([]byte, size)
	} else {
		dst = dst[:size]
	}
	read, err := io.ReadFull(r, dst)
	n += int64(read)
	if err != nil {
		return Frame[M]{}, n, fmt.Errorf("reading %s frame speech: %w", s.codec(), err)
	}
	return Frame[M]{Mode: h.Mode, Quality: h.Quality, Data: dst}, n, nil
}

func (s Spec[M]) checkFrameSize(mode M, size int) error {
	want, err := s.frameBytes(mode)
	if err != nil {
		return err
	}
	if size != want {
		return fmt.Errorf("%s frame: speech byte count %d, want %d", s.codec(), size, want)
	}
	return nil
}

func (s Spec[M]) frameBytes(mode M) (int, error) {
	if mode < 0 || mode > headerTypeMask {
		return 0, fmt.Errorf("%s frame header: invalid mode %d", s.codec(), mode)
	}
	if s.FrameBytes == nil {
		return 0, fmt.Errorf("%s frame byte table is missing", s.codec())
	}
	size, err := s.FrameBytes(mode)
	if err != nil {
		return 0, err
	}
	if size < 0 {
		return 0, fmt.Errorf("%s frame mode %d: invalid speech byte count %d", s.codec(), mode, size)
	}
	return size, nil
}

func (s Spec[M]) codec() string {
	if s.Codec == "" {
		return "AMR"
	}
	return s.Codec
}

func writeBytes(w io.Writer, data []byte) (int64, error) {
	n, err := w.Write(data)
	if n != len(data) && err == nil {
		err = io.ErrShortWrite
	}
	return int64(n), err
}
