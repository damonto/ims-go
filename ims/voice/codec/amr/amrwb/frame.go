package amrwb

import (
	"io"

	amrpayload "github.com/damonto/ims-go/ims/voice/codec/amr/payload"
)

var frameSpec = amrpayload.Spec[Mode]{Codec: "AMR-WB", FrameBytes: FrameBytes}

// Frame is one AMR-WB access unit without an RTP CMR byte.
type Frame amrpayload.Frame[Mode]

// FrameHeader is one AMR-WB ToC byte for a single-frame binary payload.
type FrameHeader amrpayload.Header[Mode]

// AppendBinary appends the AMR-WB ToC byte for h.
func (h FrameHeader) AppendBinary(dst []byte) ([]byte, error) {
	return frameSpec.AppendHeader(dst, amrpayload.Header[Mode](h))
}

// MarshalBinary returns the AMR-WB ToC byte for h.
func (h FrameHeader) MarshalBinary() ([]byte, error) {
	return h.AppendBinary(nil)
}

// WriteTo writes one AMR-WB ToC byte to w.
func (h FrameHeader) WriteTo(w io.Writer) (int64, error) {
	return frameSpec.WriteHeader(w, amrpayload.Header[Mode](h))
}

// UnmarshalBinary decodes one AMR-WB ToC byte into h.
func (h *FrameHeader) UnmarshalBinary(data []byte) error {
	header, err := frameSpec.DecodeHeader(data)
	if err != nil {
		return err
	}
	*h = FrameHeader(header)
	return nil
}

// ReadFrameHeader reads one AMR-WB ToC byte and reports the bytes consumed.
func ReadFrameHeader(r io.Reader) (FrameHeader, int64, error) {
	header, n, err := frameSpec.ReadHeader(r)
	return FrameHeader(header), n, err
}

// AppendBinary appends the AMR-WB ToC byte and speech bytes for f.
func (f Frame) AppendBinary(dst []byte) ([]byte, error) {
	return frameSpec.AppendFrame(dst, amrpayload.Frame[Mode](f))
}

// MarshalBinary returns the AMR-WB ToC byte and speech bytes for f.
func (f Frame) MarshalBinary() ([]byte, error) {
	return f.AppendBinary(nil)
}

// UnmarshalBinary decodes one AMR-WB frame encoded as ToC byte plus speech bytes.
func (f *Frame) UnmarshalBinary(data []byte) error {
	frame, err := frameSpec.DecodeFrame(f.Data, data)
	if err != nil {
		return err
	}
	*f = Frame(frame)
	return nil
}

// WriteTo writes one AMR-WB binary frame to w.
func (f Frame) WriteTo(w io.Writer) (int64, error) {
	return frameSpec.WriteFrame(w, amrpayload.Frame[Mode](f))
}

// ReadFrame reads one AMR-WB binary frame and reports the bytes consumed.
// It reuses dst when possible. A short speech read can overwrite part of dst.
func ReadFrame(r io.Reader, dst []byte) (Frame, int64, error) {
	frame, n, err := frameSpec.ReadFrame(r, dst)
	return Frame(frame), n, err
}
