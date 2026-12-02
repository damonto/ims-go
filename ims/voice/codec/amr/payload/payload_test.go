package payload

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
)

var testSpec = Spec[int]{
	Codec: "AMR-Test",
	FrameBytes: func(mode int) (int, error) {
		if mode == 15 {
			return 0, nil
		}
		if mode != 0 {
			return 0, fmt.Errorf("invalid mode %d", mode)
		}
		return 2, nil
	},
}

func TestHeaderBinaryRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   Header[int]
		want []byte
	}{
		{name: "speech", in: Header[int]{Mode: 0, Quality: true}, want: []byte{0x04}},
		{name: "no data", in: Header[int]{Mode: 15}, want: []byte{0x78}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := testSpec.AppendHeader(nil, tt.in)
			if err != nil {
				t.Fatalf("MarshalHeader() error = %v", err)
			}
			if !bytes.Equal(data, tt.want) {
				t.Fatalf("MarshalHeader() = %x, want %x", data, tt.want)
			}
			got, err := testSpec.DecodeHeader(data)
			if err != nil {
				t.Fatalf("DecodeHeader() error = %v", err)
			}
			if got != tt.in {
				t.Fatalf("DecodeHeader() = %+v, want %+v", got, tt.in)
			}
		})
	}
}

func TestFrameBinaryRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   Frame[int]
		want []byte
	}{
		{name: "speech", in: Frame[int]{Mode: 0, Quality: true, Data: []byte{0xaa, 0xbb}}, want: []byte{0x04, 0xaa, 0xbb}},
		{name: "empty", in: Frame[int]{Mode: 15}, want: []byte{0x78}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := testSpec.AppendFrame(nil, tt.in)
			if err != nil {
				t.Fatalf("MarshalFrame() error = %v", err)
			}
			if !bytes.Equal(data, tt.want) {
				t.Fatalf("MarshalFrame() = %x, want %x", data, tt.want)
			}
			got, err := testSpec.DecodeFrame(nil, data)
			if err != nil {
				t.Fatalf("DecodeFrame() error = %v", err)
			}
			if got.Mode != tt.in.Mode || got.Quality != tt.in.Quality || !bytes.Equal(got.Data, tt.in.Data) {
				t.Fatalf("DecodeFrame() = %+v/%x, want %+v/%x", got, got.Data, tt.in, tt.in.Data)
			}
		})
	}
}

func TestFrameReadFromWriteTo(t *testing.T) {
	var buf bytes.Buffer
	frame := Frame[int]{Mode: 0, Quality: true, Data: []byte{0x10, 0x20}}
	written, err := testSpec.WriteFrame(&buf, frame)
	if err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	if written != 3 {
		t.Fatalf("WriteFrame() bytes = %d, want 3", written)
	}
	dst := make([]byte, len(frame.Data))
	got, read, err := testSpec.ReadFrame(&buf, dst)
	if err != nil {
		t.Fatalf("ReadFrame() error = %v", err)
	}
	if read != written {
		t.Fatalf("ReadFrame() bytes = %d, want %d", read, written)
	}
	if got.Mode != frame.Mode || got.Quality != frame.Quality || !bytes.Equal(got.Data, frame.Data) {
		t.Fatalf("ReadFrame() = %+v/%x, want %+v/%x", got, got.Data, frame, frame.Data)
	}
	if &got.Data[0] != &dst[0] {
		t.Fatal("ReadFrame() did not reuse destination buffer")
	}
}

func TestReadFrameShortSpeech(t *testing.T) {
	data := []byte{headerQualityFlag, 0xaa}
	dst := []byte{0, 0xff}
	frame, n, err := testSpec.ReadFrame(bytes.NewReader(data), dst)
	if n != int64(len(data)) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadFrame() = %d, %v, want %d, io.ErrUnexpectedEOF", n, err, len(data))
	}
	if frame.Data != nil || !bytes.Equal(dst, []byte{0xaa, 0xff}) {
		t.Fatalf("ReadFrame() left frame data %x and buffer %x, want empty frame and buffer aaff", frame.Data, dst)
	}
}

func TestFrameBinaryRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "marshal invalid mode",
			run: func() error {
				_, err := testSpec.AppendFrame(nil, Frame[int]{Mode: 1, Quality: true, Data: []byte{0xaa, 0xbb}})
				return err
			},
		},
		{
			name: "marshal bad payload length",
			run: func() error {
				_, err := testSpec.AppendFrame(nil, Frame[int]{Mode: 0, Quality: true, Data: []byte{0xaa}})
				return err
			},
		},
		{
			name: "unmarshal empty",
			run: func() error {
				_, err := testSpec.DecodeFrame(nil, nil)
				return err
			},
		},
		{
			name: "unmarshal follow bit",
			run: func() error {
				_, err := testSpec.DecodeFrame(nil, []byte{headerFollowFlag})
				return err
			},
		},
		{
			name: "unmarshal padding bits",
			run: func() error {
				_, err := testSpec.DecodeFrame(nil, []byte{0x01})
				return err
			},
		},
		{
			name: "unmarshal bad payload length",
			run: func() error {
				_, err := testSpec.DecodeFrame(nil, []byte{0x04, 0xaa})
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.run(); err == nil {
				t.Fatal("error = nil")
			}
		})
	}
}
