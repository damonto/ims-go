package amrnb

import "testing"

func TestSpeechFrameAllocations(t *testing.T) {
	var pcm, decoded [FrameSamples]int16
	for i := range pcm {
		pcm[i] = int16((i%71)*59 - 2100)
	}
	var payload [(MaxSerialBits + 7) / 8]byte
	var encoders [2][Mode1220 + 1]*Encoder
	for i := range encoders {
		for mode := Mode475; mode <= Mode1220; mode++ {
			enc, err := NewEncoder(Config{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			encoders[i][mode] = enc
		}
	}
	decoders := [2]*Decoder{NewDecoder(), NewDecoder()}

	// Use fresh instances for the warm-up and measured calls to cover the
	// first frame as well as mode changes in a single decoder.
	run := 0
	allocs := testing.AllocsPerRun(1, func() {
		dec := decoders[run]
		if _, err := dec.DecodeLost(decoded[:0]); err != nil {
			t.Fatal(err)
		}
		for mode, enc := range encoders[run] {
			frame, err := enc.Encode(payload[:0], pcm[:])
			if err != nil {
				t.Fatalf("encode mode %d: %v", mode, err)
			}
			if _, err := dec.Decode(decoded[:0], frame); err != nil {
				t.Fatalf("decode mode %d: %v", mode, err)
			}
			if _, err := dec.DecodeLost(decoded[:0]); err != nil {
				t.Fatalf("conceal loss in mode %d: %v", mode, err)
			}
		}
		run++
	})
	if allocs != 0 {
		t.Fatalf("speech frame sequence allocated %g times, want 0", allocs)
	}
}

func TestDTXFrameAllocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		vad  VADOption
	}{
		{name: "VAD1", vad: VAD1},
		{name: "VAD2", vad: VAD2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encoders [2]*Encoder
			for i := range encoders {
				enc, err := NewEncoder(Config{Mode: Mode1220, DTX: true, VAD: tc.vad})
				if err != nil {
					t.Fatal(err)
				}
				encoders[i] = enc
			}
			decoders := [2]*Decoder{NewDecoder(), NewDecoder()}
			var silence, decoded [FrameSamples]int16
			var payload [(MaxSerialBits + 7) / 8]byte

			run := 0
			allocs := testing.AllocsPerRun(1, func() {
				enc, dec := encoders[run], decoders[run]
				run++
				// Exercise compact ETS loss while the decoder is in speech state.
				if _, err := dec.DecodeRX(decoded[:0], Mode475, nil, RXNoData); err != nil {
					t.Fatal(err)
				}
				sawSID, sawNoData := false, false
				for range 32 {
					frame, err := enc.Encode(payload[:0], silence[:])
					if err != nil {
						t.Fatal(err)
					}
					if _, err := dec.Decode(decoded[:0], frame); err != nil {
						t.Fatal(err)
					}
					sawSID = sawSID || frame.Mode == ModeDTX
					sawNoData = sawNoData || frame.Mode == ModeNoData
				}
				if !sawSID || !sawNoData {
					t.Fatal("silence did not produce both SID and NO_DATA frames")
				}
			})
			if allocs != 0 {
				t.Fatalf("DTX frame sequence allocated %g times, want 0", allocs)
			}
		})
	}
}
