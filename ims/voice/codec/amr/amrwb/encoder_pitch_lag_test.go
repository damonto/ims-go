package amrwb

import "testing"

func TestEncodePitchLag8BitFirstSubframeRoundTrip(t *testing.T) {
	encoded := encodePitchLag(pitchLag{samples: 60, fraction: 2}, nBits660, 0, pitchLagState{})
	decoded := decodePitchLag(encoded.index, nBits660, 0, pitchLagState{})

	if decoded.lag.samples != 60 || decoded.lag.fraction != 2 {
		t.Fatalf("decoded lag = %d/%d, want 60/2", decoded.lag.samples, decoded.lag.fraction)
	}
	if decoded.state != encoded.state {
		t.Fatalf("decoded state = %+v, encoded state %+v", decoded.state, encoded.state)
	}
}

func TestEncodePitchLag9BitFirstSubframeRoundTrip(t *testing.T) {
	tests := []struct {
		t0   int16
		frac int16
	}{
		{t0: 70, frac: 3},
		{t0: 140, frac: 2},
		{t0: 180, frac: 0},
	}
	for _, tt := range tests {
		encoded := encodePitchLag(pitchLag{samples: tt.t0, fraction: tt.frac}, nBits1265, 0, pitchLagState{})
		decoded := decodePitchLag(encoded.index, nBits1265, 0, pitchLagState{})
		if decoded.lag.samples != tt.t0 || decoded.lag.fraction != tt.frac {
			t.Fatalf("decoded lag = %d/%d, want %d/%d", decoded.lag.samples, decoded.lag.fraction, tt.t0, tt.frac)
		}
		if decoded.state != encoded.state {
			t.Fatalf("decoded state = %+v, encoded state %+v", decoded.state, encoded.state)
		}
	}
}

func TestEncodePitchLagDeltaRoundTrip(t *testing.T) {
	state := pitchLagState{t0Min: 52, t0Max: 67}

	encoded := encodePitchLag(pitchLag{samples: 57, fraction: 2}, nBits660, 1, state)
	decoded := decodePitchLag(encoded.index, nBits660, 1, state)
	if decoded.lag.samples != 57 || decoded.lag.fraction != 2 {
		t.Fatalf("8-bit delta decoded lag = %d/%d, want 57/2", decoded.lag.samples, decoded.lag.fraction)
	}
	if decoded.state != encoded.state {
		t.Fatalf("8-bit delta state = %+v, want %+v", decoded.state, encoded.state)
	}

	encoded = encodePitchLag(pitchLag{samples: 61, fraction: 3}, nBits1265, 1, state)
	decoded = decodePitchLag(encoded.index, nBits1265, 1, state)
	if decoded.lag.samples != 61 || decoded.lag.fraction != 3 {
		t.Fatalf("9-bit delta decoded lag = %d/%d, want 61/3", decoded.lag.samples, decoded.lag.fraction)
	}
	if decoded.state != encoded.state {
		t.Fatalf("9-bit delta state = %+v, want %+v", decoded.state, encoded.state)
	}
}
