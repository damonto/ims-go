package amrnb

import "testing"

func TestDecodeLag3FirstOrThirdSubframe(t *testing.T) {
	tests := []struct {
		index    int16
		wantT0   int16
		wantFrac int16
	}{
		{index: 0, wantT0: 19, wantFrac: 1},
		{index: 196, wantT0: 85, wantFrac: -1},
		{index: 197, wantT0: 85, wantFrac: 0},
		{index: 255, wantT0: 143, wantFrac: 0},
	}
	for _, tt := range tests {
		lag := decodeLag3(pitchLagInput{index: tt.index})
		if lag.samples != tt.wantT0 || lag.fraction != tt.wantFrac {
			t.Fatalf("decodeLag3(%d) = %d/%d, want %d/%d", tt.index, lag.samples, lag.fraction, tt.wantT0, tt.wantFrac)
		}
	}
}

func TestDecodeLag3RelativeNormal(t *testing.T) {
	lag := decodeLag3(pitchLagInput{index: 20, min: 20, max: 29, subframe: subframeSamples})
	if lag.samples != 26 || lag.fraction != 0 {
		t.Fatalf("decodeLag3(relative normal) = %d/%d, want 26/0", lag.samples, lag.fraction)
	}
}

func TestDecodeLag3RelativeFourBit(t *testing.T) {
	tests := []struct {
		name     string
		index    int16
		previous int16
		wantT0   int16
		wantFrac int16
	}{
		{name: "low index", index: 2, previous: 60, wantT0: 43, wantFrac: 0},
		{name: "middle index", index: 7, previous: 45, wantT0: 45, wantFrac: 1},
		{name: "high index", index: 12, previous: 60, wantT0: 47, wantFrac: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lag := decodeLag3(pitchLagInput{index: tt.index, min: 40, max: 50, subframe: subframeSamples, previous: tt.previous, fourBit: true})
			if lag.samples != tt.wantT0 || lag.fraction != tt.wantFrac {
				t.Fatalf("decodeLag3(4-bit) = %d/%d, want %d/%d", lag.samples, lag.fraction, tt.wantT0, tt.wantFrac)
			}
		})
	}
}

func TestDecodeLag6FirstOrThirdSubframe(t *testing.T) {
	tests := []struct {
		index    int16
		wantT0   int16
		wantFrac int16
	}{
		{index: 0, wantT0: 17, wantFrac: 3},
		{index: 200, wantT0: 51, wantFrac: -1},
		{index: 463, wantT0: 95, wantFrac: 0},
		{index: 511, wantT0: 143, wantFrac: 0},
	}
	for _, tt := range tests {
		lag := decodeLag6(pitchLagInput{index: tt.index, min: 18, max: pitchMax})
		if lag.samples != tt.wantT0 || lag.fraction != tt.wantFrac {
			t.Fatalf("decodeLag6(%d) = %d/%d, want %d/%d", tt.index, lag.samples, lag.fraction, tt.wantT0, tt.wantFrac)
		}
	}
}

func TestDecodeLag6RelativeSubframe(t *testing.T) {
	lag := decodeLag6(pitchLagInput{index: 20, min: 18, max: pitchMax, subframe: subframeSamples, previous: 40})
	if lag.samples != 38 || lag.fraction != -1 {
		t.Fatalf("decodeLag6(relative) = %d/%d, want 38/-1", lag.samples, lag.fraction)
	}

	lag = decodeLag6(pitchLagInput{index: 20, min: 18, max: pitchMax, subframe: subframeSamples, previous: 140})
	if lag.samples != 137 || lag.fraction != -1 {
		t.Fatalf("decodeLag6(relative clipped) = %d/%d, want 137/-1", lag.samples, lag.fraction)
	}
}
