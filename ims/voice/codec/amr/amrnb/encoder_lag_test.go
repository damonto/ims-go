package amrnb

import "testing"

func TestEncodeLag3FullSearchRoundTripFractional(t *testing.T) {
	index := encodeLag3(40, 1, 0, 0, 0, false, false)

	lag := decodeLag3(pitchLagInput{index: index})

	if index != 63 {
		t.Fatalf("index = %d, want 63", index)
	}
	if lag.samples != 40 || lag.fraction != 1 {
		t.Fatalf("decodeLag3(%d) = %d/%d, want 40/1", index, lag.samples, lag.fraction)
	}
}

func TestEncodeLag3FullSearchRoundTripInteger(t *testing.T) {
	index := encodeLag3(90, 0, 0, 0, 0, false, false)

	lag := decodeLag3(pitchLagInput{index: index})

	if index != 202 {
		t.Fatalf("index = %d, want 202", index)
	}
	if lag.samples != 90 || lag.fraction != 0 {
		t.Fatalf("decodeLag3(%d) = %d/%d, want 90/0", index, lag.samples, lag.fraction)
	}
}

func TestEncodeLag3DeltaFlag4Branches(t *testing.T) {
	tests := []struct {
		name string
		t0   int16
		frac int16
		want int16
	}{
		{name: "left_integer", t0: 38, frac: 0, want: 3},
		{name: "fractional_window", t0: 40, frac: -1, want: 8},
		{name: "right_integer", t0: 43, frac: 0, want: 14},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := encodeLag3(tt.t0, tt.frac, 40, 35, 44, true, true)
			if got != tt.want {
				t.Fatalf("encodeLag3 = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEncodeLag6FullSearchRoundTrip(t *testing.T) {
	index := encodeLag6(40, 2, 0, false)

	lag := decodeLag6(pitchLagInput{index: index, min: pitchMinMR122, max: pitchMax})

	if index != 137 {
		t.Fatalf("index = %d, want 137", index)
	}
	if lag.samples != 40 || lag.fraction != 2 {
		t.Fatalf("decodeLag6(%d) = %d/%d, want 40/2", index, lag.samples, lag.fraction)
	}
}

func TestEncodeLag6Delta(t *testing.T) {
	index := encodeLag6(42, -2, 38, true)

	if index != 25 {
		t.Fatalf("index = %d, want 25", index)
	}
}
