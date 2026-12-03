package amrwb

import (
	"math/rand/v2"
	"testing"

	"github.com/damonto/ims-go/ims/voice/codec/amr/fxp"
)

func TestHighBandFilterPreservesSaturation(t *testing.T) {
	random := rand.New(rand.NewPCG(6, 7))
	for _, taps := range []*[hfFIRMemory + 1]int16{&fir6k7k, &fir7k} {
		for _, amplitude := range []int32{firInputLimit(taps), 32768} {
			for range 64 {
				var signal [subframeSamples16k]int16
				var memory [hfFIRMemory]int16
				for i := range signal {
					signal[i] = int16(random.Int32N(2*amplitude) - amplitude)
				}
				for i := range memory {
					memory[i] = int16(random.Int32N(2*amplitude) - amplitude)
				}
				got := filterHighBand(signal, memory, taps, firInputLimit(taps))
				input := append(memory[:], signal[:]...)
				for i, sample := range got.signal {
					var acc int32
					for j, tap := range taps {
						acc = fxp.LMac(acc, input[i+j], tap)
					}
					if want := fxp.Round(acc); sample != want {
						t.Fatalf("amplitude %d, sample %d: got %d, want %d", amplitude, i, sample, want)
					}
				}
			}
		}
	}
}

func TestBandPass6k7kImpulse(t *testing.T) {
	var signal [subframeSamples16k]int16
	signal[0] = 32767
	signal[subframeSamples16k-1] = 32767

	got := bandPass6k7k(signal, [hfFIRMemory]int16{})

	want := []int16{-8, 12, 8, -7}
	for i := range want {
		if got.signal[i] != want[i] {
			t.Fatalf("signal[%d] = %d, want %d", i, got.signal[i], want[i])
		}
	}
	if got.memory[hfFIRMemory-1] != 8191 {
		t.Fatalf("memory tail = %d, want scaled impulse 8191", got.memory[hfFIRMemory-1])
	}
}

func TestLowPass7kImpulse(t *testing.T) {
	var signal [subframeSamples16k]int16
	signal[0] = 32767
	signal[subframeSamples16k-1] = 32767

	got := lowPass7k(signal, [hfFIRMemory]int16{})

	want := []int16{-21, 47, -89, 146}
	for i := range want {
		if got.signal[i] != want[i] {
			t.Fatalf("signal[%d] = %d, want %d", i, got.signal[i], want[i])
		}
	}
	if got.memory[hfFIRMemory-1] != 32767 {
		t.Fatalf("memory tail = %d, want impulse 32767", got.memory[hfFIRMemory-1])
	}
}
