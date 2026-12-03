// Copyright (C) 1998-2009 PacketVideo
// Licensed under the Apache License, Version 2.0.
// Go port of amr_wb/dec/src/band_pass_6k_7k.cpp and low_pass_filt_7k.cpp.

package amrwb

import "github.com/damonto/ims-go/ims/voice/codec/amr/fxp"

const hfFIRMemory = 30

var fir6k7k = [...]int16{
	-32, 47, 32, -27, -369, 1122, -1421, 0,
	3798, -8880, 12349, -10984, 3548, 7766, -18001,
	22118, -18001, 7766, 3548, -10984, 12349, -8880,
	3798, 0, -1421, 1122, -369, -27, 32, 47,
	-32,
}

var fir7k = [...]int16{
	-21, 47, -89, 146, -203, 229, -177, 0,
	335, -839, 1485, -2211, 2931, -3542, 3953,
	28682, 3953, -3542, 2931, -2211, 1485, -839,
	335, 0, -177, 229, -203, 146, -89, 47,
	-21,
}

var (
	fir6k7kInputLimit = firInputLimit(&fir6k7k)
	fir7kInputLimit   = firInputLimit(&fir7k)
)

type hfFilterResult struct {
	signal [subframeSamples16k]int16
	memory [hfFIRMemory]int16
}

func bandPass6k7k(signal [subframeSamples16k]int16, memory [hfFIRMemory]int16) hfFilterResult {
	for i := range signal {
		signal[i] >>= 2
	}
	return filterHighBand(signal, memory, &fir6k7k, fir6k7kInputLimit)
}

func lowPass7k(signal [subframeSamples16k]int16, memory [hfFIRMemory]int16) hfFilterResult {
	return filterHighBand(signal, memory, &fir7k, fir7kInputLimit)
}

func firInputLimit(taps *[hfFIRMemory + 1]int16) int32 {
	var magnitude int32
	for _, tap := range taps {
		magnitude += absSample(tap)
	}
	// Every partial sum of doubled products fits if the input stays within
	// this limit, regardless of the order or signs of the products.
	return fxp.Max32 / (2 * magnitude)
}

func absSample(sample int16) int32 {
	value := int32(sample)
	return max(value, -value)
}

func filterHighBand(signal [subframeSamples16k]int16, memory [hfFIRMemory]int16, taps *[hfFIRMemory + 1]int16, inputLimit int32) hfFilterResult {
	var out hfFilterResult
	var x [hfFIRMemory + subframeSamples16k]int16
	copy(x[:], memory[:])
	copy(x[hfFIRMemory:], signal[:])
	var magnitude int32
	for _, sample := range x {
		magnitude = max(magnitude, absSample(sample))
	}
	unsaturated := magnitude <= inputLimit
	for i := range out.signal {
		window := (*[hfFIRMemory + 1]int16)(x[i:])
		var acc int32
		if unsaturated {
			for j, tap := range taps {
				acc += int32(window[j]) * int32(tap)
			}
			acc <<= 1
		} else {
			for j, tap := range taps {
				acc = fxp.LMac(acc, window[j], tap)
			}
		}
		out.signal[i] = fxp.Round(acc)
	}
	copy(out.memory[:], x[subframeSamples16k:subframeSamples16k+hfFIRMemory])
	return out
}
