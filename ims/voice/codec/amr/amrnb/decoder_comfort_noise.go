/*
 * Copyright (C) 1998-2009 PacketVideo
 *
 * Licensed under the Apache License, Version 2.0.
 * This algorithm is ported from amr_nb/dec/src/b_cn_cod.cpp.
 */

package amrnb

import "github.com/damonto/ims-go/ims/voice/codec/amr/fxp"

const cnPulseCount = 10

type comfortNoiseGenerator int32

func (g *comfortNoiseGenerator) next(bits int16) int16 {
	seed := int32(*g)
	var noise int16
	for range bits {
		sn := int16(0)
		if seed&0x00000001 != 0 {
			sn = 1
		}
		if seed&0x10000000 != 0 {
			sn ^= 1
		}

		noise <<= 1
		noise |= int16(seed & 1)

		seed >>= 1
		if sn&1 != 0 {
			seed |= 0x40000000
		}
	}
	*g = comfortNoiseGenerator(seed)
	return noise
}

func (s *decoderCoreState) comfortNoiseParams(dst []int16, mode Mode) ([]int16, error) {
	widths, err := parameterBitsForMode(mode)
	if err != nil {
		return nil, err
	}
	if cap(dst) < len(widths) {
		dst = make([]int16, len(widths))
	} else {
		dst = dst[:len(widths)]
	}

	next := fxp.LMult(s.nodataSeed, 31821)
	next >>= 1
	s.nodataSeed = int16(fxp.Add32(next, 13849))

	offset := int(s.nodataSeed) & 0x7f
	for i, width := range widths {
		mask := int16((1 << width) - 1)
		dst[i] = window20040[offset+i] & mask
	}
	return dst, nil
}

func (g *comfortNoiseGenerator) excitation() [subframeSamples]int16 {
	var code [subframeSamples]int16
	for k := range int16(cnPulseCount) {
		pos := g.next(2)
		pos = int16(int32(pos) * 10)
		pos = fxp.Add16(pos, k)
		if g.next(1) > 0 {
			code[pos] = 4096
		} else {
			code[pos] = -4096
		}
	}
	return code
}
