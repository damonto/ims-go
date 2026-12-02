/*
 * Copyright (C) 1998-2009 PacketVideo
 *
 * Licensed under the Apache License, Version 2.0.
 * This frame synthesis flow follows amr_wb/dec/src/synthesis_amr_wb.cpp.
 */

package amrwb

import (
	"errors"
	"fmt"

	"github.com/damonto/ims-go/ims/voice/codec/amr/fxp"
)

const subframeSamples16k = 80

type subframeSynthesisInput struct {
	lpc        []int16
	excitation []int16
	scale      int16
	hfGain     int16
	hfISF      []int16
	mode       Mode
	dtxState   dtxStateType
	badFrame   bool
}

func (s *decoderCoreState) synthesize(dst []int16, in subframeSynthesisInput) error {
	if len(in.lpc) < lpcCoeffCount || len(in.excitation) < subframeSamples || len(dst) < subframeSamples16k {
		return errors.New("synthesize AMR-WB subframe: buffers are too short")
	}
	if in.mode <= Mode660 && in.dtxState == dtxStateSpeech && len(in.hfISF) < lpcOrder {
		return errors.New("synthesize AMR-WB subframe: high-band ISF buffer is too short")
	}

	var low12k8 [subframeSamples]int16
	filtered, err := synthesisFilter32(in.lpc, in.excitation[:subframeSamples], in.scale, s.memSynHi, s.memSynLo)
	if err != nil {
		return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
	}
	s.memSynHi = filtered.memoryHigh
	s.memSynLo = filtered.memoryLow

	deemphasized := deemphasis32(filtered.high, filtered.low, deemphasisFactor, s.memDeemph)
	low12k8 = deemphasized.signal
	s.memDeemph = deemphasized.memory
	s.memSigOut = highpass50HzAt12k8(low12k8[:], s.memSigOut)
	oversampled := oversample12k8To16k(low12k8, s.memOversmp)
	copy(dst[:subframeSamples16k], oversampled.signal[:])
	s.memOversmp = oversampled.memory

	hf, seed := generateHFNoise(s.seed2)
	s.seed2 = seed
	hf, err = scaleHFNoiseToExcitation(hf, in.excitation, in.scale)
	if err != nil {
		return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
	}

	tilt := hfGainFromTilt(low12k8, s.memHP400, s.vadHist)
	s.memHP400 = tilt.memory
	if in.mode == Mode2385 && !in.badFrame {
		if err := applyHFCorrectionGain(hf[:], in.hfGain); err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
	} else {
		applyHFGain(hf[:], tilt.gain)
	}

	if in.mode <= Mode660 && in.dtxState == dtxStateSpeech {
		hfISP, err := isfExtrapolation(in.hfISF)
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		hfAz, err := ispToAzOrder(hfISP[:], lpcOrder16k, false)
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		weighted, err := weightLPCOrder(hfAz[:], 29491, lpcOrder16k)
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		filtered, err := wbSynthesisFilter(weighted[:], hf[:], s.memSynHF[:])
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		hf = filtered.signal
		copy(s.memSynHF[:], filtered.memory[:])
	} else {
		weighted, err := weightLPC(in.lpc, 19661)
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		filtered, err := wbSynthesisFilter(weighted[:], hf[:], s.memSynHF[lpcOrder16k-lpcOrder:])
		if err != nil {
			return fmt.Errorf("synthesize AMR-WB subframe: %w", err)
		}
		hf = filtered.signal
		copy(s.memSynHF[lpcOrder16k-lpcOrder:], filtered.memory[:lpcOrder])
	}

	filteredHF := bandPass6k7k(hf, s.memHF)
	hf = filteredHF.signal
	s.memHF = filteredHF.memory
	if in.mode == Mode2385 {
		filteredHF = lowPass7k(hf, s.memHF3)
		hf = filteredHF.signal
		s.memHF3 = filteredHF.memory
	}
	for i := range subframeSamples16k {
		dst[i] = fxp.Add16(dst[i], hf[i])
	}
	return nil
}
