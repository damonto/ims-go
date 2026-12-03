// Copyright 2003-2010, VisualOn, Inc.
// Licensed under the Apache License, Version 2.0.
// Go port of amrwbenc/src/pitch_f4.c and convolve.c.

package amrwb

import (
	"errors"
	"fmt"

	"github.com/damonto/ims-go/ims/voice/codec/amr/fxp"
)

const closedLoopInterpolationLen = 4

var closedLoopInterpolation = [...][2 * closedLoopInterpolationLen]int16{
	{-12, 420, -1732, 5429, 13418, -1242, 73, 32},
	{-26, 455, -2142, 9910, 9910, -2142, 455, -26},
	{32, 73, -1242, 13418, 5429, -1732, 420, -12},
	{206, -766, 1376, 14746, 1376, -766, 206, 0},
}

type pitchSearchInput struct {
	excitation []int16
	offset     int
	target     []int16
	impulse    []int16
	bounds     pitchLagState
	pitFlag    int16
	halfStepAt int16
	fullStepAt int16
}

func pitchFR4(in pitchSearchInput) (pitchLag, error) {
	t0Min, t0Max := in.bounds.t0Min, in.bounds.t0Max
	if len(in.target) < subframeSamples || len(in.impulse) < subframeSamples || t0Max < t0Min ||
		int(t0Min)-closedLoopInterpolationLen < 0 ||
		int(t0Max)+closedLoopInterpolationLen >= in.offset {
		return pitchLag{}, errors.New("search closed-loop pitch: invalid buffers or lag range")
	}

	tMin := t0Min - closedLoopInterpolationLen
	tMax := t0Max + closedLoopInterpolationLen
	var scratch [pitchMax + 2*closedLoopInterpolationLen + 1]int16
	corr, err := normalizedPitchCorrelation(in, tMin, tMax, scratch[:0])
	if err != nil {
		return pitchLag{}, fmt.Errorf("search closed-loop pitch: %w", err)
	}

	t0 := t0Min
	maxCorr := corr[int(t0Min-tMin)]
	for lag := t0Min + 1; lag <= t0Max; lag++ {
		value := corr[int(lag-tMin)]
		if value >= maxCorr {
			maxCorr = value
			t0 = lag
		}
	}
	if in.pitFlag == 0 && t0 >= in.fullStepAt {
		return pitchLag{samples: t0}, nil
	}

	step := int16(1)
	fraction := int16(-3)
	if in.halfStepAt == pitchMin || (in.pitFlag == 0 && t0 >= in.halfStepAt) {
		step = 2
		fraction = -2
	}
	if t0 == t0Min {
		fraction = 0
	}

	center := int(t0 - tMin)
	best, err := interpolatePitchCorrelation(corr, center, fraction)
	if err != nil {
		return pitchLag{}, fmt.Errorf("search closed-loop pitch: %w", err)
	}
	for frac := fraction + step; frac <= 3; frac += step {
		value, err := interpolatePitchCorrelation(corr, center, frac)
		if err != nil {
			return pitchLag{}, fmt.Errorf("search closed-loop pitch: %w", err)
		}
		if value > best {
			best = value
			fraction = frac
		}
	}
	if fraction < 0 {
		fraction += upSample
		t0--
	}
	return pitchLag{samples: t0, fraction: fraction}, nil
}

func normalizedPitchCorrelation(in pitchSearchInput, tMin, tMax int16, corr []int16) ([]int16, error) {
	if len(in.target) < subframeSamples || len(in.impulse) < subframeSamples {
		return nil, errors.New("calculate normalized pitch correlation: buffers are too short")
	}
	if tMax < tMin {
		return nil, errors.New("calculate normalized pitch correlation: invalid lag range")
	}

	energyXN := int32(1)
	for i := range subframeSamples {
		energyXN = fxp.LMac(energyXN, in.target[i], in.target[i])
	}
	exp := fxp.NormL(energyXN)
	exp = fxp.Sub16(30, exp)
	exp = fxp.Add16(exp, 2)
	scale := fxp.Neg16(fxp.Shr16(exp, 1))

	start := in.offset - int(tMin)
	if start < 0 || start+subframeSamples > len(in.excitation) {
		return nil, errors.New("calculate normalized pitch correlation: excitation range is invalid")
	}
	excf, err := convolve(in.excitation[start:start+subframeSamples], in.impulse[:subframeSamples])
	if err != nil {
		return nil, fmt.Errorf("calculate normalized pitch correlation: %w", err)
	}

	count := int(tMax) - int(tMin) + 1
	if cap(corr) < count {
		corr = make([]int16, count)
	} else {
		corr = corr[:count]
	}
	for lag := tMin; lag <= tMax; lag++ {
		cross := int32(1)
		energyY := int32(1)
		for i := range subframeSamples {
			cross = fxp.LMac(cross, in.target[i], excf[i])
			energyY = fxp.LMac(energyY, excf[i], excf[i])
		}

		expCorr := fxp.NormL(cross)
		cross = fxp.Shl32(cross, expCorr)
		expCorr = fxp.Sub16(30, expCorr)
		corrHi := fxp.ExtractH(cross)

		expNorm := fxp.NormL(energyY)
		energyY = fxp.Shl32(energyY, expNorm)
		expNorm = fxp.Sub16(30, expNorm)
		energyY, expNorm = inverseSqrtNormalized(energyY, expNorm)
		normHi := fxp.ExtractH(energyY)

		value := fxp.LMult(corrHi, normHi)
		shift := fxp.Add16(fxp.Add16(expCorr, expNorm), scale)
		value = fxp.Shl32(value, shift)
		corr[int(lag-tMin)] = fxp.Round(value)

		if lag == tMax {
			continue
		}
		tmpIndex := in.offset - int(lag+1)
		if tmpIndex < 0 || tmpIndex >= len(in.excitation) {
			return nil, errors.New("calculate normalized pitch correlation: excitation history is too short")
		}
		tmp := in.excitation[tmpIndex]
		for i := subframeSamples - 1; i > 0; i-- {
			excf[i] = fxp.Add16(fxp.Mult(tmp, in.impulse[i]), excf[i-1])
		}
		excf[0] = fxp.Mult(tmp, in.impulse[0])
	}
	return corr, nil
}

func interpolatePitchCorrelation(corr []int16, center int, frac int16) (int16, error) {
	if frac < 0 {
		frac += upSample
		center--
	}
	start := center - closedLoopInterpolationLen + 1
	if start < 0 || start+2*closedLoopInterpolationLen > len(corr) {
		return 0, errors.New("interpolate pitch correlation: window is outside correlation buffer")
	}
	if frac < 0 || frac >= upSample {
		return 0, fmt.Errorf("interpolate pitch correlation: invalid fraction %d", frac)
	}
	filter := closedLoopInterpolation[upSample-1-int(frac)]
	var sum int32
	for i := range 2 * closedLoopInterpolationLen {
		sum = fxp.LMac(sum, corr[start+i], filter[i])
	}
	return fxp.Round(fxp.Shl32(sum, 1)), nil
}

func convolve(x []int16, h []int16) ([subframeSamples]int16, error) {
	var y [subframeSamples]int16
	if len(x) < subframeSamples || len(h) < subframeSamples {
		return y, errors.New("convolve signals: buffers are too short")
	}
	for n := range y {
		var sum int32
		for i := 0; i <= n; i++ {
			sum = fxp.LMac(sum, x[i], h[n-i])
		}
		y[n] = fxp.Round(sum)
	}
	return y, nil
}
