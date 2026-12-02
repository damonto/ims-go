package amrwb

import (
	"fmt"

	"github.com/damonto/ims-go/ims/voice/codec/amr/fxp"
)

type encoderSubframePitch struct {
	t0           int16
	t0Frac       int16
	index        int16
	param        int
	gain         int16
	selectLP     int16
	pitFlag      int16
	qxn          int16
	gCoeff       [4]int16
	target       [subframeSamples]int16
	target2      [subframeSamples]int16
	impulse      [subframeSamples]int16
	codeTarget   [subframeSamples]int16
	code         [subframeSamples]int16
	codeFiltered [subframeSamples]int16
	gainIndex    int16
	gainCode     int32
	hfGainIndex  int16
	filtered     [subframeSamples]int16
}

type encoderSubframeAnalysis struct {
	excitation [pitchMax + interpolationLen + frameSamples12k8 + 1]int16
	subframes  [4]encoderSubframePitch
}

type encoderSubframeContext struct {
	analysis   *encoderAnalysis
	speech     []int16
	excitation []int16
	subframe   int
}

func (c encoderSubframeContext) offset() int {
	return c.subframe * subframeSamples
}

func (c encoderSubframeContext) excitationOffset() int {
	return pitchMax + interpolationLen + c.offset()
}

func (c encoderSubframeContext) excitationFrame() []int16 {
	start := pitchMax + interpolationLen
	return c.excitation[start : start+frameSamples12k8]
}

func (c encoderSubframeContext) excitationSubframe() []int16 {
	start := c.excitationOffset()
	return c.excitation[start : start+subframeSamples]
}

func (c encoderSubframeContext) lpc() []int16 {
	start := c.subframe * lpcCoeffCount
	return c.analysis.lpc.a[start : start+lpcCoeffCount]
}

func (c encoderSubframeContext) quantLPC() []int16 {
	start := c.subframe * lpcCoeffCount
	return c.analysis.quantLPC.aq[start : start+lpcCoeffCount]
}

type analyzedSubframePitch struct {
	subframe encoderSubframePitch
	lagState pitchLagState
	clipGain bool
}

type highBandCorrection struct {
	active      bool
	adaptiveExc [subframeSamples]int16
	voiceFactor int16
}

func (e *Encoder) analyzePitchSubframes(analysis encoderAnalysis, params []int16) (encoderSubframeAnalysis, error) {
	var out encoderSubframeAnalysis
	copy(out.excitation[:pitchMax+interpolationLen], e.oldExc[:])

	speech, err := buildEncoderSpeechFrame(e.oldSpeech[:], e.speech12k8[:])
	if err != nil {
		return out, fmt.Errorf("analyze AMR-WB subframes: %w", err)
	}
	lagState := initialPitchLagState(analysis.openLoop.first)
	for subframe := range 4 {
		ctx := encoderSubframeContext{
			analysis:   &analysis,
			speech:     speech[:],
			excitation: out.excitation[:],
			subframe:   subframe,
		}
		target, err := e.prepareSubframeTarget(ctx)
		if err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d target: %w", subframe, err)
		}
		pitch, err := e.analyzeSubframePitch(ctx, target, lagState, params)
		if err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d pitch: %w", subframe, err)
		}
		lagState = pitch.lagState
		sf := &pitch.subframe

		fixed, err := e.searchSubframeCodebook(sf, params)
		if err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d codebook: %w", subframe, err)
		}
		sf.code = fixed.code
		sf.codeFiltered = fixed.filtered

		gain, err := e.quantizeSubframeGain(sf, pitch.clipGain, params)
		if err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d gain: %w", subframe, err)
		}
		sf.gainIndex = gain.index
		sf.gain = gain.pitch
		sf.gainCode = gain.code
		highBand := e.prepareHighBandCorrection(ctx, sf)

		if err := e.updateSubframeFeedback(ctx, sf); err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d feedback: %w", subframe, err)
		}
		sf.hfGainIndex, err = e.applyHighBandCorrection(ctx, sf, highBand, gain.parameter, params)
		if err != nil {
			return out, fmt.Errorf("analyze AMR-WB subframe %d high-band correction: %w", subframe, err)
		}
		out.subframes[subframe] = *sf
	}
	copy(e.oldExc[:], out.excitation[frameSamples12k8:frameSamples12k8+pitchMax+interpolationLen])
	return out, nil
}

func (e *Encoder) quantizeSubframeGain(sf *encoderSubframePitch, clipGain bool, params []int16) (encodedSubframeGain, error) {
	gainIndex := gainParameterIndex(e.mode, sf.param)
	if gainIndex < 0 || gainIndex >= len(params) {
		return encodedSubframeGain{}, fmt.Errorf("quantize subframe gain: parameter index %d outside buffer length %d", gainIndex, len(params))
	}
	gain := e.gainQuant.quantize(e.mode, sf, clipGain)
	params[gainIndex] = gain.index
	gain.parameter = gainIndex
	e.pitchClip.updateGain(e.mode, gain.pitch)
	return gain, nil
}

func (e *Encoder) prepareHighBandCorrection(ctx encoderSubframeContext, sf *encoderSubframePitch) highBandCorrection {
	out := highBandCorrection{active: e.mode == Mode2385}
	if !out.active {
		return out
	}

	copy(out.adaptiveExc[:], ctx.excitationSubframe())
	gainCode := fxp.Round(fxp.Shl32(sf.gainCode, e.preprocess.qOld))
	var scaledExc [subframeSamples]int16
	copy(scaledExc[:], out.adaptiveExc[:])
	scaleSignalRound(scaledExc[:], ctx.analysis.weighted.shift)
	out.voiceFactor = voiceFactor(
		scaledExc,
		ctx.analysis.weighted.shift,
		sf.gain,
		sf.code,
		gainCode,
	)
	return out
}

func (e *Encoder) applyHighBandCorrection(
	ctx encoderSubframeContext,
	sf *encoderSubframePitch,
	highBand highBandCorrection,
	gainParameter int,
	params []int16,
) (int16, error) {
	if !highBand.active {
		return 0, nil
	}
	hfIndex := highBandCorrectionParameterIndex(e.mode, gainParameter)
	if hfIndex < 0 || hfIndex >= len(params) {
		return 0, fmt.Errorf("apply high-band correction: parameter index %d outside buffer length %d", hfIndex, len(params))
	}
	hfGainIndex, err := e.highBandCorrectionIndex(
		ctx.quantLPC(),
		highBand.adaptiveExc[:],
		sf,
		e.preprocess.qOld,
		highBand.voiceFactor,
		ctx.analysis.quantLPC.stability,
		ctx.subframe,
	)
	if err != nil {
		return 0, fmt.Errorf("apply high-band correction: %w", err)
	}
	params[hfIndex] = hfGainIndex
	return hfGainIndex, nil
}

type subframeTarget struct {
	signal  [subframeSamples]int16
	code    [subframeSamples]int16
	impulse [subframeSamples]int16
}

func (e *Encoder) prepareSubframeTarget(ctx encoderSubframeContext) (subframeTarget, error) {
	var target subframeTarget
	iSubframe := ctx.offset()
	a := ctx.lpc()
	aq := ctx.quantLPC()
	if err := encoderResidual(
		aq,
		ctx.speech[iSubframe:iSubframe+lpcOrder+subframeSamples],
		ctx.excitationSubframe(),
	); err != nil {
		return subframeTarget{}, fmt.Errorf("prepare subframe target excitation: %w", err)
	}

	var residualError [lpcOrder + subframeSamples]int16
	for i := range lpcOrder {
		residualError[i] = ctx.speech[iSubframe+i] - e.memSyn[i]
	}
	synthesizedError, err := encoderSynthesisFilter(aq, ctx.excitationSubframe(), residualError[:lpcOrder], subframeSamples)
	if err != nil {
		return subframeTarget{}, fmt.Errorf("prepare subframe target synthesis error: %w", err)
	}
	copy(residualError[lpcOrder:], synthesizedError.signal[:])

	weightedA, err := weightLPC(a, encoderGamma1)
	if err != nil {
		return subframeTarget{}, fmt.Errorf("prepare weighted subframe target: %w", err)
	}
	if err := encoderResidual(weightedA[:], residualError[:], target.signal[:]); err != nil {
		return subframeTarget{}, fmt.Errorf("prepare weighted subframe target: %w", err)
	}
	e.memW0 = deemphasis2(target.signal[:], encoderTiltFac, e.memW0)
	target.code, err = innovationSearchTarget(
		aq,
		weightedA[:],
		target.signal[:],
		ctx.excitationSubframe(),
	)
	if err != nil {
		return subframeTarget{}, fmt.Errorf("prepare subframe innovation target: %w", err)
	}
	target.impulse, err = impulseResponse(a, aq)
	if err != nil {
		return subframeTarget{}, fmt.Errorf("prepare subframe impulse response: %w", err)
	}
	return target, nil
}

func (e *Encoder) analyzeSubframePitch(
	ctx encoderSubframeContext,
	target subframeTarget,
	lagState pitchLagState,
	params []int16,
) (analyzedSubframePitch, error) {
	var out analyzedSubframePitch
	paramIndex := pitchParameterIndex(e.mode, ctx.subframe)
	if paramIndex < 0 || paramIndex >= len(params) {
		return out, fmt.Errorf("analyze subframe pitch: parameter index %d outside buffer length %d", paramIndex, len(params))
	}
	selectIndex := -1
	if e.mode > Mode885 {
		selectIndex = pitchSelectParameterIndex(e.mode, ctx.subframe)
		if selectIndex < 0 || selectIndex >= len(params) {
			return out, fmt.Errorf("analyze subframe pitch: selector index %d outside buffer length %d", selectIndex, len(params))
		}
	}

	sf := &out.subframe
	sf.target = target.signal
	sf.impulse = target.impulse
	hSearch := target.impulse
	scaleSignalRound(sf.target[:], ctx.analysis.weighted.shift)
	scaleSignalRound(hSearch[:], ctx.analysis.weighted.shift+1)

	pitFlag, searchState := subframePitchSearchState(e.mode, ctx.subframe, ctx.analysis.openLoop.second, lagState)
	t0Frac2, t0Frac1 := pitchMin, pitchFrac1At8Bits
	if e.mode > Mode885 {
		t0Frac2, t0Frac1 = pitchFrac2, pitchFrac1At9Bits
	}
	lag, err := pitchFR4(pitchSearchInput{
		excitation: ctx.excitation,
		offset:     ctx.excitationOffset(),
		target:     sf.target[:],
		impulse:    hSearch[:],
		bounds:     searchState,
		pitFlag:    pitFlag,
		halfStepAt: t0Frac2,
		fullStepAt: t0Frac1,
	})
	if err != nil {
		return out, fmt.Errorf("analyze subframe pitch: %w", err)
	}
	pitchParam := encodeSubframePitchLag(subframePitchLagInput{
		mode: e.mode, subframe: ctx.subframe, openLoop: ctx.analysis.openLoop.second,
		lag: lag.samples, fraction: lag.fraction, state: lagState,
	})
	out.lagState = pitchParam.state
	params[paramIndex] = pitchParam.index

	predictAdaptiveCodebook(ctx.excitation, ctx.excitationOffset(), lag.samples, lag.fraction, subframeSamples+1)
	out.clipGain = e.pitchClip.clip(e.mode)
	pitch, err := selectPitchPrediction(
		e.mode,
		ctx.excitation[ctx.excitationOffset()-1:ctx.excitationOffset()+subframeSamples+1],
		sf.target[:],
		hSearch[:],
		out.clipGain,
	)
	if err != nil {
		return out, fmt.Errorf("analyze subframe pitch: %w", err)
	}
	if e.mode > Mode885 {
		params[selectIndex] = pitch.selectNoLP
	}
	copy(ctx.excitation[ctx.excitationOffset():], pitch.excitation[:])
	sf.codeTarget, err = updateTarget(
		target.code[:],
		ctx.excitationSubframe(),
		pitch.gain,
	)
	if err != nil {
		return out, fmt.Errorf("analyze subframe pitch: %w", err)
	}
	scaleSignalRound(sf.codeTarget[:], ctx.analysis.weighted.shift)
	copy(sf.filtered[:], pitch.filtered[:])
	copy(sf.codeFiltered[:], pitch.codeSeed[:])
	copy(sf.target2[:], pitch.target2[:])
	copy(sf.gCoeff[:], pitch.gCoeff[:])
	sf.t0 = lag.samples
	sf.t0Frac = lag.fraction
	sf.index = pitchParam.index
	sf.param = paramIndex
	sf.gain = pitch.gain
	sf.selectLP = 1 - pitch.selectNoLP
	sf.pitFlag = pitchParam.pitFlag
	sf.qxn = e.preprocess.qOld + ctx.analysis.weighted.shift
	return out, nil
}

func pitchParameterIndex(mode Mode, subframe int) int {
	if subframe < 0 || subframe >= 4 {
		return -1
	}
	switch mode {
	case Mode660:
		return 5 + subframe*3
	case Mode885:
		return 8 + subframe*6
	case Mode1265, Mode1425, Mode1585:
		return 8 + subframe*7
	case Mode1825, Mode1985, Mode2305:
		return 8 + subframe*11
	case Mode2385:
		return 8 + subframe*12
	default:
		return -1
	}
}

func pitchSelectParameterIndex(mode Mode, subframe int) int {
	base := pitchParameterIndex(mode, subframe)
	if base < 0 || mode <= Mode885 {
		return -1
	}
	return base + 1
}
