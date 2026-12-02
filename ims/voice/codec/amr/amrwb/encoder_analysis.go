package amrwb

import "fmt"

type encoderAnalysis struct {
	lpc      encoderLPCAnalysis
	quantLPC encoderQuantizedLPC
	weighted encoderWeightedSpeech
	openLoop openLoopPitch
}

func (e *Encoder) analyzeSpeech(params []int16) (encoderAnalysis, error) {
	var out encoderAnalysis
	lpc, err := e.encodeLPCParameters(params)
	if err != nil {
		return out, fmt.Errorf("analyze AMR-WB speech: %w", err)
	}
	out.lpc = lpc.unquantized
	out.quantLPC = lpc.quantized

	weighted, err := e.buildWeightedSpeech(out.lpc.a[:])
	if err != nil {
		return out, fmt.Errorf("analyze AMR-WB speech: %w", err)
	}
	out.weighted = weighted

	out.openLoop, err = e.estimateOpenLoopPitch(weighted)
	if err != nil {
		return out, fmt.Errorf("analyze AMR-WB speech: %w", err)
	}
	return out, nil
}
