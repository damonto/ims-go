package amrwb

import (
	"errors"
	"fmt"
)

type encoderLPCFrame struct {
	unquantized encoderLPCAnalysis
	quantized   encoderQuantizedLPC
}

func (e *Encoder) encodeLPCParameters(params []int16) (encoderLPCFrame, error) {
	var frame encoderLPCFrame
	requiredParams := 8
	if e.mode == Mode660 {
		requiredParams = 5
	}
	if len(params) < requiredParams {
		return frame, fmt.Errorf("encode LPC parameters: buffer has length %d, need %d", len(params), requiredParams)
	}

	var err error
	frame.unquantized, err = e.lpc.analyze(e.oldSpeech[:], e.speech12k8[:])
	if err != nil {
		return frame, fmt.Errorf("encode LPC parameters: %w", err)
	}
	frame.quantized, err = e.isfQuant.quantizeLPC(e.mode, frame.unquantized.ispNew[:])
	if err != nil {
		return frame, fmt.Errorf("encode LPC parameters: %w", err)
	}
	if err := e.pitchClip.updateISF(e.mode, frame.quantized.isf[:]); err != nil {
		return frame, fmt.Errorf("encode LPC parameters: %w", err)
	}

	if e.vadActive {
		params[0] = 1
	} else {
		params[0] = 0
	}
	if e.mode == Mode660 {
		if frame.quantized.indexCount < 5 {
			return frame, errors.New("encode LPC parameters: 6.60 mode produced fewer than 5 ISF indices")
		}
		params[1] = frame.quantized.indices[0]
		params[2] = frame.quantized.indices[1]
		params[3] = (frame.quantized.indices[2] << 7) | frame.quantized.indices[3]
		params[4] = frame.quantized.indices[4]
		return frame, nil
	}

	if frame.quantized.indexCount < 7 {
		return frame, errors.New("encode LPC parameters: mode produced fewer than 7 ISF indices")
	}
	copy(params[1:8], frame.quantized.indices[:7])
	return frame, nil
}
