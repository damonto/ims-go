/*
 * Copyright (C) 1998-2009 PacketVideo
 *
 * Licensed under the Apache License, Version 2.0.
 * This algorithm is ported from amr_nb/dec/src/dec_lag3.cpp and dec_lag6.cpp.
 */

package amrnb

type pitchLag struct {
	samples  int16
	fraction int16
}

type pitchLagInput struct {
	index    int16
	min, max int16
	subframe int16
	previous int16
	fourBit  bool
}

func decodeLag3(in pitchLagInput) pitchLag {
	index := in.index
	var t0, t0Frac int16
	if in.subframe == 0 {
		if index < 197 {
			tmp := int16((int32(index+2) * 10923) >> 15)
			i := tmp + 19
			t0 = i
			i = i + (i << 1)
			t0Frac = index - i + 58
			return pitchLag{samples: t0, fraction: t0Frac}
		}
		return pitchLag{samples: index - 112}
	}

	if !in.fourBit {
		i := int16((int32(index+2) * 10923) >> 15)
		i--
		t0 = i + in.min
		i = i + (i << 1)
		t0Frac = index - 2 - i
		return pitchLag{samples: t0, fraction: t0Frac}
	}

	tmpLag := in.previous
	if tmpLag-in.min > 5 {
		tmpLag = in.min + 5
	}
	if in.max-tmpLag > 4 {
		tmpLag = in.max - 4
	}

	if index < 4 {
		t0 = tmpLag - 5 + index
		return pitchLag{samples: t0}
	}
	if index < 12 {
		i := int16((int32(index-5) * 10923) >> 15)
		i--
		t0 = i + tmpLag
		t0Frac = index - 9 - (i + (i << 1))
		return pitchLag{samples: t0, fraction: t0Frac}
	}

	t0 = index - 12 + tmpLag + 1
	return pitchLag{samples: t0}
}

func decodeLag6(in pitchLagInput) pitchLag {
	index := in.index
	var t0, t0Frac int16
	if in.subframe == 0 {
		if index < 463 {
			i := int16((int32(index+5) * 5462) >> 15)
			i += 17
			t0 = i
			i = i + (i << 1)
			i <<= 1
			t0Frac = index - i + 105
			return pitchLag{samples: t0, fraction: t0Frac}
		}
		return pitchLag{samples: index - 368}
	}

	t0Min := in.previous - 5

	t0Min = max(t0Min, in.min)

	t0Max := t0Min + 9
	if t0Max > in.max {
		t0Max = in.max
		t0Min = t0Max - 9
	}

	i := int16((int32(index+5) * 5462) >> 15)
	i--
	t0 = i + t0Min
	i = i + (i << 1)
	i <<= 1
	t0Frac = index - 3 - i
	return pitchLag{samples: t0, fraction: t0Frac}
}
