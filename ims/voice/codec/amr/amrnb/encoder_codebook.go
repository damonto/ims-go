/*
 * Copyright (C) 1998-2009 PacketVideo
 *
 * Licensed under the Apache License, Version 2.0.
 * These AMR-NB fixed-codebook encoder primitives are ported from
 * enc/src/c2_9pf.cpp, enc/src/cor_h_x.cpp, enc/src/cor_h.cpp, and
 * enc/src/set_sign.cpp.
 */

package amrnb

import "github.com/damonto/ims-go/ims/voice/codec/amr/fxp"

const (
	codebookTracks = 5
	codebookStep   = 5
	mr102Tracks    = 4
	mr102Step      = 4
	pulseCount8    = 8
	pulseCount10   = 10
)

var trackTable2i40 = [...]int16{
	0, 1, 0, 1, -1,
	0, -1, 1, 0, 1,
	0, 1, 0, -1, 1,
	0, 1, -1, 0, 1,
}

var startPos2I40At11BitsFirst = [...]int16{1, 3}
var startPos2I40At11BitsSecond = [...]int16{0, 1, 2, 4}
var gray = [...]int16{0, 1, 3, 2, 6, 4, 5, 7}

type lowRateSearch struct {
	dn   [subframeSamples]int16
	dn2  [subframeSamples]int16
	sign [subframeSamples]int16
	rr   [subframeSamples][subframeSamples]int16
}

type highRateSearch struct {
	dn     [subframeSamples]int16
	sign   [subframeSamples]int16
	posMax [codebookTracks]int16
	ipos   [pulseCount10]int16
	rr     [subframeSamples][subframeSamples]int16
}

func code2I40At9Bits(
	subframeNumber int16,
	x []int16,
	h []int16,
	t0 int16,
	pitchSharp int16,
) encoderFixedCodebookAnalysis {
	addPitchSharpness(h, t0, pitchSharp)
	search := lowRateCodebookSearch(h, x, 8)

	codvec := search2i40(subframeNumber, search.dn[:], &search.rr)
	result := buildCode2i40(subframeNumber, codvec, search.sign[:], h)
	result.codeNoSharp = result.code
	addPitchSharpness(result.code[:], t0, pitchSharp)
	return result
}

func code2I40At11Bits(
	x []int16,
	h []int16,
	t0 int16,
	pitchSharp int16,
) encoderFixedCodebookAnalysis {
	addPitchSharpness(h, t0, pitchSharp)
	search := lowRateCodebookSearch(h, x, 8)

	codvec := search2I40At11Bits(search.dn[:], &search.rr)
	result := buildCode2I40At11Bits(codvec, search.sign[:], h)
	addPitchSharpness(result.code[:], t0, pitchSharp)
	return result
}

func code3I40At14Bits(
	x []int16,
	h []int16,
	t0 int16,
	pitchSharp int16,
) encoderFixedCodebookAnalysis {
	addPitchSharpness(h, t0, pitchSharp)
	search := lowRateCodebookSearch(h, x, 6)

	codvec := search3i40(search.dn[:], search.dn2[:], &search.rr)
	result := buildCode3i40(codvec, search.sign[:], h)
	addPitchSharpness(result.code[:], t0, pitchSharp)
	return result
}

func code4I40At17Bits(
	x []int16,
	h []int16,
	t0 int16,
	pitchSharp int16,
) encoderFixedCodebookAnalysis {
	addPitchSharpness(h, t0, pitchSharp)
	search := lowRateCodebookSearch(h, x, 4)

	codvec := search4i40(search.dn[:], search.dn2[:], &search.rr)
	result := buildCode4i40(codvec, search.sign[:], h)
	addPitchSharpness(result.code[:], t0, pitchSharp)
	return result
}

func code8I40At31Bits(
	x []int16,
	cn []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	search := newHighRateSearch(x, cn, h, mr102Tracks)
	codvec := search.search8i40()
	return buildCode8i40(codvec, search.sign[:], h)
}

func code10I40At35Bits(
	x []int16,
	cn []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	search := newHighRateSearch(x, cn, h, codebookTracks)
	codvec := search.search10i40()
	return buildCode10i40(codvec, search.sign[:], h)
}

func addPitchSharpness(samples []int16, t0 int16, pitchSharp int16) {
	if t0 >= subframeSamples {
		return
	}
	sharp := fxp.Shl16(pitchSharp, 1)
	for i := int(t0); i < len(samples); i++ {
		samples[i] = fxp.Add16(samples[i], fxp.Mult(samples[i-int(t0)], sharp))
	}
}

func lowRateCodebookSearch(h, x []int16, signKeep int16) lowRateSearch {
	search := lowRateSearch{dn: impulseTargetCorrelation(h, x, codebookTracks).scaled(1)}
	search.setSigns(signKeep)
	search.rr = impulseResponseCorrelations(h, search.sign[:])
	return search
}

func newHighRateSearch(x, cn, h []int16, tracks int) highRateSearch {
	search := highRateSearch{dn: impulseTargetCorrelation(h, x, tracks).scaled(2)}
	search.setSigns(cn, tracks)
	search.rr = impulseResponseCorrelations(h, search.sign[:])
	return search
}

type targetCorrelation struct {
	values [subframeSamples]int32
	energy int32
}

func impulseTargetCorrelation(h, x []int16, tracks int) targetCorrelation {
	var out targetCorrelation
	out.energy = 5
	for track := range tracks {
		maxCorr := int32(0)
		for i := track; i < subframeSamples; i += tracks {
			sum := targetCorrelationAt(h, x, i)
			out.values[i] = sum
			maxCorr = max(maxCorr, fxp.Abs32(sum))
		}
		out.energy = fxp.Add32(out.energy, fxp.Shr32(maxCorr, 1))
	}
	return out
}

func targetCorrelationAt(h []int16, x []int16, pos int) int32 {
	sum := int32(0)
	for j := pos; j < subframeSamples; j++ {
		hIndex := j - pos
		sum = fxp.LMac(sum, x[j], h[hIndex])
	}
	return sum
}

func (c targetCorrelation) scaled(sf int16) [subframeSamples]int16 {
	var scaled [subframeSamples]int16
	shift := fxp.Sub16(fxp.NormL(c.energy), sf)
	for i, value := range c.values {
		scaled[i] = fxp.Round(fxp.Shl32(value, shift))
	}
	return scaled
}

func (s *highRateSearch) setSigns(cn []int16, tracks int) {
	weights := normalizedCorrelationWeights(cn, s.dn[:])
	energy := s.signedCorrelation(cn, weights)
	startTrack := s.findMaxPositions(energy, tracks)
	s.ipos = initialPulseTracks(tracks, startTrack)
}

type correlationWeights struct {
	cn int16
	dn int16
}

func normalizedCorrelationWeights(cn []int16, dn []int16) correlationWeights {
	cnEnergy := int32(256)
	dnEnergy := int32(256)
	for i := range subframeSamples {
		cnEnergy = fxp.LMac(cnEnergy, cn[i], cn[i])
		dnEnergy = fxp.LMac(dnEnergy, dn[i], dn[i])
	}

	return correlationWeights{
		cn: int16(fxp.Shl32(invSqrt(cnEnergy), 5) >> 16),
		dn: int16(fxp.Shl32(invSqrt(dnEnergy), 5) >> 16),
	}
}

func (s *highRateSearch) signedCorrelation(cn []int16, weights correlationWeights) [subframeSamples]int16 {
	var en [subframeSamples]int16
	for i := subframeSamples - 1; i >= 0; i-- {
		val := s.dn[i]
		cor := fxp.Round(fxp.Shl32(
			fxp.Add32(fxp.LMult(weights.cn, cn[i]), fxp.LMult(weights.dn, val)),
			10,
		))
		if cor >= 0 {
			s.sign[i] = fxp.Max16
		} else {
			s.sign[i] = -fxp.Max16
			cor = fxp.Neg16(cor)
			s.dn[i] = fxp.Neg16(val)
		}
		en[i] = cor
	}
	return en
}

func (s *highRateSearch) findMaxPositions(en [subframeSamples]int16, tracks int) int {
	maxOfAll := int16(-1)
	startTrack := 0
	for track := range tracks {
		maxCorr := int16(-1)
		pos := int16(track)
		for j := track; j < subframeSamples; j += tracks {
			if en[j] > maxCorr {
				maxCorr = en[j]
				pos = int16(j)
			}
		}
		s.posMax[track] = pos
		if maxCorr > maxOfAll {
			maxOfAll = maxCorr
			startTrack = track
		}
	}
	return startTrack
}

func initialPulseTracks(tracks, startTrack int) [pulseCount10]int16 {
	var ipos [pulseCount10]int16
	pos := startTrack
	ipos[0] = int16(pos)
	ipos[tracks] = int16(pos)
	for i := 1; i < tracks; i++ {
		pos++
		if pos >= tracks {
			pos = 0
		}
		ipos[i] = int16(pos)
		ipos[i+tracks] = int16(pos)
	}
	return ipos
}

func (s *lowRateSearch) setSigns(keep int16) {
	for i := subframeSamples - 1; i >= 0; i-- {
		value := s.dn[i]
		if value >= 0 {
			s.sign[i] = fxp.Max16
		} else {
			s.sign[i] = -fxp.Max16
			value = fxp.Neg16(value)
			s.dn[i] = value
		}
		s.dn2[i] = value
	}
	pruneWeakTrackPositions(s.dn2[:], keep)
}

func pruneWeakTrackPositions(dn2 []int16, n int16) {
	for track := range codebookTracks {
		for k := int16(0); k < 8-n; k++ {
			minValue := fxp.Max16
			pos := track
			for j := track; j < subframeSamples; j += codebookStep {
				if dn2[j] >= 0 && dn2[j] < minValue {
					minValue = dn2[j]
					pos = j
				}
			}
			dn2[pos] = -1
		}
	}
}

func impulseResponseCorrelations(h []int16, sign []int16) [subframeSamples][subframeSamples]int16 {
	h2 := normalizedImpulseResponse(h)
	correlations := diagonalCorrelations(h2)
	return signedCorrelations(h2, sign, correlations)
}

func normalizedImpulseResponse(h []int16) [subframeSamples]int16 {
	var out [subframeSamples]int16
	energy := int32(2)
	for i := range subframeSamples {
		energy = fxp.LMac(energy, h[i], h[i])
	}

	if fxp.Sub16(fxp.ExtractH(energy), fxp.Max16) == 0 {
		for i := range subframeSamples {
			out[i] = fxp.Shr16(h[i], 1)
		}
		return out
	}

	scale := invSqrt(fxp.Shr32(energy, 1))
	k := fxp.ExtractH(fxp.Shl32(scale, 7))
	k = fxp.Mult(k, 32440)
	for i := range subframeSamples {
		out[i] = fxp.Round(fxp.Shl32(fxp.LMult(h[i], k), 9))
	}
	return out
}

func diagonalCorrelations(h [subframeSamples]int16) [subframeSamples][subframeSamples]int16 {
	var correlations [subframeSamples][subframeSamples]int16
	sum := int32(0)
	for k := range subframeSamples {
		sum = fxp.LMac(sum, h[k], h[k])
		i := subframeSamples - 1 - k
		correlations[i][i] = fxp.Round(sum)
	}
	return correlations
}

func signedCorrelations(h [subframeSamples]int16, sign []int16, correlations [subframeSamples][subframeSamples]int16) [subframeSamples][subframeSamples]int16 {
	for dec := 1; dec < subframeSamples; dec++ {
		sum := int32(0)
		j := subframeSamples - 1
		i := j - dec
		for k := range subframeSamples - dec {
			sum = fxp.LMac(sum, h[k], h[k+dec])
			corr := fxp.Round(sum)
			signProduct := fxp.Mult(sign[i], sign[j])
			signed := fxp.Mult(corr, signProduct)
			correlations[j][i] = signed
			correlations[i][j] = signed
			i--
			j--
		}
	}
	return correlations
}

func search2i40(
	subframeNumber int16,
	dn []int16,
	rr *[subframeSamples][subframeSamples]int16,
) [pulseCount2]int16 {
	codvec := [pulseCount2]int16{0, 1}
	psk := int16(-1)
	alpk := int16(1)

	for trackPair := range int16(2) {
		start := (subframeNumber << 1) + (trackPair << 3)
		ipos0 := startPos2i40[start]
		ipos1 := startPos2i40[start+1]
		for i0 := ipos0; i0 < subframeSamples; i0 += codebookStep {
			ps0 := dn[i0]
			alp0 := fxp.LMult(rr[i0][i0], 8192)
			sq := int16(-1)
			alp := int16(1)
			ix := ipos1
			for i1 := ipos1; i1 < subframeSamples; i1 += codebookStep {
				ps1 := fxp.Add16(ps0, dn[i1])
				alp1 := fxp.LMac(alp0, rr[i1][i1], 8192)
				alp1 = fxp.LMac(alp1, rr[i0][i1], 16384)
				sq1 := fxp.Mult(ps1, ps1)
				alp16 := fxp.Round(alp1)
				score := fxp.LMsu(fxp.LMult(alp, sq1), sq, alp16)
				if score > 0 {
					sq = sq1
					alp = alp16
					ix = i1
				}
			}
			score := fxp.LMsu(fxp.LMult(alpk, sq), psk, alp)
			if score > 0 {
				psk = sq
				alpk = alp
				codvec[0] = i0
				codvec[1] = ix
			}
		}
	}

	return codvec
}

func search2I40At11Bits(
	dn []int16,
	rr *[subframeSamples][subframeSamples]int16,
) [pulseCount2]int16 {
	codvec := [pulseCount2]int16{0, 1}
	psk := int16(-1)
	alpk := int16(1)
	for track1 := range len(startPos2I40At11BitsFirst) {
		for track2 := range len(startPos2I40At11BitsSecond) {
			ipos0 := startPos2I40At11BitsFirst[track1]
			ipos1 := startPos2I40At11BitsSecond[track2]
			for i0 := ipos0; i0 < subframeSamples; i0 += codebookStep {
				ps0 := dn[i0]
				alp0 := int32(rr[i0][i0]) << 14
				sq := int16(-1)
				alp := int16(1)
				ix := ipos1
				for i1 := ipos1; i1 < subframeSamples; i1 += codebookStep {
					ps1 := fxp.Add16(ps0, dn[i1])
					alp1 := alp0 + (int32(rr[i1][i1]) << 14) + (int32(rr[i0][i1]) << 15)
					sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
					alp16 := int16((alp1 + 0x8000) >> 16)
					score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
					if score > 0 {
						sq = sq1
						alp = alp16
						ix = i1
					}
				}
				score := ((int32(alpk) * int32(sq)) << 1) - ((int32(psk) * int32(alp)) << 1)
				if score > 0 {
					psk = sq
					alpk = alp
					codvec[0] = i0
					codvec[1] = ix
				}
			}
		}
	}

	return codvec
}

func search3i40(
	dn []int16,
	dn2 []int16,
	rr *[subframeSamples][subframeSamples]int16,
) [3]int16 {
	codvec := [3]int16{0, 1, 2}
	psk := int16(-1)
	alpk := int16(1)

	for track1 := int16(1); track1 < 4; track1 += 2 {
		for track2 := int16(2); track2 < 5; track2 += 2 {
			ipos := [3]int16{0, track1, track2}
			for range 3 {
				for i0 := ipos[0]; i0 < subframeSamples; i0 += codebookStep {
					if dn2[i0] < 0 {
						continue
					}

					ps0 := dn[i0]
					alp0 := int32(rr[i0][i0]) << 14

					sq := int16(-1)
					alp := int16(1)
					ps := int16(0)
					ix := ipos[1]
					for i1 := ipos[1]; i1 < subframeSamples; i1 += codebookStep {
						ps1 := ps0 + dn[i1]
						alp1 := alp0 + (int32(rr[i1][i1]) << 14) + (int32(rr[i0][i1]) << 15)
						sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
						alp16 := int16((alp1 + 0x8000) >> 16)
						score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
						if score > 0 {
							sq = sq1
							ps = ps1
							alp = alp16
							ix = i1
						}
					}
					i1 := ix

					ps0 = ps
					alp0 = int32(alp) << 14
					sq = -1
					alp = 1
					ix = ipos[2]
					for i2 := ipos[2]; i2 < subframeSamples; i2 += codebookStep {
						ps1 := ps0 + dn[i2]
						alp1 := alp0 +
							(int32(rr[i2][i2]) << 12) +
							(int32(rr[i1][i2]) << 13) +
							(int32(rr[i0][i2]) << 13)
						sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
						alp16 := int16((alp1 + 0x8000) >> 16)
						score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
						if score > 0 {
							sq = sq1
							alp = alp16
							ix = i2
						}
					}
					i2 := ix

					score := ((int32(alpk) * int32(sq)) << 1) - ((int32(psk) * int32(alp)) << 1)
					if score > 0 {
						psk = sq
						alpk = alp
						codvec[0] = i0
						codvec[1] = i1
						codvec[2] = i2
					}
				}

				ipos[0], ipos[1], ipos[2] = ipos[2], ipos[0], ipos[1]
			}
		}
	}

	return codvec
}

func search4i40(
	dn []int16,
	dn2 []int16,
	rr *[subframeSamples][subframeSamples]int16,
) [4]int16 {
	codvec := [4]int16{0, 1, 2, 3}
	psk := int16(-1)
	alpk := int16(1)

	for track := int16(3); track < 5; track++ {
		ipos := [4]int16{0, 1, 2, track}
		for range 4 {
			for i0 := ipos[0]; i0 < subframeSamples; i0 += codebookStep {
				if dn2[i0] < 0 {
					continue
				}

				ps0 := dn[i0]
				alp0 := int32(rr[i0][i0]) << 14

				sq := int16(-1)
				alp := int16(1)
				ps := int16(0)
				ix := ipos[1]
				for i1 := ipos[1]; i1 < subframeSamples; i1 += codebookStep {
					ps1 := ps0 + dn[i1]
					alp1 := alp0 + (int32(rr[i1][i1]) << 14) + (int32(rr[i0][i1]) << 15)
					sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
					alp16 := int16((alp1 + 0x8000) >> 16)
					score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
					if score > 0 {
						sq = sq1
						ps = ps1
						alp = alp16
						ix = i1
					}
				}
				i1 := ix

				ps0 = ps
				alp0 = int32(alp) << 14
				sq = -1
				alp = 1
				ix = ipos[2]
				for i2 := ipos[2]; i2 < subframeSamples; i2 += codebookStep {
					ps1 := ps0 + dn[i2]
					alp1 := alp0 +
						(int32(rr[i2][i2]) << 12) +
						(int32(rr[i1][i2]) << 13) +
						(int32(rr[i0][i2]) << 13)
					sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
					alp16 := int16((alp1 + 0x8000) >> 16)
					score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
					if score > 0 {
						sq = sq1
						ps = ps1
						alp = alp16
						ix = i2
					}
				}
				i2 := ix

				ps0 = ps
				alp0 = int32(alp) << 16
				sq = -1
				alp = 1
				ix = ipos[3]
				for i3 := ipos[3]; i3 < subframeSamples; i3 += codebookStep {
					ps1 := ps0 + dn[i3]
					alp1 := alp0 +
						(int32(rr[i3][i3]) << 12) +
						(int32(rr[i2][i3]) << 13) +
						(int32(rr[i1][i3]) << 13) +
						(int32(rr[i0][i3]) << 13)
					sq1 := int16((int32(ps1) * int32(ps1)) >> 15)
					alp16 := int16((alp1 + 0x8000) >> 16)
					score := ((int32(alp) * int32(sq1)) << 1) - ((int32(sq) * int32(alp16)) << 1)
					if score > 0 {
						sq = sq1
						alp = alp16
						ix = i3
					}
				}

				score := ((int32(alpk) * int32(sq)) << 1) - ((int32(psk) * int32(alp)) << 1)
				if score > 0 {
					psk = sq
					alpk = alp
					codvec[0] = i0
					codvec[1] = i1
					codvec[2] = i2
					codvec[3] = ix
				}
			}

			ipos[0], ipos[1], ipos[2], ipos[3] = ipos[3], ipos[0], ipos[1], ipos[2]
		}
	}

	return codvec
}

type pulsePairWeights struct {
	secondSelf  int16
	secondFixed int16
	firstSelf   int16
	firstFixed  int16
	secondTail  int16
	pair        int16
}

type pulsePairSearch struct {
	sq     int16
	alp    int16
	ps     int16
	first  int16
	second int16
}

func newPulsePairSearch(first int16, second int16) pulsePairSearch {
	return pulsePairSearch{
		sq:     -1,
		alp:    1,
		first:  first,
		second: second,
	}
}

func (s *pulsePairSearch) keep(ps int16, alp32 int32, first int16, second int16) {
	sq := fxp.Mult(ps, ps)
	alp := fxp.Round(alp32)
	score := fxp.LMsu(fxp.LMult(s.alp, sq), s.sq, alp)
	if score <= 0 {
		return
	}

	s.sq = sq
	s.ps = ps
	s.alp = alp
	s.first = first
	s.second = second
}

type codebookSearchScore struct {
	correlation int16
	energy      int32
}

func (s *highRateSearch) seedScore(first, second int16) codebookSearchScore {
	ps := fxp.Add16(s.dn[first], s.dn[second])
	alp := fxp.LMult(s.rr[first][first], 2048)
	alp = fxp.LMac(alp, s.rr[second][second], 2048)
	alp = fxp.LMac(alp, s.rr[first][second], 4096)
	return codebookSearchScore{correlation: ps, energy: alp}
}

func (s *highRateSearch) tailCorrelation(fixed []int16, start, step int16, weights pulsePairWeights) [subframeSamples]int16 {
	var tail [subframeSamples]int16
	for target := start; target < subframeSamples; target += step {
		energy := fxp.LMult(s.rr[target][target], weights.secondSelf)
		for _, pos := range fixed {
			energy = fxp.LMac(energy, s.rr[pos][target], weights.secondFixed)
		}
		tail[target] = fxp.Round(energy)
	}
	return tail
}

func (s *highRateSearch) searchPulsePair(
	fixed []int16,
	tracks []int16,
	step int16,
	score codebookSearchScore,
	weights pulsePairWeights,
) pulsePairSearch {
	firstStart, secondStart := tracks[0], tracks[1]
	tail := s.tailCorrelation(fixed, secondStart, step, weights)
	out := newPulsePairSearch(firstStart, secondStart)
	for first := firstStart; first < subframeSamples; first += step {
		ps1 := fxp.Add16(score.correlation, s.dn[first])
		alp1 := fxp.LMac(score.energy, s.rr[first][first], weights.firstSelf)
		for _, pos := range fixed {
			alp1 = fxp.LMac(alp1, s.rr[pos][first], weights.firstFixed)
		}

		for second := secondStart; second < subframeSamples; second += step {
			ps2 := fxp.Add16(ps1, s.dn[second])
			alp2 := fxp.LMac(alp1, tail[second], weights.secondTail)
			alp2 = fxp.LMac(alp2, s.rr[first][second], weights.pair)
			out.keep(ps2, alp2, first, second)
		}
	}
	return out
}

func (s pulsePairSearch) nextScore() codebookSearchScore {
	return codebookSearchScore{correlation: s.ps, energy: fxp.LMult(s.alp, 16384)}
}

func betterCodebookScore(bestSq int16, bestAlp int16, sq int16, alp int16) bool {
	score := fxp.LMsu(fxp.LMult(bestAlp, sq), bestSq, alp)
	return score > 0
}

func rotatePulseTracks(ipos []int16, count int) {
	pos := ipos[1]
	copy(ipos[1:], ipos[2:count])
	ipos[count-1] = pos
}

func (s *highRateSearch) search8i40() [pulseCount8]int16 {
	ipos := s.ipos[:pulseCount8]
	var codvec [pulseCount8]int16
	for i := range codvec {
		codvec[i] = int16(i)
	}
	i0 := s.posMax[ipos[0]]
	psk := int16(-1)
	alpk := int16(1)

	for range mr102Tracks - 1 {
		i1 := s.posMax[ipos[1]]
		seed := s.seedScore(i0, i1)

		fixed2 := [...]int16{i0, i1}
		pair23 := s.searchPulsePair(fixed2[:], ipos[2:4], mr102Step, seed, pulsePairWeights{
			secondSelf:  4096,
			secondFixed: 8192,
			firstSelf:   2048,
			firstFixed:  4096,
			secondTail:  16384,
			pair:        4096,
		})

		fixed4 := [...]int16{i0, i1, pair23.first, pair23.second}
		pair45 := s.searchPulsePair(fixed4[:], ipos[4:6], mr102Step, pair23.nextScore(), pulsePairWeights{
			secondSelf:  4096,
			secondFixed: 8192,
			firstSelf:   1024,
			firstFixed:  2048,
			secondTail:  8192,
			pair:        2048,
		})

		fixed6 := [...]int16{i0, i1, pair23.first, pair23.second, pair45.first, pair45.second}
		pair67 := s.searchPulsePair(fixed6[:], ipos[6:8], mr102Step, pair45.nextScore(), pulsePairWeights{
			secondSelf:  2048,
			secondFixed: 4096,
			firstSelf:   512,
			firstFixed:  1024,
			secondTail:  8192,
			pair:        1024,
		})

		if betterCodebookScore(psk, alpk, pair67.sq, pair67.alp) {
			psk = pair67.sq
			alpk = pair67.alp
			codvec = [pulseCount8]int16{
				i0, i1,
				pair23.first, pair23.second,
				pair45.first, pair45.second,
				pair67.first, pair67.second,
			}
		}

		rotatePulseTracks(ipos, pulseCount8)
	}

	return codvec
}

func (s *highRateSearch) search10i40() [pulseCount10]int16 {
	ipos := s.ipos[:pulseCount10]
	var codvec [pulseCount10]int16
	for i := range codvec {
		codvec[i] = int16(i)
	}
	i0 := s.posMax[ipos[0]]
	psk := int16(-1)
	alpk := int16(1)

	for range codebookTracks - 1 {
		i1 := s.posMax[ipos[1]]
		seed := s.seedScore(i0, i1)

		fixed2 := [...]int16{i0, i1}
		pair23 := s.searchPulsePair(fixed2[:], ipos[2:4], codebookStep, seed, pulsePairWeights{
			secondSelf:  4096,
			secondFixed: 8192,
			firstSelf:   2048,
			firstFixed:  4096,
			secondTail:  16384,
			pair:        4096,
		})

		fixed4 := [...]int16{i0, i1, pair23.first, pair23.second}
		pair45 := s.searchPulsePair(fixed4[:], ipos[4:6], codebookStep, pair23.nextScore(), pulsePairWeights{
			secondSelf:  4096,
			secondFixed: 8192,
			firstSelf:   1024,
			firstFixed:  2048,
			secondTail:  8192,
			pair:        2048,
		})

		fixed6 := [...]int16{i0, i1, pair23.first, pair23.second, pair45.first, pair45.second}
		pair67 := s.searchPulsePair(fixed6[:], ipos[6:8], codebookStep, pair45.nextScore(), pulsePairWeights{
			secondSelf:  2048,
			secondFixed: 4096,
			firstSelf:   512,
			firstFixed:  1024,
			secondTail:  8192,
			pair:        1024,
		})

		fixed8 := [...]int16{i0, i1, pair23.first, pair23.second, pair45.first, pair45.second, pair67.first, pair67.second}
		pair89 := s.searchPulsePair(fixed8[:], ipos[8:10], codebookStep, pair67.nextScore(), pulsePairWeights{
			secondSelf:  2048,
			secondFixed: 4096,
			firstSelf:   256,
			firstFixed:  512,
			secondTail:  4096,
			pair:        512,
		})

		if betterCodebookScore(psk, alpk, pair89.sq, pair89.alp) {
			psk = pair89.sq
			alpk = pair89.alp
			codvec = [pulseCount10]int16{
				i0, i1,
				pair23.first, pair23.second,
				pair45.first, pair45.second,
				pair67.first, pair67.second,
				pair89.first, pair89.second,
			}
		}

		rotatePulseTracks(ipos, pulseCount10)
	}
	return codvec
}

func synthesizeCodebookTarget(codvec []int16, signs []int16, h []int16) [subframeSamples]int16 {
	var y [subframeSamples]int16
	for i := range subframeSamples {
		sum := int32(0)
		for k, pos := range codvec {
			hIndex := i - int(pos)
			if hIndex >= 0 {
				sum = fxp.Add32(sum, fxp.LMult(h[hIndex], signs[k]))
			}
		}
		y[i] = fxp.Round(sum)
	}
	return y
}

func synthesizeMR122CodebookTarget(codvec []int16, signs []int16, h []int16) [subframeSamples]int16 {
	var y [subframeSamples]int16
	for i := range subframeSamples {
		sum := int32(0)
		for k, pos := range codvec {
			hIndex := i - int(pos)
			if hIndex >= 0 {
				sum = fxp.Add32(sum, (int32(h[hIndex])*int32(signs[k]))>>7)
			}
		}
		y[i] = int16((sum + 0x80) >> 8)
	}
	return y
}

func writeCodebookPulse(code []int16, dnSign []int16, pos int16) (int16, bool) {
	if dnSign[pos] > 0 {
		code[pos] = 8191
		return fxp.Max16, true
	}
	code[pos] = -8192
	return fxp.Min16, false
}

func buildCode2i40(
	subframeNumber int16,
	codvec [pulseCount2]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [pulseCount2]int16
	index := int16(0)
	rsign := int16(0)
	trackBase := int(subframeNumber) * codebookTracks
	for k := range pulseCount2 {
		pos := codvec[k]
		posIndex := int16((int32(pos) * 6554) >> 15)
		track := pos - 5*posIndex
		first := trackTable2i40[trackBase+int(track)]

		if k == 0 {
			track = 0
			if first != 0 {
				posIndex = fxp.Add16(posIndex, 64)
			}
		} else {
			track = 1
			posIndex = fxp.Shl16(posIndex, 3)
		}

		sign, positive := writeCodebookPulse(result.code[:], dnSign, pos)
		signs[k] = sign
		if positive {
			rsign = fxp.Add16(rsign, fxp.Shl16(1, track))
		}
		index = fxp.Add16(index, posIndex)
	}

	result.y2 = synthesizeCodebookTarget(codvec[:], signs[:], h)

	result.index = index
	result.sign = rsign
	result.params[0] = index
	result.params[1] = rsign
	result.paramCount = 2
	return result
}

func buildCode2I40At11Bits(
	codvec [pulseCount2]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [pulseCount2]int16
	index := int16(0)
	rsign := int16(0)
	for k := range pulseCount2 {
		pos := codvec[k]
		posIndex := int16((int32(pos) * 6554) >> 15)
		track := pos - 5*posIndex

		switch track {
		case 0:
			track = 1
			posIndex <<= 6
		case 1:
			if k == 0 {
				track = 0
				posIndex <<= 1
			} else {
				track = 1
				posIndex = (posIndex << 6) + 16
			}
		case 2:
			track = 1
			posIndex = (posIndex << 6) + 32
		case 3:
			track = 0
			posIndex = (posIndex << 1) + 1
		case 4:
			track = 1
			posIndex = (posIndex << 6) + 48
		}

		sign, positive := writeCodebookPulse(result.code[:], dnSign, pos)
		signs[k] = sign
		if positive {
			rsign += 1 << track
		}
		index += posIndex
	}

	result.y2 = synthesizeCodebookTarget(codvec[:], signs[:], h)

	result.index = index
	result.sign = rsign
	result.params[0] = index
	result.params[1] = rsign
	result.paramCount = 2
	return result
}

func buildCode3i40(
	codvec [3]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [3]int16
	index := int16(0)
	rsign := int16(0)
	for k := range 3 {
		pos := codvec[k]
		posIndex := int16((int32(pos) * 6554) >> 15)
		track := pos - 5*posIndex

		switch track {
		case 1:
			posIndex <<= 4
		case 2:
			track = 2
			posIndex <<= 8
		case 3:
			track = 1
			posIndex = (posIndex << 4) + 8
		case 4:
			track = 2
			posIndex = (posIndex << 8) + 128
		}

		sign, positive := writeCodebookPulse(result.code[:], dnSign, pos)
		signs[k] = sign
		if positive {
			rsign += 1 << track
		}
		index += posIndex
	}

	result.y2 = synthesizeCodebookTarget(codvec[:], signs[:], h)

	result.index = index
	result.sign = rsign
	result.params[0] = index
	result.params[1] = rsign
	result.paramCount = 2
	return result
}

func buildCode4i40(
	codvec [4]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [4]int16
	index := int16(0)
	rsign := int16(0)
	for k := range 4 {
		pos := codvec[k]
		posIndex := int16((int32(pos) * 6554) >> 15)
		track := pos - 5*posIndex
		posIndex = gray[posIndex]

		switch track {
		case 1:
			posIndex <<= 3
		case 2:
			posIndex <<= 6
		case 3:
			posIndex <<= 10
		case 4:
			track = 3
			posIndex = (posIndex << 10) + 512
		}

		sign, positive := writeCodebookPulse(result.code[:], dnSign, pos)
		signs[k] = sign
		if positive {
			rsign += 1 << track
		}
		index += posIndex
	}

	result.y2 = synthesizeCodebookTarget(codvec[:], signs[:], h)

	result.index = index
	result.sign = rsign
	result.params[0] = index
	result.params[1] = rsign
	result.paramCount = 2
	return result
}

func buildCode8i40(
	codvec [pulseCount8]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [pulseCount8]int16
	var signIndex [mr102Tracks]int16
	var posIndex [pulseCount8]int16
	for i := range mr102Tracks {
		signIndex[i] = -1
		posIndex[i] = -1
	}
	for k := range pulseCount8 {
		pos := codvec[k]
		track := pos & 3
		position := pos >> 2
		pulseSign := int16(0)
		if dnSign[pos] > 0 {
			result.code[pos] = fxp.Add16(result.code[pos], 8191)
			signs[k] = fxp.Max16
		} else {
			result.code[pos] = fxp.Sub16(result.code[pos], 8191)
			signs[k] = fxp.Min16
			pulseSign = 1
		}

		if posIndex[track] < 0 {
			posIndex[track] = position
			signIndex[track] = pulseSign
			continue
		}

		secondSlot := track + mr102Tracks
		if ((pulseSign ^ signIndex[track]) & 1) == 0 {
			if posIndex[track] <= position {
				posIndex[secondSlot] = position
			} else {
				posIndex[secondSlot] = posIndex[track]
				posIndex[track] = position
				signIndex[track] = pulseSign
			}
			continue
		}

		if posIndex[track] <= position {
			posIndex[secondSlot] = posIndex[track]
			posIndex[track] = position
			signIndex[track] = pulseSign
		} else {
			posIndex[secondSlot] = position
		}
	}

	result.y2 = synthesizeCodebookTarget(codvec[:], signs[:], h)

	params := compressCode8i40(signIndex, posIndex)
	result.paramCount = copy(result.params[:], params[:])
	return result
}

func buildCode10i40(
	codvec [pulseCount10]int16,
	dnSign []int16,
	h []int16,
) encoderFixedCodebookAnalysis {
	var result encoderFixedCodebookAnalysis

	var signs [pulseCount10]int16
	var params [pulseCount10]int16
	for i := range codebookTracks {
		params[i] = -1
	}
	for k := range pulseCount10 {
		pos := codvec[k]
		position := int16((int32(pos) * 6554) >> 15)
		track := pos - 5*position
		index := position
		if dnSign[pos] > 0 {
			result.code[pos] = fxp.Add16(result.code[pos], 4096)
			signs[k] = 8192
		} else {
			result.code[pos] = fxp.Sub16(result.code[pos], 4096)
			signs[k] = -8192
			index += 8
		}

		if params[track] < 0 {
			params[track] = index
			continue
		}

		if ((index ^ params[track]) & 8) == 0 {
			if params[track] <= index {
				params[track+codebookTracks] = index
			} else {
				params[track+codebookTracks] = params[track]
				params[track] = index
			}
			continue
		}

		if (params[track] & 7) <= (index & 7) {
			params[track+codebookTracks] = params[track]
			params[track] = index
		} else {
			params[track+codebookTracks] = index
		}
	}

	result.y2 = synthesizeMR122CodebookTarget(codvec[:], signs[:], h)

	for i := range params {
		params[i] = quantizePulsePosition(params[i], i)
	}
	result.paramCount = copy(result.params[:], params[:])
	return result
}

func quantizePulsePosition(index int16, pulse int) int16 {
	if pulse < codebookTracks {
		return (index & 8) | gray[index&7]
	}
	return gray[index&7]
}

func compressCode8i40(signIndex [mr102Tracks]int16, posIndex [pulseCount8]int16) [7]int16 {
	var params [7]int16
	copy(params[:mr102Tracks], signIndex[:])
	params[4] = compress10(posIndex[0], posIndex[4], posIndex[1])
	params[5] = compress10(posIndex[2], posIndex[6], posIndex[5])

	ib := posIndex[7] >> 1
	ia := posIndex[3] >> 1
	if ib&1 == 1 {
		ia = 4 - ia
	}
	ib *= 5
	ib += ia
	ib <<= 5
	ib += 12
	ic := int16((int32(ib) * 1311) >> 15)
	params[6] = (ic << 2) + (posIndex[3] & 1) + ((posIndex[7] & 1) << 1)
	return params
}

func compress10(posA, posB, posC int16) int16 {
	ia := posA >> 1
	ib := (posB >> 1) * 5
	ic := (posC >> 1) * 25
	index := (ia + ib + ic) << 3
	index += (posA & 1) + ((posB & 1) << 1) + ((posC & 1) << 2)
	return index
}
