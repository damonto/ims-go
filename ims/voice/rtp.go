package voice

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	rtpHeaderSize          = 12
	rtpVersion             = 2
	rtpVersionShift        = 6
	rtpPaddingFlag         = 0x20
	rtpExtensionFlag       = 0x10
	rtpCSRCCountMask       = 0x0f
	rtpCSRCSize            = 4
	rtpExtensionHeaderSize = 4
	rtpExtensionWordSize   = 4
	rtpPayloadTypeMask     = 0x7f
	rtpPayloadTypeMax      = 127
	rtpMarkerFlag          = 0x80

	rtcpRRPacketType             = 201
	rtcpSRPacketType             = 200
	rtcpSDESPacketType           = 202
	rtcpSDESCNAMEItem            = 1
	rtcpReceiverReportWordLength = 1
	rtcpSDESReportCount          = 1
	rtcpSSRCFallback             = 1
	rtcpCNAMEMaxLen              = 255
	rtcpSDESChunkHeaderSize      = 4
	rtcpSDESItemHeaderSize       = 2
	rtcpSDESEndSize              = 1
	rtcpWordSize                 = 4
	rtcpNTPUnixOffset            = 2208988800

	AMRNoModeRequest = 15

	amrCMRShift          = 4
	amrCMRMax            = 15
	amrToCFollowFlag     = 0x80
	amrToCFrameTypeShift = 3
	amrToCFrameTypeMask  = 0x0f
	amrToCQualityFlag    = 0x04
	amrToCReservedBits   = 0x03
	amrNoDataFrameType   = 15
	amrWBNoDataFrameType = 15
	amrWBSpeechLostType  = 14
	amrCMRBits           = 4
	amrToCPaddingBits    = 2
	amrToCBits           = bitsPerByte - amrToCPaddingBits

	evsHeaderHFlag     = 0x80
	evsHeaderFFlag     = 0x40
	evsHeaderAMRWBIO   = 0x20
	evsHeaderQuality   = 0x10
	evsHeaderFrameMask = 0x0f
	evsSpeechLostType  = 14
	evsNoDataType      = 15

	bitsPerByte = 8
)

var (
	amrFrameBits   = []int{95, 103, 118, 134, 148, 159, 204, 244, 39}
	amrWBFrameBits = []int{132, 177, 253, 285, 317, 365, 397, 461, 477, 40}
	evsFrameBits   = []int{56, 144, 160, 192, 264, 328, 488, 640, 960, 1280, 1920, 2560, 48, 0, 0, 0}
)

type RTPPacket struct {
	PayloadType    int
	SequenceNumber uint16
	Timestamp      uint32
	SSRC           uint32
	Marker         bool
	Payload        []byte
}

type AMRPayload struct {
	CMR    int
	Frames []AMRFrame
}

// AMRPayloadCodec marshals AMR RTP payloads with negotiated media context.
type AMRPayloadCodec struct {
	Media NegotiatedMedia
}

type AMRFrame struct {
	FrameType int
	Quality   bool
	Data      []byte
}

// AMRToCEntry is one AMR RTP table-of-contents entry.
type AMRToCEntry struct {
	Follow    bool
	FrameType int
	Quality   bool
}

// EVSPayloadCodec marshals EVS payloads using the negotiated hf-only setting.
type EVSPayloadCodec struct {
	HeaderFullOnly bool
}

// EVSCMR is one Header-Full codec mode request.
type EVSCMR struct {
	Type int
	Mode int
}

// EVSPayload contains the EVS frames carried by one RTP payload.
type EVSPayload struct {
	CMR        *EVSCMR
	HeaderFull bool
	Frames     []EVSFrame
}

// EVSFrame contains one EVS Native or AMR-WB IO access unit without RTP headers.
type EVSFrame struct {
	FrameType int
	Quality   bool
	AMRWBIO   bool
	Data      []byte
}

// MarshalBinary returns one RTP packet.
func (p RTPPacket) MarshalBinary() ([]byte, error) {
	return p.AppendBinary(nil)
}

// AppendBinary appends one RTP packet to dst.
func (p RTPPacket) AppendBinary(dst []byte) ([]byte, error) {
	if p.PayloadType < 0 || p.PayloadType > rtpPayloadTypeMax {
		return nil, fmt.Errorf("marshaling RTP packet: payload type %d is outside 0..%d", p.PayloadType, rtpPayloadTypeMax)
	}
	offset := len(dst)
	dst = append(dst, make([]byte, rtpHeaderSize+len(p.Payload))...)
	out := dst[offset:]
	out[0] = rtpVersion << rtpVersionShift
	out[1] = byte(p.PayloadType)
	if p.Marker {
		out[1] |= rtpMarkerFlag
	}
	binary.BigEndian.PutUint16(out[2:4], p.SequenceNumber)
	binary.BigEndian.PutUint32(out[4:8], p.Timestamp)
	binary.BigEndian.PutUint32(out[8:12], p.SSRC)
	copy(out[rtpHeaderSize:], p.Payload)
	return dst, nil
}

// UnmarshalBinary fills p from one RTP packet.
func (p *RTPPacket) UnmarshalBinary(data []byte) error {
	if len(data) < rtpHeaderSize {
		return errors.New("unmarshaling RTP packet: packet is too short")
	}
	if version := data[0] >> rtpVersionShift; version != rtpVersion {
		return fmt.Errorf("unmarshaling RTP packet: unsupported version %d", version)
	}
	hasPadding := data[0]&rtpPaddingFlag != 0
	hasExtension := data[0]&rtpExtensionFlag != 0
	csrcCount := int(data[0] & rtpCSRCCountMask)
	offset := rtpHeaderSize + csrcCount*rtpCSRCSize
	if offset > len(data) {
		return errors.New("unmarshaling RTP packet: csrc list is truncated")
	}
	if hasExtension {
		if offset+rtpExtensionHeaderSize > len(data) {
			return errors.New("unmarshaling RTP packet: extension header is truncated")
		}
		extensionWords := int(binary.BigEndian.Uint16(data[offset+2 : offset+rtpExtensionHeaderSize]))
		offset += rtpExtensionHeaderSize + extensionWords*rtpExtensionWordSize
		if offset > len(data) {
			return errors.New("unmarshaling RTP packet: extension payload is truncated")
		}
	}
	end := len(data)
	if hasPadding {
		padding := int(data[len(data)-1])
		if padding == 0 || padding > len(data)-offset {
			return errors.New("unmarshaling RTP packet: padding is invalid")
		}
		end -= padding
	}
	*p = RTPPacket{
		PayloadType:    int(data[1] & rtpPayloadTypeMask),
		SequenceNumber: binary.BigEndian.Uint16(data[2:4]),
		Timestamp:      binary.BigEndian.Uint32(data[4:8]),
		SSRC:           binary.BigEndian.Uint32(data[8:12]),
		Marker:         data[1]&rtpMarkerFlag != 0,
		Payload:        append(p.Payload[:0], data[offset:end]...),
	}
	return nil
}

func randomRTCPSSRC() uint32 {
	var data [4]byte
	_, _ = rand.Read(data[:])
	if ssrc := binary.BigEndian.Uint32(data[:]); ssrc != 0 {
		return ssrc
	}
	return rtcpSSRCFallback
}

func buildRTCPReceiverReport(ssrc uint32, cname string) []byte {
	return buildRTCPReceiverReportWithBlock(ssrc, cname, nil)
}

func buildRTCPReceiverReportWithBlock(ssrc uint32, cname string, block []byte) []byte {
	if ssrc == 0 {
		ssrc = rtcpSSRCFallback
	}
	cname = strings.TrimSpace(cname)
	if len(cname) > rtcpCNAMEMaxLen {
		cname = cname[:rtcpCNAMEMaxLen]
	}
	if cname == "" {
		cname = "ims-go"
	}

	reportCount := 0
	if len(block) == 24 {
		reportCount = 1
	}
	rr := make([]byte, 8+24*reportCount)
	rr[0] = rtpVersion << rtpVersionShift
	rr[0] |= byte(reportCount)
	rr[1] = rtcpRRPacketType
	binary.BigEndian.PutUint16(rr[2:4], uint16(len(rr)/rtcpWordSize-1))
	binary.BigEndian.PutUint32(rr[4:8], ssrc)
	copy(rr[8:], block)

	return appendRTCPSourceDescription(rr, ssrc, cname)
}

func buildRTCPSenderReport(ssrc uint32, cname string, now time.Time, timestamp, packets, octets uint32, block []byte) []byte {
	if ssrc == 0 {
		ssrc = rtcpSSRCFallback
	}
	ntp := now.Sub(time.Unix(0, 0))
	seconds := uint64(ntp/time.Second) + rtcpNTPUnixOffset
	frac := uint64((ntp % time.Second) * (1 << 32) / time.Second)
	reportCount := 0
	if len(block) == 24 {
		reportCount = 1
	}
	sr := make([]byte, 28+24*reportCount)
	sr[0] = rtpVersion << rtpVersionShift
	sr[0] |= byte(reportCount)
	sr[1] = rtcpSRPacketType
	binary.BigEndian.PutUint16(sr[2:4], uint16(len(sr)/rtcpWordSize-1))
	binary.BigEndian.PutUint32(sr[4:8], ssrc)
	binary.BigEndian.PutUint32(sr[8:12], uint32(seconds))
	binary.BigEndian.PutUint32(sr[12:16], uint32(frac))
	binary.BigEndian.PutUint32(sr[16:20], timestamp)
	binary.BigEndian.PutUint32(sr[20:24], packets)
	binary.BigEndian.PutUint32(sr[24:28], octets)
	copy(sr[28:], block)
	return appendRTCPSourceDescription(sr, ssrc, cname)
}

func appendRTCPSourceDescription(report []byte, ssrc uint32, cname string) []byte {
	cname = strings.TrimSpace(cname)
	if len(cname) > rtcpCNAMEMaxLen {
		cname = cname[:rtcpCNAMEMaxLen]
	}
	if cname == "" {
		cname = "ims-go"
	}
	sdesLen := rtcpSDESChunkHeaderSize + rtcpSDESItemHeaderSize + len(cname) + rtcpSDESEndSize
	for sdesLen%rtcpWordSize != 0 {
		sdesLen++
	}
	sdes := make([]byte, rtcpWordSize+sdesLen)
	sdes[0] = (rtpVersion << rtpVersionShift) | rtcpSDESReportCount
	sdes[1] = rtcpSDESPacketType
	binary.BigEndian.PutUint16(sdes[2:4], uint16(len(sdes)/rtcpWordSize-1))
	binary.BigEndian.PutUint32(sdes[4:8], ssrc)
	sdes[8] = rtcpSDESCNAMEItem
	sdes[9] = byte(len(cname))
	copy(sdes[10:], cname)

	out := make([]byte, 0, len(report)+len(sdes))
	out = append(out, report...)
	out = append(out, sdes...)
	return out
}

// Marshal builds one AMR RTP payload.
func (c AMRPayloadCodec) Marshal(p AMRPayload) ([]byte, error) {
	return c.Append(nil, p)
}

// Append appends one AMR RTP payload to dst and returns the extended buffer.
// It reuses dst's backing array when enough capacity is available.
func (c AMRPayloadCodec) Append(dst []byte, p AMRPayload) ([]byte, error) {
	mediaCodec := normalizedAMRCodec(c.Media.Codec)
	if mediaCodec != CodecAMR && mediaCodec != CodecAMRWB {
		return nil, fmt.Errorf("marshaling AMR payload: media codec is %s", c.Media.Codec)
	}
	if c.Media.OctetAlign {
		return appendAMROctetAligned(dst, mediaCodec, p)
	}
	return appendAMRBandwidthEfficient(dst, mediaCodec, p)
}

// Unmarshal parses one AMR RTP payload and returns independently owned frame data.
func (c AMRPayloadCodec) Unmarshal(data []byte) (AMRPayload, error) {
	var payload AMRPayload
	err := c.UnmarshalInto(&payload, data)
	return payload, err
}

// UnmarshalInto parses one AMR RTP payload into dst. It reuses dst.Frames up to
// its capacity and each slot's Data buffer when it fits. The Data buffers must
// be disjoint from one another and from data. A successful call may overwrite
// slices retained from a prior call. On error, dst and its buffers are unchanged.
func (c AMRPayloadCodec) UnmarshalInto(dst *AMRPayload, data []byte) error {
	if dst == nil {
		return errors.New("unmarshaling AMR payload: nil destination")
	}
	mediaCodec := normalizedAMRCodec(c.Media.Codec)
	if mediaCodec != CodecAMR && mediaCodec != CodecAMRWB {
		return fmt.Errorf("unmarshaling AMR payload: media codec is %s", c.Media.Codec)
	}
	if c.Media.OctetAlign {
		return unmarshalAMROctetAligned(dst, mediaCodec, data)
	}
	return unmarshalAMRBandwidthEfficient(dst, mediaCodec, data)
}

func unmarshalAMROctetAligned(dst *AMRPayload, codec AudioCodec, payload []byte) error {
	if len(payload) < 2 {
		return errors.New("unmarshaling AMR octet-aligned payload: payload is too short")
	}
	// The table of contents comes before all speech data. Validate the
	// complete packet before resizing or overwriting caller-owned buffers.
	offset := 1
	var speechBytes uint64
	for {
		if offset >= len(payload) {
			return errors.New("unmarshaling AMR octet-aligned payload: table of contents is truncated")
		}
		var toc AMRToCEntry
		if err := toc.UnmarshalBinary(payload[offset : offset+1]); err != nil {
			return err
		}
		offset++
		frameBytes, err := amrFrameBytes(codec, toc.FrameType)
		if err != nil {
			return fmt.Errorf("unmarshaling AMR octet-aligned payload: %w", err)
		}
		speechBytes += uint64(frameBytes)
		if !toc.Follow {
			break
		}
	}
	if speechBytes > uint64(len(payload)-offset) {
		return errors.New("unmarshaling AMR octet-aligned payload: speech data is truncated")
	}
	frames := resizeAMRFrames(dst.Frames, offset-1)
	for i := range frames {
		toc := amrToCFromOctet(payload[i+1])
		size, _ := amrFrameBytes(codec, toc.FrameType)
		end := offset + size
		copy(prepareAMRFrame(&frames[i], toc, size), payload[offset:end])
		offset = end
	}
	*dst = AMRPayload{CMR: int(payload[0] >> amrCMRShift), Frames: frames}
	return nil
}

func resizeAMRFrames(frames []AMRFrame, count int) []AMRFrame {
	// Retain data buffers for frames past the last packet's length.
	frames = frames[:cap(frames)]
	if count > len(frames) {
		frames = slices.Grow(frames, count-len(frames))
	}
	return frames[:count]
}

func prepareAMRFrame(frame *AMRFrame, toc AMRToCEntry, size int) []byte {
	frame.FrameType, frame.Quality = toc.FrameType, toc.Quality
	if frame.Data == nil || cap(frame.Data) < size {
		frame.Data = make([]byte, size)
	} else {
		frame.Data = frame.Data[:size]
	}
	return frame.Data
}

func appendAMROctetAligned(dst []byte, codec AudioCodec, payload AMRPayload) ([]byte, error) {
	cmr, _, err := validateAMRPayloadFrames(codec, payload, "marshaling AMR octet-aligned payload")
	if err != nil {
		return nil, err
	}
	dst = append(dst, byte(cmr<<amrCMRShift))
	for i, frame := range payload.Frames {
		toc := AMRToCEntry{
			Follow:    i < len(payload.Frames)-1,
			FrameType: frame.FrameType,
			Quality:   frame.Quality,
		}
		dst = append(dst, toc.octet())
	}
	for _, frame := range payload.Frames {
		dst = append(dst, frame.Data...)
	}
	return dst, nil
}

func unmarshalAMRBandwidthEfficient(dst *AMRPayload, codec AudioCodec, payload []byte) error {
	reader := bitReader{data: payload}
	cmr, ok := reader.readBits(amrCMRBits)
	if !ok {
		return errors.New("unmarshaling AMR bandwidth-efficient payload: cmr is truncated")
	}
	tocReader := reader
	var frameCount int
	var speechBits uint64
	for {
		bits, ok := reader.readBits(amrToCBits)
		if !ok {
			return errors.New("unmarshaling AMR bandwidth-efficient payload: table of contents is truncated")
		}
		toc := amrToCFromOctet(bits << amrToCPaddingBits)
		frameBits, err := amrFrameBitLen(codec, toc.FrameType)
		if err != nil {
			return fmt.Errorf("unmarshaling AMR bandwidth-efficient payload: %w", err)
		}
		frameCount++
		speechBits += uint64(frameBits)
		if !toc.Follow {
			break
		}
	}
	if speechBits > reader.remainingBits() {
		return errors.New("unmarshaling AMR bandwidth-efficient payload: speech data is truncated")
	}
	// Replay only the validated table so malformed input cannot overwrite dst.
	frames := resizeAMRFrames(dst.Frames, frameCount)
	for i := range frames {
		toc := amrToCFromOctet(tocReader.readOctetBits(amrToCBits) << amrToCPaddingBits)
		frameBits, _ := amrFrameBitLen(codec, toc.FrameType)
		reader.readBytes(prepareAMRFrame(&frames[i], toc, bytesForBits(frameBits)), frameBits)
	}
	*dst = AMRPayload{CMR: int(cmr), Frames: frames}
	return nil
}

func appendAMRBandwidthEfficient(dst []byte, codec AudioCodec, payload AMRPayload) ([]byte, error) {
	const context = "marshaling AMR bandwidth-efficient payload"
	cmr, speechBits, err := validateAMRPayloadFrames(codec, payload, context)
	if err != nil {
		return nil, err
	}
	bitLen := amrCMRBits + uint64(len(payload.Frames))*amrToCBits + speechBits
	byteLen := (bitLen + bitsPerByte - 1) / bitsPerByte
	if byteLen > uint64(math.MaxInt-len(dst)) {
		return nil, fmt.Errorf("%s: output length overflows int", context)
	}
	out := slices.Grow(dst, int(byteLen))[:len(dst)+int(byteLen)]
	writer := bitWriter{data: out[len(dst):]}
	writer.writeBits(byte(cmr), amrCMRBits)
	for i, frame := range payload.Frames {
		toc := AMRToCEntry{
			Follow:    i < len(payload.Frames)-1,
			FrameType: frame.FrameType,
			Quality:   frame.Quality,
		}
		writer.writeBits(toc.octet()>>amrToCPaddingBits, amrToCBits)
	}
	for _, frame := range payload.Frames {
		frameBits, _ := amrFrameBitLen(codec, frame.FrameType)
		writer.writeBytes(frame.Data, frameBits)
	}
	return out, nil
}

func validateAMRPayloadFrames(codec AudioCodec, payload AMRPayload, context string) (int, uint64, error) {
	if len(payload.Frames) == 0 {
		return 0, 0, fmt.Errorf("%s: at least one frame is required", context)
	}
	cmr := payload.CMR
	if cmr < 0 {
		cmr = AMRNoModeRequest
	}
	if cmr > amrCMRMax {
		return 0, 0, fmt.Errorf("%s: cmr %d is outside 0..%d", context, cmr, amrCMRMax)
	}
	var speechBits uint64
	for _, frame := range payload.Frames {
		frameBits, err := amrFrameBitLen(codec, frame.FrameType)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", context, err)
		}
		frameBytes := bytesForBits(frameBits)
		if len(frame.Data) != frameBytes {
			return 0, 0, fmt.Errorf("%s: frame type %d has %d bytes, want %d", context, frame.FrameType, len(frame.Data), frameBytes)
		}
		speechBits += uint64(frameBits)
	}
	return cmr, speechBits, nil
}

// AppendBinary appends one AMR RTP ToC byte to dst.
func (e AMRToCEntry) AppendBinary(dst []byte) ([]byte, error) {
	if e.FrameType < 0 || e.FrameType > amrToCFrameTypeMask {
		return nil, fmt.Errorf("marshaling AMR ToC entry: frame type %d is outside 0..%d", e.FrameType, amrToCFrameTypeMask)
	}
	return append(dst, e.octet()), nil
}

// Both RTP payload formats use the same six ToC bits. Octet-aligned mode
// adds two padding bits (RFC 4867 sections 4.3.2 and 4.4.2).
func (e AMRToCEntry) octet() byte {
	toc := byte(e.FrameType << amrToCFrameTypeShift)
	if e.Follow {
		toc |= amrToCFollowFlag
	}
	if e.Quality {
		toc |= amrToCQualityFlag
	}
	return toc
}

// MarshalBinary returns one AMR RTP ToC byte.
func (e AMRToCEntry) MarshalBinary() ([]byte, error) {
	return e.AppendBinary(nil)
}

// UnmarshalBinary decodes one AMR RTP ToC byte.
func (e *AMRToCEntry) UnmarshalBinary(data []byte) error {
	if len(data) != 1 {
		return fmt.Errorf("unmarshaling AMR ToC entry: byte count %d, want 1", len(data))
	}
	toc := data[0]
	if toc&amrToCReservedBits != 0 {
		return errors.New("unmarshaling AMR ToC entry: reserved bits are set")
	}
	*e = amrToCFromOctet(toc)
	return nil
}

func amrToCFromOctet(toc byte) AMRToCEntry {
	return AMRToCEntry{
		Follow:    toc&amrToCFollowFlag != 0,
		FrameType: int((toc >> amrToCFrameTypeShift) & amrToCFrameTypeMask),
		Quality:   toc&amrToCQualityFlag != 0,
	}
}

// MarshalBinary returns one EVS RTP payload using the default compact/header-full rules.
func (p EVSPayload) MarshalBinary() ([]byte, error) {
	return (EVSPayloadCodec{}).Marshal(p)
}

// AppendBinary appends one EVS RTP payload using the default compact/header-full rules.
func (p EVSPayload) AppendBinary(dst []byte) ([]byte, error) {
	return (EVSPayloadCodec{}).Append(dst, p)
}

// UnmarshalBinary decodes one EVS RTP payload using the default compact/header-full rules.
func (p *EVSPayload) UnmarshalBinary(payload []byte) error {
	decoded, err := (EVSPayloadCodec{}).Unmarshal(payload)
	if err != nil {
		return err
	}
	*p = decoded
	return nil
}

func amrFrameBytes(codec AudioCodec, frameType int) (int, error) {
	bits, err := amrFrameBitLen(codec, frameType)
	if err != nil {
		return 0, err
	}
	return bytesForBits(bits), nil
}

func amrFrameBitLen(codec AudioCodec, frameType int) (int, error) {
	switch codec {
	case CodecAMR:
		if frameType == amrNoDataFrameType {
			return 0, nil
		}
		if frameType >= 0 && frameType < len(amrFrameBits) {
			return amrFrameBits[frameType], nil
		}
	case CodecAMRWB:
		if frameType == amrWBSpeechLostType || frameType == amrWBNoDataFrameType {
			return 0, nil
		}
		if frameType >= 0 && frameType < len(amrWBFrameBits) {
			return amrWBFrameBits[frameType], nil
		}
	default:
		return 0, fmt.Errorf("unsupported codec %q", codec)
	}
	return 0, fmt.Errorf("frame type %d is not supported for %s", frameType, codec)
}

func evsFrameBytes(frameType int) (int, error) {
	bits, err := evsFrameBitLen(frameType)
	if err != nil {
		return 0, err
	}
	return bytesForBits(bits), nil
}

func evsFrameBitLen(frameType int) (int, error) {
	if frameType < 0 || frameType >= len(evsFrameBits) {
		return 0, fmt.Errorf("frame type %d is not defined for EVS", frameType)
	}
	if frameType == 13 {
		return 0, fmt.Errorf("frame type %d is reserved for EVS", frameType)
	}
	return evsFrameBits[frameType], nil
}

func normalizedAMRCodec(codec AudioCodec) AudioCodec {
	if codec == CodecAMR || codec == CodecAMRWB {
		return codec
	}
	name := strings.TrimSpace(string(codec))
	if strings.EqualFold(name, "AMR") {
		return CodecAMR
	}
	if strings.EqualFold(name, "AMR-WB") || strings.EqualFold(name, "AMRWB") {
		return CodecAMRWB
	}
	return codec
}

func bytesForBits(bits int) int {
	return (bits + bitsPerByte - 1) / bitsPerByte
}

type bitReader struct {
	data []byte
	pos  uint64
}

func (r *bitReader) remainingBits() uint64 {
	return uint64(len(r.data))*bitsPerByte - r.pos
}

// readBits reads 1 to 8 bits in MSB-first order.
func (r *bitReader) readBits(n int) (byte, bool) {
	if n < 1 || n > bitsPerByte || uint64(n) > r.remainingBits() {
		return 0, false
	}
	return r.readOctetBits(n), true
}

// readOctetBits reads up to one octet after the bit count has been validated.
func (r *bitReader) readOctetBits(n int) byte {
	offset, shift := int(r.pos/bitsPerByte), int(r.pos%bitsPerByte)
	value := r.data[offset] << shift
	if shift+n > bitsPerByte {
		value |= r.data[offset+1] >> (bitsPerByte - shift)
	}
	r.pos += uint64(n)
	return value >> (bitsPerByte - n)
}

// readBytes reads speech data after its length has been validated.
func (r *bitReader) readBytes(dst []byte, bits int) {
	count := bits / bitsPerByte
	offset, shift := int(r.pos/bitsPerByte), int(r.pos%bitsPerByte)
	if shift == 0 {
		copy(dst[:count], r.data[offset:offset+count])
	} else if count != 0 {
		src := r.data[offset : offset+count+1]
		for i := range dst[:count] {
			dst[i] = src[i]<<shift | src[i+1]>>(bitsPerByte-shift)
		}
	}
	r.pos += uint64(count) * bitsPerByte
	if tail := bits % bitsPerByte; tail != 0 {
		dst[count] = r.readOctetBits(tail) << (bitsPerByte - tail)
	}
}

type bitWriter struct {
	data []byte
	pos  uint64
}

func (w *bitWriter) writeBits(value byte, n int) {
	offset, shift := int(w.pos/bitsPerByte), int(w.pos%bitsPerByte)
	value <<= bitsPerByte - n
	if shift == 0 {
		w.data[offset] = value
	} else {
		w.data[offset] |= value >> shift
	}
	if shift+n > bitsPerByte {
		w.data[offset+1] = value << (bitsPerByte - shift)
	}
	w.pos += uint64(n)
}

func (w *bitWriter) writeBytes(src []byte, bits int) {
	count := bits / bitsPerByte
	if count != 0 {
		offset, shift := int(w.pos/bitsPerByte), int(w.pos%bitsPerByte)
		if shift == 0 {
			copy(w.data[offset:offset+count], src[:count])
		} else {
			dst := w.data[offset : offset+count+1]
			carry := dst[0]
			for i, octet := range src[:count] {
				dst[i] = carry | octet>>shift
				carry = octet << (bitsPerByte - shift)
			}
			dst[count] = carry
		}
		w.pos += uint64(count) * bitsPerByte
	}
	if tail := bits % bitsPerByte; tail != 0 {
		w.writeBits(src[count]>>(bitsPerByte-tail), tail)
	}
}
