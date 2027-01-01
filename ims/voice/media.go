package voice

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"time"
)

// A mediaFlow owns the transport and peer used by one packet callback.
// A reserved transport has a zero key until its peer is configured.
type mediaFlow struct {
	transport   MediaTransport
	key         mediaResourceKey
	configuring bool
}

// A factory may return the current handle again. Interface equality is safe
// only for comparable handles, including the usual pointer implementations.
func (flow *mediaFlow) owns(transport MediaTransport) bool {
	return flow != nil && transport != nil && reflect.ValueOf(transport).Comparable() && flow.transport == transport
}

type mediaResourceKey struct {
	localPort      int
	remoteIP       string
	remotePort     int
	remoteRTCPIP   string
	remoteRTCPPort int
	rtcpMux        bool
	profile        string
}

func newMediaResourceKey(localPort int, media NegotiatedMedia) mediaResourceKey {
	return mediaResourceKey{
		localPort:      localPort,
		remoteIP:       media.RemoteIP.String(),
		remotePort:     media.RemotePort,
		remoteRTCPIP:   media.RemoteRTCPIP.String(),
		remoteRTCPPort: media.RemoteRTCPPort,
		rtcpMux:        media.RTCPMux,
		profile:        media.Profile,
	}
}

func (c *Call) resetMediaQoSLocked() {
	c.localQoSStatus = qosStatusNone
	c.qosMediaResource = mediaResourceKey{}
	c.invalidateMediaBearerLocked()
}

func (c *Call) setMediaFlowLocked(flow *mediaFlow) {
	c.stopMediaWatchLocked()
	c.mediaFlow = flow
	if flow == nil || flow.key == (mediaResourceKey{}) || c.qosMediaResource != flow.key {
		c.resetMediaQoSLocked()
	}
}

func (c *Call) openEarlyMedia(ctx context.Context, answer sdpOffer) error {
	answerMedia, ok := c.negotiateInviteAnswer(answer)
	if !ok {
		return errors.New("handling provisional call answer: no compatible codec")
	}
	if err := c.acceptRemotePayloadMappings(answer); err != nil {
		return fmt.Errorf("handling provisional call answer: %w", err)
	}
	c.mu.Lock()
	c.media = answerMedia
	c.mu.Unlock()
	if err := c.openMedia(ctx); err != nil {
		return err
	}
	c.stopRingbackTimer()
	c.startMediaInactivityWatch()
	c.setState(CallStateEarlyMedia, "")
	return nil
}

func (c *Call) closeMedia() error {
	c.mu.Lock()
	transport := c.detachMediaLocked()
	c.mu.Unlock()
	if transport == nil {
		return nil
	}
	return transport.Close()
}

func (c *Call) detachMediaLocked() MediaTransport {
	flow := c.mediaFlow
	c.setMediaFlowLocked(nil)
	if flow == nil {
		return nil
	}
	return flow.transport
}

func (c *Call) mediaTransport(action callAction) (MediaTransport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, fmt.Errorf("%s: call is closed", action)
	}
	if c.mediaFlow == nil {
		return nil, fmt.Errorf("%s: media transport is not configured", action)
	}
	if action == callActionWriteRTCP && !c.mediaBearerReadyLocked() {
		return nil, errMediaBearerUnavailable
	}
	return c.mediaFlow.transport, nil
}

func (c *Call) prepareMedia(ctx context.Context) error {
	c.mu.Lock()
	if c.mediaFlow != nil {
		c.mu.Unlock()
		return nil
	}
	localPort := c.localPort
	media := c.media
	localSDP := append([]byte(nil), c.localSDP...)
	c.mu.Unlock()

	if c.endpoint.cfg.PrepareMedia == nil {
		return nil
	}
	transport, err := c.endpoint.cfg.PrepareMedia(ctx, MediaConfig{
		LocalPort:        localPort,
		LocalDescription: descriptionFromLocalSDP(localSDP),
		Media:            cloneNegotiatedMedia(media),
	})
	if err != nil {
		return fmt.Errorf("preparing call media: %w", err)
	}
	if transport == nil {
		return nil
	}
	c.mu.Lock()
	current := c.mediaFlow
	if current == nil && !c.closed && c.state != CallStateEnding {
		c.setMediaFlowLocked(&mediaFlow{transport: transport})
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	if !current.owns(transport) {
		if err := transport.Close(); err != nil {
			return fmt.Errorf("closing prepared call media: %w", err)
		}
	}
	return nil
}

func (c *Call) openMedia(ctx context.Context) error {
	c.mu.Lock()
	media := c.media
	localSDP := append([]byte(nil), c.localSDP...)
	c.mu.Unlock()
	if err := c.configureMedia(ctx, localSDP, media); err != nil {
		return err
	}
	if c.endpoint.cfg.WaitMediaBearer != nil {
		if err := c.confirmMediaResources(ctx, media); err != nil {
			return err
		}
	}
	c.endpoint.emitMedia(c, media)
	return nil
}

// Rejecting an UPDATE or re-INVITE must preserve the current media flow
// (RFC 3264 §4). Check the candidate bearer before moving the transport
// or retiring the old bearer watcher.
func (c *Call) applyRemoteMedia(ctx context.Context, answer []byte, media NegotiatedMedia) error {
	c.mu.Lock()
	key := newMediaResourceKey(c.localPort, media)
	generation := c.mediaGeneration
	wait := c.endpoint.cfg.WaitMediaBearer != nil && (c.qosMediaResource != key || c.bearerLost == nil)
	c.mu.Unlock()

	var lost <-chan struct{}
	if wait {
		var err error
		lost, err = c.waitMediaResources(ctx, answer, media)
		if err != nil {
			return err
		}
	}
	c.mu.Lock()
	stale := c.closed || c.state == CallStateEnding || generation != c.mediaGeneration
	current := c.bearerLost
	c.mu.Unlock()
	if stale {
		return errors.New("updating call media: media transport changed")
	}
	if bearerStatus(lost) != nil || !wait && bearerStatus(current) != nil {
		return errMediaBearerUnavailable
	}
	if err := c.configureMedia(ctx, answer, media); err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed || c.state == CallStateEnding {
		c.mu.Unlock()
		return errors.New("updating call media: call ended")
	}
	c.media = media
	var stop chan struct{}
	if lost != nil {
		c.invalidateMediaBearerLocked()
		c.qosMediaResource = key
		c.localQoSStatus = qosStatusSendRecv
		stop = make(chan struct{})
		c.bearerLost, c.bearerStop = lost, stop
	}
	c.mu.Unlock()
	if lost != nil {
		if err := c.watchMediaBearer(lost, stop); err != nil {
			return err
		}
	}
	c.endpoint.emitMedia(c, media)
	return nil
}

func newMediaConfig(localPort int, localSDP []byte, media NegotiatedMedia) MediaConfig {
	return MediaConfig{
		LocalPort:        localPort,
		LocalDescription: descriptionFromLocalSDP(localSDP),
		RemoteIP:         append(net.IP(nil), media.RemoteIP...),
		RemotePort:       media.RemotePort,
		RemoteRTCPIP:     append(net.IP(nil), media.RemoteRTCPIP...),
		RemoteRTCPPort:   media.RemoteRTCPPort,
		RTCPMux:          media.RTCPMux,
		Media:            cloneNegotiatedMedia(media),
	}
}

func (c *Call) configureMedia(ctx context.Context, localSDP []byte, media NegotiatedMedia) error {
	c.mu.Lock()
	previous := c.mediaFlow
	localPort := c.localPort
	var configurable MediaTransportConfigurer
	var prepared MediaTransport
	if previous != nil {
		configurable, _ = previous.transport.(MediaTransportConfigurer)
		if previous.configuring {
			c.mu.Unlock()
			return errors.New("configuring voice media remote: peer update already in progress")
		}
		if configurable != nil {
			previous.configuring = true
		} else if previous.key == (mediaResourceKey{}) && c.endpoint.cfg.OpenMedia != nil {
			prepared = c.detachMediaLocked()
			previous = nil
		}
	}
	c.mu.Unlock()

	if prepared != nil {
		if err := prepared.Close(); err != nil {
			return fmt.Errorf("closing prepared call media: %w", err)
		}
	}
	next := &mediaFlow{key: newMediaResourceKey(localPort, media)}
	cfg := newMediaConfig(localPort, localSDP, media)
	if configurable != nil && previous.key == next.key {
		next = previous
	}
	cfg.OnPacket = func(packet MediaPacket) { c.recordMediaPacket(next, packet) }
	if configurable != nil {
		err := configurable.ConfigureRemote(ctx, cfg)
		c.mu.Lock()
		defer c.mu.Unlock()
		previous.configuring = false
		if err != nil {
			return fmt.Errorf("configuring voice media remote: %w", err)
		}
		if c.mediaFlow != previous || c.closed || c.state == CallStateEnding {
			return errors.New("configuring voice media remote: transport changed")
		}
		if next != previous {
			next.transport = previous.transport
			c.setMediaFlowLocked(next)
		}
		return nil
	}
	if c.endpoint.cfg.OpenMedia == nil {
		return nil
	}
	transport, err := c.endpoint.cfg.OpenMedia(ctx, cfg)
	if err != nil {
		return fmt.Errorf("opening call media: %w", err)
	}
	if transport == nil {
		return errors.New("opening call media: media transport is nil")
	}
	c.mu.Lock()
	current := c.mediaFlow
	if c.closed || c.state == CallStateEnding || current != previous {
		c.mu.Unlock()
		err := errors.New("opening call media: transport changed")
		if current.owns(transport) {
			return err
		}
		return errors.Join(err, transport.Close())
	}
	next.transport = transport
	c.setMediaFlowLocked(next)
	c.mu.Unlock()
	if previous != nil && !previous.owns(transport) {
		if err := previous.transport.Close(); err != nil {
			c.endpoint.emitError(fmt.Errorf("closing replaced call media: %w", err))
		}
	}
	return nil
}

func (c *Call) confirmMediaResources(ctx context.Context, media NegotiatedMedia) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("confirming call media resources: call is closed")
	}
	resourceKey := newMediaResourceKey(c.localPort, media)
	if c.qosMediaResource != resourceKey {
		c.qosMediaResource = resourceKey
		c.localQoSStatus = qosStatusNone
		c.invalidateMediaBearerLocked()
	}
	bearer := c.endpoint.cfg.WaitMediaBearer
	if normalizedQoSStatus(c.localQoSStatus) == qosStatusSendRecv && (bearer == nil || c.bearerLost != nil) {
		err := bearerStatus(c.bearerLost)
		c.mu.Unlock()
		return err
	}
	if c.endpoint.cfg.WaitMediaReady == nil && bearer == nil {
		c.mu.Unlock()
		return errors.New("confirming call media resources: readiness callback is not configured")
	}
	generation := c.mediaGeneration
	localSDP := append([]byte(nil), c.localSDP...)
	c.mu.Unlock()

	lost, err := c.waitMediaResources(ctx, localSDP, media)

	// Callbacks run without the call lock. Validate the same snapshot
	// for success and failure before updating the current media flow.
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("confirming call media resources: call is closed")
	}
	if c.mediaGeneration != generation || c.qosMediaResource != resourceKey {
		c.mu.Unlock()
		return errors.New("confirming call media resources: media transport changed")
	}
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("confirming call media resources: %w", err)
	}
	if lost == nil || c.bearerLost != nil {
		err := bearerStatus(c.bearerLost)
		if err == nil {
			c.localQoSStatus = qosStatusSendRecv
		}
		c.mu.Unlock()
		return err
	}
	if err := bearerStatus(lost); err != nil {
		c.mu.Unlock()
		return err
	}
	stop := make(chan struct{})
	c.bearerLost, c.bearerStop = lost, stop
	c.localQoSStatus = qosStatusSendRecv
	c.mu.Unlock()
	return c.watchMediaBearer(lost, stop)
}

func (c *Call) waitMediaResources(ctx context.Context, localSDP []byte, media NegotiatedMedia) (<-chan struct{}, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("waiting for call media: call is closed")
	}
	if c.callDone == nil {
		c.callDone = make(chan struct{})
	}
	done, localPort := c.callDone, c.localPort
	c.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	ctx, cancel = cancelContextWithDone(ctx, cancel, done)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if wait := c.endpoint.cfg.WaitMediaReady; wait != nil {
		if err := wait(ctx, newMediaConfig(localPort, localSDP, media)); err != nil {
			return nil, err
		}
	}
	bearer := c.endpoint.cfg.WaitMediaBearer
	if err := ctx.Err(); err != nil || bearer == nil {
		return nil, err
	}
	lost, err := bearer(ctx, newMediaConfig(localPort, localSDP, media))
	if err != nil {
		return nil, err
	}
	if lost == nil {
		return nil, errMediaBearerUnavailable
	}
	return lost, ctx.Err()
}

func (c *Call) confirmedQoSStatus(media NegotiatedMedia) qosStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.qosMediaResource != newMediaResourceKey(c.localPort, media) || bearerStatus(c.bearerLost) != nil {
		return qosStatusNone
	}
	return normalizedQoSStatus(c.localQoSStatus)
}

func descriptionFromLocalSDP(body []byte) MediaDescription {
	if len(body) == 0 {
		return MediaDescription{}
	}
	var description MediaDescription
	if err := description.UnmarshalText(body); err != nil {
		return MediaDescription{RawSDP: append([]byte(nil), body...)}
	}
	return description
}

func (c *Call) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	transport, err := c.mediaTransport(callActionReadMedia)
	if err != nil {
		return nil, nil, err
	}
	return transport.ReadPacket(ctx)
}

func (c *Call) WritePacket(ctx context.Context, data []byte) error {
	c.mediaSendMu.Lock()
	defer c.mediaSendMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("writing call media: call is closed")
	}
	if c.mediaFlow == nil {
		c.mu.Unlock()
		return errors.New("writing call media: media transport is not configured")
	}
	if !c.mediaBearerReadyLocked() {
		c.mu.Unlock()
		return errMediaBearerUnavailable
	}
	if holdHasLocal(c.hold) || localMediaSendBlocked(c.media.Direction) {
		c.mu.Unlock()
		return errors.New("writing call media: call is on hold")
	}
	transport := c.mediaFlow.transport
	media := c.media
	c.mu.Unlock()
	wire, sent, ok, err := c.prepareOutgoingRTPPacket(data)
	if err != nil {
		return err
	}
	if err := transport.WritePacket(ctx, wire); err != nil {
		return err
	}
	if ok {
		c.saveRTPSendState(sent, media)
	}
	return nil
}

func (c *Call) ReadRTP(ctx context.Context) ([]byte, net.Addr, error) {
	return c.ReadPacket(ctx)
}

func (c *Call) WriteRTP(ctx context.Context, data []byte) error {
	return c.WritePacket(ctx, data)
}

func (c *Call) prepareOutgoingRTPPacket(data []byte) ([]byte, RTPPacket, bool, error) {
	var packet RTPPacket
	if err := packet.UnmarshalBinary(data); err != nil {
		return data, RTPPacket{}, false, nil
	}
	c.mu.Lock()
	rtp := c.rtpSend
	if rtp.initialized {
		packet.SSRC = rtp.ssrc
		packet.SequenceNumber = rtp.nextSequence
		packet.Timestamp = rtp.nextTimestamp
	}
	c.mu.Unlock()
	if !rtp.initialized {
		return data, packet, true, nil
	}
	wire := rewriteRTPHeader(data, packet)
	return wire, packet, true, nil
}

func rewriteRTPHeader(data []byte, packet RTPPacket) []byte {
	wire := append([]byte(nil), data...)
	binary.BigEndian.PutUint16(wire[2:4], packet.SequenceNumber)
	binary.BigEndian.PutUint32(wire[4:8], packet.Timestamp)
	binary.BigEndian.PutUint32(wire[8:12], packet.SSRC)
	return wire
}

func (c *Call) saveRTPSendState(packet RTPPacket, media NegotiatedMedia) {
	sentAt := time.Now()
	c.mu.Lock()
	c.rtpSend = rtpSendState{
		initialized:   true,
		ssrc:          packet.SSRC,
		nextSequence:  packet.SequenceNumber + 1,
		nextTimestamp: packet.Timestamp + mediaFrameTicks(media),
	}
	c.rtcpSend.packetCount++
	c.rtcpSend.octetCount += uint32(len(packet.Payload))
	c.rtcpSend.lastRTPTimestamp = packet.Timestamp
	c.rtcpSend.lastRTPSentAt = sentAt
	c.rtcpSend.lastRTPClockRate = media.ClockRate
	c.rtcpSend.reportsWithoutRTP = 0
	c.mu.Unlock()
}

func rtcpSenderTimestamp(state rtcpSendState, now time.Time) uint32 {
	if state.lastRTPSentAt.IsZero() || state.lastRTPClockRate <= 0 {
		return state.lastRTPTimestamp
	}
	elapsed := now.Sub(state.lastRTPSentAt)
	if elapsed <= 0 {
		return state.lastRTPTimestamp
	}
	seconds := uint64(elapsed / time.Second)
	fraction := uint64(elapsed % time.Second)
	ticks := seconds*uint64(state.lastRTPClockRate) + fraction*uint64(state.lastRTPClockRate)/uint64(time.Second)
	return state.lastRTPTimestamp + uint32(ticks)
}

func (c *Call) ReadRTCP(ctx context.Context) ([]byte, net.Addr, error) {
	transport, err := c.mediaTransport(callActionReadRTCP)
	if err != nil {
		return nil, nil, err
	}
	if rtcp, ok := transport.(rtcpReader); ok {
		return rtcp.ReadRTCP(ctx)
	}
	return nil, nil, errors.New("reading call rtcp: media transport does not support rtcp")
}

func (c *Call) WriteRTCP(ctx context.Context, data []byte) error {
	transport, err := c.mediaTransport(callActionWriteRTCP)
	if err != nil {
		return err
	}
	if rtcp, ok := transport.(rtcpWriter); ok {
		return rtcp.WriteRTCP(ctx, data)
	}
	return errors.New("writing call rtcp: media transport does not support rtcp")
}

func (c *Call) recordMediaPacket(flow *mediaFlow, packet MediaPacket) {
	c.mu.Lock()
	if c.closed || flow == nil || flow != c.mediaFlow {
		c.mu.Unlock()
		return
	}
	events := c.receiveDTMFLocked(packet)
	if packet.RTCP && packet.RTCPSenderReport {
		r := &c.rtcpRecv
		if !r.initialized || r.ssrc == packet.RTCPSenderSSRC {
			r.ssrc = packet.RTCPSenderSSRC
			r.lastSR = uint32(packet.RTCPSenderNTP >> 16)
			r.lastSRReceived = time.Now()
		}
	}
	if !packet.RTCP && packet.RTPPayloadBytes > 0 {
		c.recordRTPReceiveLocked(packet)
	}
	watch := c.mediaWatch
	c.mu.Unlock()
	if watch != nil {
		select {
		case watch.activity <- packet:
		default:
		}
	}
	if c.endpoint != nil && c.endpoint.cfg.OnDTMF != nil {
		for _, event := range events {
			c.endpoint.cfg.OnDTMF(event)
		}
	}
}

func (c *Call) recordRTPReceiveLocked(packet MediaPacket) {
	r := &c.rtcpRecv
	now := time.Now()
	c.dtmfRecv.refreshSource(packet.RTPSSRC, now)
	rate := c.media.ClockRate
	arrival := int64(0)
	if rate > 0 {
		nanos := now.UnixNano()
		arrival = nanos/int64(time.Second)*int64(rate) + nanos%int64(time.Second)*int64(rate)/int64(time.Second)
	}
	if r.ssrc != packet.RTPSSRC {
		*r = rtcpReceiveState{}
	}
	if !r.initialized {
		r.initialized = true
		r.ssrc = packet.RTPSSRC
		r.baseSequence = packet.RTPSequenceNumber
		r.maxSequence = packet.RTPSequenceNumber
		r.received = 1
		if rate > 0 {
			r.transit = arrival - int64(packet.RTPTimestamp)
		}
		r.lastArrival = now
		return
	}
	if packet.RTPSequenceNumber < r.maxSequence {
		if r.maxSequence-packet.RTPSequenceNumber > 0x8000 {
			r.cycles += 1 << 16
			r.maxSequence = packet.RTPSequenceNumber
		}
	} else if packet.RTPSequenceNumber-r.maxSequence < 0x8000 {
		r.maxSequence = packet.RTPSequenceNumber
	}
	r.received++
	if rate > 0 && !r.lastArrival.IsZero() {
		transit := arrival - int64(packet.RTPTimestamp)
		delta := transit - r.transit
		if delta < 0 {
			delta = -delta
		}
		r.jitter += uint32((delta - int64(r.jitter)) / 16)
		r.transit = transit
	}
	r.lastArrival = now
}

func (c *Call) writeRTCPReport(done <-chan struct{}, watch *mediaWatch) {
	c.mu.Lock()
	now := time.Now()
	flow := c.mediaFlow
	ssrc := c.rtcpSSRC
	if c.rtpSend.initialized {
		ssrc = c.rtpSend.ssrc
	}
	cname := c.id
	if c.closed || c.mediaWatch != watch || flow == nil || !c.mediaBearerReadyLocked() {
		c.mu.Unlock()
		return
	}
	block := c.rtcpReceiverReportBlockLocked()
	var packet []byte
	if c.rtcpSend.packetCount != 0 && c.rtcpSend.reportsWithoutRTP < 2 {
		timestamp := rtcpSenderTimestamp(c.rtcpSend, now)
		packet = buildRTCPSenderReport(ssrc, cname, now, timestamp, c.rtcpSend.packetCount, c.rtcpSend.octetCount, block)
	} else {
		packet = buildRTCPReceiverReportWithBlock(ssrc, cname, block)
	}
	c.rtcpSend.reportsWithoutRTP++
	c.mu.Unlock()

	ctx, cancel := contextWithDoneTimeout(done, callReleaseTimeout)
	defer cancel()
	if rtcp, ok := flow.transport.(rtcpWriter); ok {
		if err := rtcp.WriteRTCP(ctx, packet); err != nil && c.State() != CallStateEnded {
			c.endpoint.emitError(fmt.Errorf("sending call rtcp: %w", err))
		}
		return
	}
	if c.State() != CallStateEnded {
		c.endpoint.emitError(errors.New("sending call rtcp: media transport does not support rtcp"))
	}
}

func (c *Call) rtcpReceiverReportBlockLocked() []byte {
	r := c.rtcpRecv
	if !r.initialized {
		return nil
	}
	extendedMax := r.cycles + uint32(r.maxSequence)
	expected := extendedMax - uint32(r.baseSequence) + 1
	lost := int64(expected) - int64(r.received)
	block := make([]byte, 24)
	binary.BigEndian.PutUint32(block[0:4], r.ssrc)
	expectedInterval := expected - r.expectedPrior
	receivedInterval := r.received - r.receivedPrior
	lostInterval := int64(expectedInterval) - int64(receivedInterval)
	if expectedInterval > 0 && lostInterval > 0 {
		fraction := min(int64(255), lostInterval*256/int64(expectedInterval))
		block[4] = byte(fraction)
	}
	c.rtcpRecv.expectedPrior = expected
	c.rtcpRecv.receivedPrior = r.received
	// Duplicates can make cumulative loss negative (signed 24 bits).
	lost24 := uint32(max(-0x800000, min(lost, 0x7fffff)))
	block[5] = byte(lost24 >> 16)
	block[6] = byte(lost24 >> 8)
	block[7] = byte(lost24)
	binary.BigEndian.PutUint32(block[8:12], extendedMax)
	binary.BigEndian.PutUint32(block[12:16], r.jitter)
	if !r.lastSRReceived.IsZero() {
		// RFC 3550 § 6.4.1 uses the middle 32 NTP bits and 1/65536 s units.
		elapsed := min(max(time.Since(r.lastSRReceived), 0), 65536*time.Second)
		delay := min(elapsed*65536/time.Second, 1<<32-1)
		binary.BigEndian.PutUint32(block[16:20], r.lastSR)
		binary.BigEndian.PutUint32(block[20:24], uint32(delay))
	}
	return block
}

func (c *Call) startMediaInactivityWatch() {
	rtpTimeout := *c.endpoint.cfg.RTPInactivityTimeout
	rtcpTimeout := *c.endpoint.cfg.RTCPInactivityTimeout
	intervalFor := c.endpoint.rtcpInterval
	if intervalFor == nil {
		intervalFor = rtcpInterval
	}
	endOnRTPInactivity := c.endpoint.cfg.endsCallOnAudioInactivity(AudioInactivityRTPOnConnected)
	endOnRTCPInactivity := c.endpoint.cfg.endsCallOnAudioInactivity(AudioInactivityRTCPOnConnected)
	c.mu.Lock()
	if c.mediaWatch != nil || c.closed || c.state == CallStateEnding {
		c.mu.Unlock()
		return
	}
	if callIsHeld(c.hold) {
		rtpTimeout = 0
		endOnRTPInactivity = false
		endOnRTCPInactivity = c.endpoint.cfg.endsCallOnAudioInactivity(AudioInactivityRTCPOnHold)
	} else if c.emergency {
		endOnRTPInactivity = c.endpoint.cfg.endsCallOnAudioInactivity(AudioInactivityE911RTP)
		endOnRTCPInactivity = c.endpoint.cfg.endsCallOnAudioInactivity(AudioInactivityE911RTCP)
	}
	media := c.media
	var rtcpSendInterval time.Duration
	if media.RTCPDisabled {
		rtcpTimeout = 0
	} else if c.mediaFlow != nil {
		if _, ok := c.mediaFlow.transport.(rtcpWriter); ok {
			rtcpSendInterval = intervalFor(media)
		}
	}
	watch := &mediaWatch{
		stop:                make(chan struct{}),
		activity:            make(chan MediaPacket, 16),
		rtpTimeout:          rtpTimeout,
		rtcpTimeout:         rtcpTimeout,
		rtcpSendInterval:    rtcpSendInterval,
		endOnRTPInactivity:  endOnRTPInactivity,
		endOnRTCPInactivity: endOnRTCPInactivity,
	}
	c.mediaWatch = watch
	c.mu.Unlock()

	c.endpoint.startBackgroundTask(func(done <-chan struct{}) {
		c.runMediaInactivityWatch(done, watch)
	})
}

func rtcpInterval(media NegotiatedMedia) time.Duration {
	bandwidth := media.RTCPReceiverBandwidth
	if bandwidth <= 0 {
		bandwidth = media.RTCPSenderBandwidth
	}
	if bandwidth <= 0 {
		return 5 * time.Second
	}
	const members = 2
	const compoundBytes = 64
	interval := time.Duration(float64(compoundBytes*8*members) / float64(bandwidth) * float64(time.Second))
	return max(interval, 5*time.Second)
}

type mediaWatch struct {
	stop                chan struct{}
	activity            chan MediaPacket
	rtpTimeout          time.Duration
	rtcpTimeout         time.Duration
	rtcpSendInterval    time.Duration
	endOnRTPInactivity  bool
	endOnRTCPInactivity bool
}

func (c *Call) runMediaInactivityWatch(done <-chan struct{}, watch *mediaWatch) {
	var rtpTimer *time.Timer
	var rtpC <-chan time.Time
	if watch.rtpTimeout > 0 {
		rtpTimer = time.NewTimer(watch.rtpTimeout)
		rtpC = rtpTimer.C
		defer rtpTimer.Stop()
	}
	var rtcpTimer *time.Timer
	var rtcpC <-chan time.Time
	if watch.rtcpTimeout > 0 {
		rtcpTimer = time.NewTimer(watch.rtcpTimeout)
		rtcpC = rtcpTimer.C
		defer rtcpTimer.Stop()
	}
	var rtcpSendTicker *time.Ticker
	var rtcpSendC <-chan time.Time
	if watch.rtcpSendInterval > 0 {
		c.writeRTCPReport(done, watch)
		rtcpSendTicker = time.NewTicker(watch.rtcpSendInterval)
		rtcpSendC = rtcpSendTicker.C
		defer rtcpSendTicker.Stop()
	}
	for {
		select {
		case <-done:
			return
		case <-watch.stop:
			return
		case packet := <-watch.activity:
			if packet.RTCP {
				if packet.RTCPBye {
					c.endAfterMediaEvent(done, watch, mediaReleaseRTCPBye)
					return
				}
				if rtcpTimer != nil {
					resetTimer(rtcpTimer, watch.rtcpTimeout)
				}
			} else if rtpTimer != nil {
				resetTimer(rtpTimer, watch.rtpTimeout)
			}
		case <-rtpC:
			if watch.endOnRTPInactivity {
				c.endAfterMediaEvent(done, watch, mediaReleaseRTPTimeout)
				return
			}
			c.noteMediaInactivity(mediaReleaseRTPTimeout, watch.rtpTimeout)
			if rtpTimer != nil {
				resetTimer(rtpTimer, watch.rtpTimeout)
			}
		case <-rtcpC:
			if watch.endOnRTCPInactivity {
				c.endAfterMediaEvent(done, watch, mediaReleaseRTCPTimeout)
				return
			}
			c.noteMediaInactivity(mediaReleaseRTCPTimeout, watch.rtcpTimeout)
			if rtcpTimer != nil {
				resetTimer(rtcpTimer, watch.rtcpTimeout)
			}
		case <-rtcpSendC:
			c.writeRTCPReport(done, watch)
		}
	}
}

func (c *Call) stopMediaWatchLocked() {
	if c.mediaWatch != nil {
		close(c.mediaWatch.stop)
		c.mediaWatch = nil
	}
}

func (c *Call) restartMediaInactivityWatch() {
	c.mu.Lock()
	c.stopMediaWatchLocked()
	c.mu.Unlock()
	c.startMediaInactivityWatch()
}

func (c *Call) noteMediaInactivity(reason mediaReleaseReason, timeout time.Duration) {
	c.mu.Lock()
	id := c.id
	state := c.state
	c.mu.Unlock()
	c.endpoint.logger.Debug("call media inactivity", "call_id", id, "state", state, "reason", reason.cause(), "timeout", timeout)
}

func (c *Call) endAfterMediaEvent(done <-chan struct{}, watch *mediaWatch, reason mediaReleaseReason) {
	c.mu.Lock()
	if c.closed || c.state == CallStateEnding || c.mediaWatch != watch {
		c.mu.Unlock()
		return
	}
	state := c.state
	transport := c.detachMediaLocked()
	cause := reason.cause()
	release := state == CallStateActive || state == CallStateConfirmed
	var event CallEvent
	if release {
		event = c.setStateLocked(CallStateEnding, cause)
	}
	c.mu.Unlock()

	if release {
		c.endpoint.emit(event)
	}
	if transport != nil {
		if err := transport.Close(); err != nil {
			c.endpoint.emitError(fmt.Errorf("closing media after inactivity: %w", err))
		}
	}
	if !release {
		c.endpoint.logger.Debug("call media release before confirmed dialog", "call_id", c.id, "state", state, "reason", cause)
		return
	}
	c.releaseMediaDialog(done, cause, reason.sipReason())
}

func (c *Call) releaseMediaDialog(done <-chan struct{}, cause, sipReason string) {
	ctx, cancel := contextWithDoneTimeout(done, callReleaseTimeout)
	resp, err := c.endpoint.sess.Exchange(ctx, c.buildBYE(sipReason))
	cancel()
	if !byeReleaseCompleted(resp, err) {
		c.endpoint.emitError(byeReleaseError(callActionEndAfterMediaEvent, resp, err))
	}
	c.finish(CallStateEnded, cause)
}
