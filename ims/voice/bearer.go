package voice

import "errors"

var errMediaBearerUnavailable = errors.New("media bearer is unavailable")

func bearerStatus(lost <-chan struct{}) error {
	select {
	case <-lost:
		return errMediaBearerUnavailable
	default:
		return nil
	}
}

func (c *Call) mediaBearerReadyLocked() bool {
	if c.endpoint == nil || c.endpoint.cfg.WaitMediaBearer == nil {
		return true
	}
	// Incoming preconditions can confirm a bearer before ConfigureRemote
	// has moved the transport to the corresponding peer.
	return c.bearerLost != nil && bearerStatus(c.bearerLost) == nil &&
		c.mediaFlow != nil && c.mediaFlow.key == c.qosMediaResource &&
		c.qosMediaResource == newMediaResourceKey(c.localPort, c.media)
}

func (c *Call) invalidateMediaBearerLocked() {
	c.mediaGeneration++
	if c.bearerStop != nil {
		close(c.bearerStop)
		c.bearerStop, c.bearerLost = nil, nil
	}
}

func (c *Call) watchMediaBearer(lost, stop <-chan struct{}) error {
	if c.endpoint.startBackgroundTask(func(done <-chan struct{}) {
		select {
		case <-done:
		case <-stop:
		case <-lost:
			c.handleBearerLoss(done, stop)
		}
	}) {
		return nil
	}
	c.mu.Lock()
	if c.bearerStop == stop {
		c.invalidateMediaBearerLocked()
		c.localQoSStatus = qosStatusNone
	}
	c.mu.Unlock()
	return errors.New("confirming call media resources: endpoint closed")
}

// A late loss indication for the previous RTP flow must not end a new one.
func (c *Call) handleBearerLoss(done, stop <-chan struct{}) {
	c.mu.Lock()
	if c.closed || c.bearerStop != stop || c.state == CallStateEnding {
		c.mu.Unlock()
		return
	}
	c.localQoSStatus = qosStatusNone
	direction, req, preconditions := c.direction, c.incomingRequest, c.preconditions
	if c.state == CallStateActive || c.state == CallStateConfirmed {
		const cause = "media bearer lost"
		event := c.setStateLocked(CallStateEnding, cause)
		c.mu.Unlock()
		c.endpoint.emit(event)
		if err := c.closeMedia(); err != nil {
			c.endpoint.emitError(err)
		}
		c.releaseMediaDialog(done, cause, reasonMediaBearerReleased)
		return
	}
	// During the final handshake, Dial or handleACK owns release. In
	// particular a UAS must not send BYE before the ACK (RFC 3261 §15).
	waitForACK := c.state == CallStateAnswering || direction == CallDirectionOutgoing && c.remoteTag != ""
	c.mu.Unlock()
	if waitForACK {
		return
	}
	ctx, cancel := contextWithDoneTimeout(done, callReleaseTimeout)
	defer cancel()
	if direction == CallDirectionOutgoing {
		if err := c.cancelOutgoingInvite(ctx); err != nil {
			c.endpoint.emitError(err)
		}
		return
	}
	c.failIncomingMedia(ctx, req, errMediaBearerUnavailable, preconditions)
}
