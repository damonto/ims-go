package session

import (
	"context"
	"errors"
	"net"

	"github.com/damonto/ims-go/ims/sip"
)

type inboundMessage struct {
	msg       sip.Message
	packet    []byte
	parseErr  error
	transport Transport
	peer      net.Addr
	err       error
}

type transportReader byte

type usableTransportError interface {
	error
	TransportUsable() bool
}

func (s *Stack) handleTransportError(ctx context.Context, inbound inboundMessage) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !s.isTransportActive(inbound.transport) {
		return nil
	}
	if transportRemainsUsable(inbound.err) {
		s.logger.Warn("SIP transport connection lost; transport remains active", "local_addr", inbound.transport.LocalAddr(), "err", inbound.err)
		s.abortTransportTransactions(inbound.transport, inbound.err)
		s.startReadLoop(inbound.transport)
		return nil
	}
	primary, removed, closeErr := s.removeFailedTransport(inbound.transport, inbound.err)
	if !removed {
		return nil
	}
	s.abortTransportTransactions(inbound.transport, inbound.err)
	if !primary {
		s.logger.Warn("removed failed auxiliary SIP transport", "local_addr", inbound.transport.LocalAddr(), "err", inbound.err)
		return closeErr
	}
	return markTransportFailed(errors.Join(inbound.err, closeErr))
}

func transportRemainsUsable(err error) bool {
	usable, ok := errors.AsType[usableTransportError](err)
	return ok && usable.TransportUsable()
}

func (s *Stack) readTransportMessage(ctx context.Context, transport Transport) (inboundMessage, error) {
	for {
		packet, peer, err := transport.ReadPacket(ctx)
		if err != nil {
			return inboundMessage{}, err
		}
		if isKeepAlivePacket(packet) {
			return inboundMessage{packet: packet, transport: transport, peer: peer}, nil
		}
		msg, err := sip.ParseMessage(packet)
		s.logSIPPacket(ctx, packetReceived, msg, packet, peer)
		if err != nil {
			if !transportIsReliable(transport) {
				partial, partialErr := sip.ParseMessagePartial(packet)
				if partialErr != nil && partial.StartLine != "" {
					return inboundMessage{msg: partial, parseErr: partialErr, transport: transport, peer: peer}, nil
				}
				continue
			}
			return inboundMessage{}, err
		}
		return inboundMessage{msg: msg, transport: transport, peer: peer}, nil
	}
}

func (s *Stack) startReadLoop(transport Transport) {
	s.readMu.Lock()
	if s.readClosed {
		s.readMu.Unlock()
		return
	}
	if _, ok := s.readers[transport]; ok {
		s.readMu.Unlock()
		return
	}
	reader := new(transportReader)
	s.readers[transport] = reader
	s.readWG.Go(func() {
		ctx, cancel := contextWithDone(s.closedCh)
		defer cancel()
		defer s.releaseReadLoop(transport, reader)
		s.runTransportReadLoop(ctx, transport, reader)
	})
	s.readMu.Unlock()
}

func (s *Stack) releaseReadLoop(transport Transport, reader *transportReader) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.readers[transport] == reader {
		delete(s.readers, transport)
	}
}

func (s *Stack) runTransportReadLoop(ctx context.Context, transport Transport, reader *transportReader) {
	for {
		inbound, err := s.readTransportMessage(ctx, transport)
		if err != nil {
			s.releaseReadLoop(transport, reader)
			if ctx.Err() != nil {
				return
			}
			sendInbound(ctx, s.inbound, inboundMessage{transport: transport, err: err})
			return
		}
		if !sendInbound(ctx, s.inbound, inbound) {
			return
		}
	}
}

func sendInbound(ctx context.Context, out chan<- inboundMessage, inbound inboundMessage) bool {
	select {
	case out <- inbound:
		return true
	case <-ctx.Done():
		return false
	}
}
