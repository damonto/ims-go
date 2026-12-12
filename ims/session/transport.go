package session

import (
	"context"
	"errors"
	"net"
)

// Transport carries one SIP message per packet. Its dynamic value must be
// comparable because the stack uses it to identify readers and routes.
// Close must unblock pending reads.
type Transport interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	WritePacket(ctx context.Context, data []byte) error
	ReadPacket(ctx context.Context) ([]byte, net.Addr, error)
	Close() error
}

type SecureTCPConfig struct {
	InnerLocalIP  net.IP
	LocalPort     int
	RemotePort    int
	OutboundSPI   uint32
	InboundSPI    uint32
	Encryption    string
	EncryptionKey []byte
	Integrity     string
	IntegrityKey  []byte
	Mode          string
	OutboundSalt  [4]byte
	InboundSalt   [4]byte
}

type SecureUDPConfig struct {
	InnerLocalIP  net.IP
	LocalPort     int
	RemotePort    int
	OutboundSPI   uint32
	InboundSPI    uint32
	Encryption    string
	EncryptionKey []byte
	Integrity     string
	IntegrityKey  []byte
	Mode          string
	OutboundSalt  [4]byte
	InboundSalt   [4]byte
}

type targetedPacketWriter interface {
	WritePacketTo(ctx context.Context, data []byte, addr net.Addr) error
}

func (s *Stack) WaitTransportsIdle(ctx context.Context, transports ...Transport) error {
	watched, err := transportSet(transports)
	if err != nil {
		return err
	}
	if len(watched) == 0 {
		return nil
	}
	for {
		s.mu.Lock()
		if s.transportsIdle(watched) {
			s.mu.Unlock()
			return nil
		}
		if s.closed {
			s.mu.Unlock()
			return errors.New("waiting for transport transactions: session is closed")
		}
		changed := s.txChanged
		closed := s.closedCh
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-closed:
			return errors.New("waiting for transport transactions: session is closed")
		case <-changed:
		}
	}
}

func (s *Stack) ensureActiveTransport(transport Transport) error {
	if transport == nil {
		return errors.New("transport is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.active[transport]; !ok {
		return errors.New("transport is not active")
	}
	return nil
}

func (s *Stack) isTransportActive(transport Transport) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.active[transport]
	return ok
}

func (s *Stack) activeTransportSnapshot() []Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	transports := make([]Transport, 0, len(s.active))
	if _, ok := s.active[s.primary]; ok {
		transports = append(transports, s.primary)
	}
	for _, transport := range s.aux {
		if _, ok := s.active[transport]; ok {
			transports = append(transports, transport)
		}
	}
	return transports
}

func (s *Stack) removeFailedTransport(transport Transport, cause error) (bool, bool, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, false, nil
	}
	if _, ok := s.active[transport]; !ok {
		s.mu.Unlock()
		return false, false, nil
	}
	primary := transport == s.primary
	delete(s.active, transport)
	if attachment := s.attachments[transport]; attachment != nil {
		attachment.closed = true
		delete(s.attachments, transport)
	}
	s.removeResponseRoutesFor(transport)
	s.aux = removeTransport(s.aux, transport)
	if primary {
		s.primaryErr = markTransportFailed(cause)
	}
	s.notifyTransactionsChanged()
	s.mu.Unlock()
	s.abortTransportKeepAlives(transport, errors.New("waiting for keepalive: transport failed"))
	closeErr := transport.Close()
	return primary, true, closeErr
}

func (s *Stack) transportsIdle(transports map[Transport]struct{}) bool {
	for _, tx := range s.transactions {
		if _, ok := transports[tx.transport]; ok {
			return false
		}
	}
	for _, tx := range s.serverTxs {
		if _, ok := transports[tx.transport]; ok {
			return false
		}
	}
	return true
}

func (s *Stack) notifyTransactionsChanged() {
	close(s.txChanged)
	s.txChanged = make(chan struct{})
}

func transportSet(transports []Transport) (map[Transport]struct{}, error) {
	set := make(map[Transport]struct{}, len(transports))
	for _, transport := range transports {
		if transport == nil {
			return nil, errors.New("waiting for transport transactions: transport is nil")
		}
		set[transport] = struct{}{}
	}
	return set, nil
}

func removeTransport(transports []Transport, target Transport) []Transport {
	next := transports[:0]
	for _, transport := range transports {
		if transport == target {
			continue
		}
		next = append(next, transport)
	}
	clear(transports[len(next):])
	return next
}

func uniqueTransports(transports []Transport) []Transport {
	seen := make(map[Transport]struct{}, len(transports))
	unique := make([]Transport, 0, len(transports))
	for _, transport := range transports {
		if _, ok := seen[transport]; ok {
			continue
		}
		seen[transport] = struct{}{}
		unique = append(unique, transport)
	}
	return unique
}

func (s *Stack) writePacket(ctx context.Context, transport Transport, data []byte) error {
	return s.writePacketTo(ctx, transport, data, nil)
}

func (s *Stack) writePacketTo(ctx context.Context, transport Transport, data []byte, addr net.Addr) error {
	// Replies and keepalive responses also run on the inbound dispatcher. Bound
	// their writes so a stalled peer cannot prevent processing transport errors.
	ctx, cancel := context.WithTimeout(ctx, sipWriteTimeout)
	defer cancel()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closedCh:
		return errors.New("writing packet: session is closed")
	case s.sendGate <- struct{}{}:
	}
	defer func() { <-s.sendGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if addr == nil {
		return transport.WritePacket(ctx, data)
	}
	writer, ok := transport.(targetedPacketWriter)
	if !ok {
		return transport.WritePacket(ctx, data)
	}
	return writer.WritePacketTo(ctx, data, addr)
}
