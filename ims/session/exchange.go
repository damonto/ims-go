package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

type ExchangeOptions struct {
	// TimerFLimit caps the first non-INVITE transaction deadline, e.g. when
	// SMS relay-layer timers must outlast the SIP transaction. Zero uses TF.
	TimerFLimit time.Duration
	// OnSent runs synchronously once after the first successful transmission.
	OnSent        func(time.Time)
	OnProvisional func(sip.Message)
	// OnInviteAccepted runs once before an INVITE's first 2xx is delivered
	// and before later 2xx reach response processors. Use it to prepare ACK
	// state. It must not block, send requests or modify the message.
	OnInviteAccepted        func(sip.Message)
	AcceptResponseTransport func(Transport) bool
	ResponseTransports      []Transport
}

func (s *Stack) Exchange(ctx context.Context, req sip.Message) (sip.Message, error) {
	return s.ExchangeWithOptions(ctx, req, ExchangeOptions{})
}

func (s *Stack) ExchangeWithOptions(ctx context.Context, req sip.Message, opts ExchangeOptions) (sip.Message, error) {
	return s.ExchangeWithTransport(ctx, s.PrimaryTransport(), req, opts)
}

func (s *Stack) ExchangeWithTransport(ctx context.Context, transport Transport, req sip.Message, opts ExchangeOptions) (sip.Message, error) {
	if err := s.ensureOpen(); err != nil {
		return sip.Message{}, fmt.Errorf("exchanging request: %w", err)
	}
	if err := s.ensureActiveTransport(transport); err != nil {
		return sip.Message{}, fmt.Errorf("exchanging request: %w", err)
	}
	for _, responseTransport := range opts.ResponseTransports {
		if err := s.ensureActiveTransport(responseTransport); err != nil {
			return sip.Message{}, fmt.Errorf("exchanging request: %w", err)
		}
	}
	selected, prepared, err := s.prepareRequestTransport(ctx, transport, req)
	if err != nil {
		return sip.Message{}, fmt.Errorf("exchanging request: %w", err)
	}
	if selected != transport {
		previousAccept := opts.AcceptResponseTransport
		opts.AcceptResponseTransport = func(candidate Transport) bool {
			return candidate == selected || previousAccept != nil && previousAccept(candidate)
		}
		opts.ResponseTransports = uniqueTransports(append(opts.ResponseTransports, selected))
		transport = selected
		req = prepared
	}
	tx := newClientTransaction(s, transport, req, opts)
	if !s.isRunning() {
		return s.exchangeWithBootstrapReader(ctx, tx)
	}
	if err := tx.start(ctx); err != nil {
		return sip.Message{}, err
	}
	return tx.await(ctx)
}

func (s *Stack) exchangeWithBootstrapReader(ctx context.Context, tx *clientTransaction) (sip.Message, error) {
	if err := tx.start(ctx); err != nil {
		return sip.Message{}, err
	}

	resultCh := make(chan transactionResult, 1)
	readTransports := exchangeReadTransports(tx.transport, tx.opts.ResponseTransports)
	go func() {
		msg, err := tx.await(ctx)
		resultCh <- transactionResult{msg: msg, err: err}
	}()

	for {
		select {
		case result := <-resultCh:
			if result.err != nil {
				return sip.Message{}, result.err
			}
			return result.msg, nil
		case inbound := <-s.inbound:
			if inbound.err != nil {
				if ctx.Err() != nil {
					tx.abort(ctx.Err())
					continue
				}
				transportErr := s.handleTransportError(ctx, inbound)
				if !slices.Contains(readTransports, inbound.transport) {
					if transportErr != nil {
						s.notifyProcessors(transportErr)
					}
					continue
				}
				err := fmt.Errorf("receiving %s response: %w", tx.method, inbound.err)
				tx.abort(err)
				return sip.Message{}, errors.Join(err, transportErr)
			}
			if err := s.dispatchInbound(ctx, inbound); err != nil {
				s.notifyProcessors(err)
			}
		}
	}
}

func (s *Stack) Send(ctx context.Context, req sip.Message) error {
	if err := s.ensureOpen(); err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	primary := s.PrimaryTransport()
	if err := s.ensureActiveTransport(primary); err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	transport, req, err := s.prepareRequestTransport(ctx, primary, req)
	if err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	return s.writeRequest(ctx, transport, req)
}

func (s *Stack) prepareRequestTransport(ctx context.Context, preferred Transport, req sip.Message) (Transport, sip.Message, error) {
	packet, err := req.MarshalBinary()
	if err != nil {
		return nil, sip.Message{}, fmt.Errorf("encoding %s request: %w", req.Method(), err)
	}
	if len(packet) <= sipDatagramRequestLimit || transportIsReliable(preferred) {
		return preferred, req, nil
	}
	reliable, err := s.reliableTransport(ctx, preferred)
	if err != nil {
		return nil, sip.Message{}, err
	}
	if reliable == nil {
		return nil, sip.Message{}, fmt.Errorf("%s request is %d bytes and no reliable transport is active", req.Method(), len(packet))
	}
	req.Headers = req.Headers.Clone()
	if err := setRequestViaTransport(&req, reliable); err != nil {
		return nil, sip.Message{}, err
	}
	return reliable, req, nil
}

type outboundTransport interface {
	OutboundCapable() bool
}

type secureTransport interface {
	SecureTransport() bool
}

type securityBoundTransport interface {
	SecurityAssociationID() string
}

func (s *Stack) reliableTransport(ctx context.Context, preferred Transport) (Transport, error) {
	if transport := s.activeReliableTransport(preferred); transport != nil {
		return transport, nil
	}
	if isSecureTransport(preferred) || s.cfg.OpenReliableTransport == nil {
		return nil, nil
	}
	s.reliableMu.Lock()
	defer s.reliableMu.Unlock()
	if transport := s.activeReliableTransport(preferred); transport != nil {
		return transport, nil
	}
	transport, err := s.cfg.OpenReliableTransport(ctx)
	if err != nil {
		return nil, fmt.Errorf("opening reliable SIP transport: %w", err)
	}
	if transport == nil {
		return nil, errors.New("opening reliable SIP transport: transport is nil")
	}
	if !transportIsReliable(transport) {
		return nil, errors.Join(errors.New("opening reliable SIP transport: transport is not reliable"), transport.Close())
	}
	attachment, err := s.AddTransport(transport)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("opening reliable SIP transport: %w", err), transport.Close())
	}
	if _, err := s.PromotePrimary(transport); err != nil {
		return nil, errors.Join(
			fmt.Errorf("opening reliable SIP transport: %w", err),
			attachment.Close(),
		)
	}
	return transport, nil
}

func (s *Stack) activeReliableTransport(preferred Transport) Transport {
	remote := preferred.RemoteAddr()
	secure := isSecureTransport(preferred)
	associationID := securityAssociationID(preferred)
	for _, transport := range s.activeTransportSnapshot() {
		if transport == nil || !transportIsReliable(transport) || isSecureTransport(transport) != secure ||
			!sameHostPort(transport.RemoteAddr(), remote) {
			continue
		}
		if secure && (associationID == "" || securityAssociationID(transport) != associationID) {
			continue
		}
		if capable, ok := transport.(outboundTransport); ok && !capable.OutboundCapable() {
			continue
		}
		return transport
	}
	return nil
}

func isSecureTransport(transport Transport) bool {
	secure, ok := transport.(secureTransport)
	return ok && secure.SecureTransport()
}

func securityAssociationID(transport Transport) string {
	bound, ok := transport.(securityBoundTransport)
	if !ok {
		return ""
	}
	return bound.SecurityAssociationID()
}

func sameHostPort(left, right net.Addr) bool {
	switch left := left.(type) {
	case *net.TCPAddr:
		switch right := right.(type) {
		case *net.TCPAddr:
			return left.IP.Equal(right.IP) && left.Port == right.Port
		case *net.UDPAddr:
			return left.IP.Equal(right.IP) && left.Port == right.Port
		}
	case *net.UDPAddr:
		switch right := right.(type) {
		case *net.TCPAddr:
			return left.IP.Equal(right.IP) && left.Port == right.Port
		case *net.UDPAddr:
			return left.IP.Equal(right.IP) && left.Port == right.Port
		}
	}
	return false
}

func setRequestViaTransport(req *sip.Message, transport Transport) error {
	index := -1
	for i := range req.Headers {
		if strings.EqualFold(req.Headers[i].Name, "Via") {
			index = i
			break
		}
	}
	if index < 0 || strings.TrimSpace(req.Headers[index].Value) == "" {
		return errors.New("selecting reliable SIP transport: Via header is missing")
	}
	via := strings.TrimSpace(req.Headers[index].Value)
	values := sip.SplitHeaderList(via)
	if len(values) == 0 {
		return errors.New("selecting reliable SIP transport: Via header is missing")
	}
	top := values[0]
	separator := strings.IndexByte(top, ' ')
	if separator <= 0 {
		return errors.New("selecting reliable SIP transport: Via header is malformed")
	}
	parameters := ""
	if parameterIndex := strings.IndexByte(top[separator+1:], ';'); parameterIndex >= 0 {
		parameters = top[separator+1+parameterIndex:]
	}
	rewritten := "SIP/2.0/" + sip.TransportToken(transport.LocalAddr()) + " " + transport.LocalAddr().String() + parameters
	if len(values) > 1 {
		rewritten += ", " + strings.Join(values[1:], ", ")
	}
	req.Headers[index].Value = rewritten
	return nil
}

func (s *Stack) writeRequest(ctx context.Context, transport Transport, req sip.Message) error {
	packet, err := req.MarshalBinary()
	if err != nil {
		return fmt.Errorf("encoding %s request: %w", req.Method(), err)
	}
	s.logSIPPacket(ctx, packetSent, req, packet, transport.RemoteAddr())
	if err := s.writePacket(ctx, transport, packet); err != nil {
		return fmt.Errorf("sending %s: %w", req.Method(), err)
	}
	return nil
}

func responseMatchesRequestTransaction(req, resp sip.Message) bool {
	if got, want := sip.PendingKey(resp), sip.PendingKey(req); want != "" && got != want {
		return false
	}
	if want := strings.TrimSpace(sip.TopViaSentBy(req.Header("Via"))); want != "" {
		got := strings.TrimSpace(sip.TopViaSentBy(resp.Header("Via")))
		return sameSIPSentBy(got, want)
	}
	return true
}

func sameSIPSentBy(left, right string) bool {
	if strings.EqualFold(left, right) {
		return true
	}
	leftAddr, leftErr := netip.ParseAddrPort(left)
	rightAddr, rightErr := netip.ParseAddrPort(right)
	return leftErr == nil && rightErr == nil && leftAddr == rightAddr
}

func canonicalSIPSentBy(sentBy string) string {
	if addr, err := netip.ParseAddrPort(sentBy); err == nil {
		return addr.String()
	}
	return strings.ToLower(sentBy)
}

func exchangeReadTransports(requestTransport Transport, responseTransports []Transport) []Transport {
	if len(responseTransports) == 0 {
		return []Transport{requestTransport}
	}
	return uniqueTransports(responseTransports)
}
