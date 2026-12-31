// Package tunnel establishes and maintains SWu IPsec tunnels to an ePDG.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damonto/ims-go/swu/handshake"
	"github.com/damonto/ims-go/swu/ike"
)

type Session struct {
	conn                          net.PacketConn
	nativeESP                     net.PacketConn
	natDetected                   bool
	owned                         bool
	outerRemote                   *net.UDPAddr
	outerNAT                      *net.UDPAddr
	useNATT                       bool
	ikeFragmentationSupported     bool
	cfg                           Config
	logger                        *slog.Logger
	invalidMessageIDNotifyTimeout time.Duration
	outerWriteMu                  sync.Mutex

	mu sync.RWMutex
	tunnelConnection
	ikeAssociation
	childAssociation
	saLifetime
	ikeMessageIDs
	ikeExchangeState

	attachmentsMu sync.RWMutex
	attachments   []*sessionAttachment

	closeCh          chan struct{}
	closeOnce        sync.Once
	closeSocketsOnce sync.Once
	closeSocketsErr  error
	wg               sync.WaitGroup
}

type inboundIKE struct {
	data     []byte
	payloads []ike.Payload
	addr     *net.UDPAddr
	err      error
}

const (
	defaultCloseTimeout = 5 * time.Second
	outerReadPollDelay  = 250 * time.Millisecond
	maxUDPPacketSize    = 64 * 1024
	childSADrainWindow  = 2 * time.Minute
	ikeSADrainWindow    = 2 * time.Minute
)

func Dial(ctx context.Context, cfg Config) (*Session, error) {
	cfg, err := cfg.Normalized()
	if err != nil {
		return nil, fmt.Errorf("normalizing session config: %w", err)
	}
	remote, err := resolveDialRemote(cfg)
	if err != nil {
		return nil, err
	}
	conn, owned, err := openSessionPacketConn(ctx, cfg, remote)
	if err != nil {
		return nil, err
	}
	if err := ensureDialContext(ctx, conn, owned); err != nil {
		return nil, err
	}
	s := newSession(cfg, conn, owned, remote)
	if cfg.ListenESP != nil {
		s.nativeESP, err = s.openNativeESP(ctx)
		if err != nil {
			return nil, errors.Join(err, s.closeSockets())
		}
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, s.closeSockets())
		}
	}
	return s, nil
}

func (s *Session) openNativeESP(ctx context.Context) (net.PacketConn, error) {
	network := "ip4:50"
	if s.outerRemote.IP.To4() == nil {
		network = "ip6:50"
	}
	local, ok := s.conn.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil {
		return nil, errors.New("opening native ESP socket: missing UDP local address")
	}
	bind := ""
	if len(local.IP) != 0 {
		bind = (&net.IPAddr{IP: local.IP, Zone: local.Zone}).String()
	}
	conn, err := s.cfg.ListenESP(ctx, network, bind)
	if err != nil {
		return nil, fmt.Errorf("opening native ESP socket: %w", err)
	}
	if conn == nil {
		return nil, errors.New("opening native ESP socket: nil packet connection")
	}
	return conn, nil
}

func handshakeESPKeys(keys ESPKeys) handshake.ESPKeys {
	return handshake.ESPKeys{
		EncryptionInitiator: append([]byte(nil), keys.EncryptionInitiator...),
		IntegrityInitiator:  append([]byte(nil), keys.IntegrityInitiator...),
		EncryptionResponder: append([]byte(nil), keys.EncryptionResponder...),
		IntegrityResponder:  append([]byte(nil), keys.IntegrityResponder...),
	}
}

func resolveDialRemote(cfg Config) (*net.UDPAddr, error) {
	return resolveUDPAddr(cfg.RemoteAddr, defaultValue(cfg.InitialPort, defaultIKEPort))
}

func openSessionPacketConn(ctx context.Context, cfg Config, remote *net.UDPAddr) (net.PacketConn, bool, error) {
	if cfg.PacketConn != nil {
		return cfg.PacketConn, false, nil
	}
	network := "udp"
	if remote != nil {
		switch {
		case remote.IP.To4() != nil:
			network = "udp4"
		case remote.IP.To16() != nil:
			network = "udp6"
		}
	}
	listenAddr := cfg.LocalAddr
	if listenAddr == "" {
		if network == "udp6" {
			listenAddr = "[::]:0"
		} else {
			listenAddr = ":0"
		}
	}
	if cfg.ListenPacket != nil {
		conn, err := cfg.ListenPacket(ctx, network, listenAddr)
		if err != nil {
			return nil, false, fmt.Errorf("listening on %s: %w", listenAddr, err)
		}
		return conn, true, nil
	}
	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return nil, false, fmt.Errorf("listening on %s: %w", listenAddr, err)
	}
	return conn, true, nil
}

func ensureDialContext(ctx context.Context, conn net.PacketConn, owned bool) error {
	select {
	case <-ctx.Done():
		if owned && conn != nil {
			return errors.Join(ctx.Err(), conn.Close())
		}
		return ctx.Err()
	default:
		return nil
	}
}

func newSession(cfg Config, conn net.PacketConn, owned bool, remote *net.UDPAddr) *Session {
	useNATT := remote.Port == cfg.NATTPort
	return &Session{
		conn:                          conn,
		owned:                         owned,
		outerRemote:                   remote,
		outerNAT:                      &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: cfg.NATTPort, Zone: remote.Zone},
		useNATT:                       useNATT,
		cfg:                           cfg,
		logger:                        cfg.Logger.With("component", "swu"),
		closeCh:                       make(chan struct{}),
		invalidMessageIDNotifyTimeout: defaultInvalidMessageIDNotifyTimeout,
		ikeExchangeState: ikeExchangeState{
			ikeRequestGate: make(chan struct{}, 1),
			rekeyWake:      make(chan struct{}, 1),
		},
	}
}

func (s *Session) commitConnect(state *connectState) {
	if state.established.LivenessTimeout <= 0 {
		state.established.LivenessTimeout = state.sessionLivenessTimeout()
	}
	s.mu.Lock()
	s.connected = true
	s.connecting = false
	s.useNATT = state.useNATT
	s.natDetected = state.natDetected
	s.ikeFragmentationSupported = state.ikeFragmentationSupported
	s.tunnel = infoFromHandshake(state.established.Info)
	s.ike = state.crypto
	s.pendingIKESA = ikeSARekeyResult{}
	s.pendingIKESAReady = false
	s.retiredIKESAs = nil
	s.ikeLocalInitiator = true
	s.tunnelErr = nil
	s.initiatorSPI = state.initiatorSPI
	s.responderSPI = state.responderSPI
	s.nextMessageID = state.established.NextMessageID
	s.nextPeerMessageID = 0
	s.deviceIdentity = state.established.DeviceIdentity
	s.espSeq = 0
	s.inboundReplay.Reset()
	now := time.Now()
	s.lastProtectedRx = now
	s.lastProtectedTx = now
	s.ikeSAExpiresAt = childSAExpiry(now, s.cfg.IKESALifetime)
	s.ikeSARekeyAt = childSARekeyTime(now, s.cfg.IKESALifetime, s.cfg.IKESARekeyMargin)
	s.ikeSAByteExpiresAt = saByteExpiry(s.cfg.IKESAByteLifetime)
	s.ikeSAByteRekeyAt = saByteRekeyLimit(s.cfg.IKESAByteLifetime, s.cfg.IKESAByteRekeyMargin)
	s.ikeSAInboundBytes = 0
	s.ikeSAOutboundBytes = 0
	s.ikeSARekeying = false
	s.simultaneousIKESA = simultaneousIKESARekey{}
	s.childSAExpiresAt = childSAExpiry(now, s.cfg.ChildSALifetime)
	s.childSARekeyAt = childSARekeyTime(now, s.cfg.ChildSALifetime, s.cfg.ChildSARekeyMargin)
	s.childSAByteExpiresAt = saByteExpiry(s.cfg.ChildSAByteLifetime)
	s.childSAByteRekeyAt = saByteRekeyLimit(s.cfg.ChildSAByteLifetime, s.cfg.ChildSAByteRekeyMargin)
	s.childSAInboundBytes = 0
	s.childSAOutboundBytes = 0
	s.childSARekeying = false
	s.simultaneousChildSA = simultaneousChildSARekey{}
	s.livenessTimeout = state.established.LivenessTimeout
	if state.useNATT {
		s.natKeepaliveInterval = s.cfg.NATKeepaliveInterval
	} else {
		s.natKeepaliveInterval = 0
	}
	s.informWaiters = make(map[ikeMessageKey]chan inboundIKE)
	s.informResponses = make(map[uint32][][]byte)
	s.informResponseReqs = make(map[uint32][]byte)
	s.ikeFragments = make(map[ikeMessageKey]*ikeFragmentReassembly)
	s.outboundESP = state.outboundESPCodec()
	s.inboundESP = state.inboundESPCodec()
	s.retiredChildSAs = nil
	s.pendingChildSA = pendingChildSA{}
	s.mu.Unlock()
}

func (s *Session) startBackgroundLoops() {
	s.startBackgroundLoop(func() { s.readLoop(s.conn, s.handleOuterPacket) })
	if s.nativeESP != nil {
		s.startBackgroundLoop(func() { s.readLoop(s.nativeESP, s.handleNativeESP) })
	}
	s.startBackgroundLoop(s.livenessLoop)
	s.startBackgroundLoop(s.natKeepaliveLoop)
	s.startBackgroundLoop(s.ikeSARekeyLoop)
	s.startBackgroundLoop(s.childSARekeyLoop)
}

func (s *Session) startBackgroundLoop(run func()) {
	s.wg.Add(1)
	go run()
}

func (s *Session) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()
	if err := s.sendDeleteRequest(ctx); err != nil {
		s.logger.Debug("sending IKE delete request failed", "err", err)
	}
	s.closeSession()
	err := s.closeSockets()
	s.wg.Wait()
	s.discardSecurityAssociations(nil)
	return err
}

func (s *Session) closeSockets() error {
	s.closeSocketsOnce.Do(func() {
		if s.owned && s.conn != nil {
			if err := s.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeSocketsErr = err
			}
		}
		if s.nativeESP != nil {
			if err := s.nativeESP.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeSocketsErr = errors.Join(s.closeSocketsErr, err)
			}
		}
	})
	return s.closeSocketsErr
}

func (s *Session) isClosed() bool {
	select {
	case <-s.closeCh:
		return true
	default:
		return false
	}
}

func (s *Session) closeSession() {
	s.attachmentsMu.Lock()
	defer s.attachmentsMu.Unlock()
	s.closeOnce.Do(func() { close(s.closeCh) })
}

func resolveUDPAddr(value string, defaultPort int) (*net.UDPAddr, error) {
	if strings.TrimSpace(value) == "" {
		return nil, errors.New("dialing session: remote address is empty")
	}
	if _, _, err := net.SplitHostPort(value); err != nil {
		if addrErr, ok := err.(*net.AddrError); ok && strings.Contains(addrErr.Err, "missing port") {
			value = net.JoinHostPort(value, strconv.Itoa(defaultPort))
		}
	}
	remote, err := net.ResolveUDPAddr("udp", value)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", value, err)
	}
	return remote, nil
}

func defaultValue(value, fallback int) int {
	if value != 0 {
		return value
	}
	return fallback
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}
