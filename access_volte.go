package ims

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	imssession "github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	imsvoice "github.com/damonto/ims-go/ims/voice"
	ipsectransport "github.com/damonto/ims-go/ipsec/transport"
	"github.com/damonto/ims-go/lte"
	lteipsec "github.com/damonto/ims-go/lte/ipsec"
)

type voLTEAccess struct {
	mu            sync.Mutex
	info          lte.PDNInfo
	network       voLTENetwork
	sipLocalIP    net.IP
	currentPCSCF  net.IP
	requireBearer bool
	bearerTimeout time.Duration
	pdn           lte.PDNSession
	ipsec         *lteipsec.Session
	netstack      *ipsectransport.Netstack
	logger        *slog.Logger
}

func (c *Client) openVoLTEAccess(ctx context.Context, setup *connectSetup) (*voLTEAccess, error) {
	c.connectionStage(setup.progressAttempt, stageIMSPDN)
	cfg := c.cfg.Access.VoLTE
	pdn, err := cfg.PDN.OpenIMSPDN(ctx, lte.PDNRequest{
		APN:     cfg.APN,
		PDNType: cfg.PDNType,
	})
	if err != nil {
		return nil, fmt.Errorf("opening VoLTE IMS PDN: %w", err)
	}
	if pdn == nil {
		return nil, errors.New("opening VoLTE access: IMS PDN provider returned a nil session")
	}
	closePDN := func(err error) (*voLTEAccess, error) {
		return nil, errors.Join(err, pdn.Close())
	}
	if err := ctx.Err(); err != nil {
		return closePDN(err)
	}
	info := applyVoLTEPDNConfig(*cfg, pdn.Info())
	if cfg.RequireVoPS && (!info.VoPSKnown || !info.VoPSSupported) {
		return closePDN(errors.New("opening VoLTE access: LTE IMS voice over PS support is not confirmed"))
	}
	if len(info.LocalIPv4) == 0 && len(info.LocalIPv6) == 0 {
		return closePDN(errors.New("opening VoLTE access: IMS PDN local address is unavailable"))
	}
	if len(info.PCSCFIPs) == 0 {
		return closePDN(errors.New("opening VoLTE access: P-CSCF address is unavailable"))
	}
	network, err := newVoLTENetwork(c.interfaceByName, info.InterfaceName)
	if err != nil {
		return closePDN(fmt.Errorf("opening VoLTE access: %w", err))
	}
	return &voLTEAccess{
		info:          info,
		network:       network,
		pdn:           pdn,
		requireBearer: cfg.RequireDedicatedBearer,
		bearerTimeout: cfg.VoiceBearerTimeout,
		logger:        c.cfg.Logger,
	}, nil
}

func (a *voLTEAccess) OpenIMS(ctx context.Context, cfg accessIMSConfig) (imsAccess, error) {
	a.mu.Lock()
	info := a.info
	a.mu.Unlock()
	candidates := info.PCSCFAddresses()
	routable := candidates[:0]
	for _, ip := range candidates {
		if _, ok := info.RouteTo(ip); ok {
			routable = append(routable, ip)
		}
	}
	candidates, err := cfg.pcscfRetry.available(routable, time.Now())
	if err != nil {
		return imsAccess{}, err
	}
	info.PCSCFIPs = candidates
	route, ok := info.RouteToPCSCF()
	if !ok {
		return imsAccess{}, errors.New("opening IMS over VoLTE: IMS PDN route to P-CSCF is unavailable")
	}
	a.mu.Lock()
	a.currentPCSCF = route.RemoteIP
	a.mu.Unlock()
	transport, err := a.openSIPTransportTo(ctx, cfg, route)
	if err != nil {
		return imsAccess{}, err
	}
	ipsecSession, err := lteipsec.NewSessionWithConfig(lteipsec.SessionConfig{
		LocalIP:        route.LocalIP,
		RemoteIP:       route.RemoteIP,
		Logger:         a.logger,
		PacketListener: a.network,
	})
	if err != nil {
		return imsAccess{}, errors.Join(err, transport.Close())
	}
	netstack, err := ipsectransport.NewNetstack(ipsecSession)
	if err != nil {
		return imsAccess{}, errors.Join(
			fmt.Errorf("opening VoLTE userspace network stack: %w", err),
			ipsecSession.Close(),
			transport.Close(),
		)
	}
	a.mu.Lock()
	a.ipsec = ipsecSession
	a.netstack = netstack
	a.sipLocalIP = append(net.IP(nil), route.LocalIP...)
	a.mu.Unlock()
	return imsAccess{
		SIP: transport,
		OpenReliableSIP: func(ctx context.Context) (imssession.Transport, error) {
			reliableCfg := cfg
			reliableCfg.Transport = sip.TransportTCP
			return a.openSIPTransportTo(ctx, reliableCfg, route)
		},
		Security: a.openSecurity(route.RemoteIP, ipsecSession, netstack),
		OpenMedia: func(ctx context.Context, cfg imsvoice.MediaConfig) (imsvoice.MediaTransport, error) {
			return a.openMedia(ctx, cfg)
		},
		WaitMediaReady:  a.waitMediaReady,
		WaitMediaBearer: a.voiceBearerWaiter(),
	}, nil
}

// IR.92 §§ 2.4.2.3 and 2.4.3.1 distinguish the bearer for a specific flow
// from the network-wide VoPS indicator. Keep unknown state explicit.
func (a *voLTEAccess) voiceBearerWaiter() func(context.Context, imsvoice.MediaConfig) (<-chan struct{}, error) {
	a.mu.Lock()
	provider, ok := a.pdn.(lte.VoiceBearerProvider)
	localIP := a.sipLocalIP
	a.mu.Unlock()
	if !ok && !a.requireBearer {
		return nil
	}
	return func(ctx context.Context, cfg imsvoice.MediaConfig) (<-chan struct{}, error) {
		if !ok {
			return nil, errors.New("VoLTE dedicated voice bearer feedback is unavailable")
		}
		ctx, cancel := context.WithTimeout(ctx, a.bearerTimeout)
		defer cancel()
		lost, err := provider.WaitVoiceBearer(ctx, lte.VoiceFlow{
			LocalIP: append(net.IP(nil), localIP...), LocalPort: cfg.LocalPort,
			RemoteIP: append(net.IP(nil), cfg.RemoteIP...), RemotePort: cfg.RemotePort,
		})
		if err == nil {
			err = ctx.Err()
		}
		return lost, err
	}
}

func (a *voLTEAccess) waitMediaReady(ctx context.Context, _ imsvoice.MediaConfig) error {
	// The voice layer calls this after opening the RTP transport. Treat that
	// ordering point as locally ready because not every device exposes IMS
	// dedicated-bearer state; this confirms signaling order, not actual QoS.
	return ctx.Err()
}

func (a *voLTEAccess) openSIPTransportTo(ctx context.Context, cfg accessIMSConfig, route lte.Route) (imssession.Transport, error) {
	remotePort := cfg.SIPServerPort
	if remotePort == 0 {
		remotePort = defaultSIPServerPort
	}
	switch cfg.Transport {
	case sip.TransportTCP:
		local := &net.TCPAddr{IP: append(net.IP(nil), route.LocalIP...)}
		remote := &net.TCPAddr{IP: append(net.IP(nil), route.RemoteIP...), Port: remotePort}
		conn, err := a.network.DialTCP(ctx, local, remote)
		if err != nil {
			return nil, fmt.Errorf("opening tcp transport: %w", err)
		}
		transport, err := imssession.NewTCPTransport(conn)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("opening tcp transport: %w", err), conn.Close())
		}
		return transport, nil
	case sip.TransportUDP:
		local := &net.UDPAddr{IP: append(net.IP(nil), route.LocalIP...)}
		remote := &net.UDPAddr{IP: append(net.IP(nil), route.RemoteIP...), Port: remotePort}
		conn, err := a.network.ListenUDP(ctx, local)
		if err != nil {
			return nil, fmt.Errorf("opening udp transport: %w", err)
		}
		transport, err := imssession.NewUDPTransport(conn, remote)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("opening udp transport: %w", err), conn.Close())
		}
		return transport, nil
	default:
		return nil, fmt.Errorf("opening sip transport: unsupported transport %q", cfg.Transport)
	}
}

func (a *voLTEAccess) openSecurity(remoteIP net.IP, session *lteipsec.Session, netstack *ipsectransport.Netstack) imsSecurity {
	associations := ipsectransport.NewSecurityAssociations()
	enable := func(ctx context.Context, mode string) error {
		if err := session.Enable(ctx, mode); err != nil {
			return fmt.Errorf("opening VoLTE IPsec transport: %w", err)
		}
		return nil
	}
	return imsSecurity{
		DialSecureUDP: func(ctx context.Context, secure imssession.SecureUDPConfig) (imssession.Transport, error) {
			if err := enable(ctx, secure.Mode); err != nil {
				return nil, err
			}
			return netstack.DialSecureUDP(ctx, ipsectransport.SecureUDPConfig{
				InnerLocalIP: secure.InnerLocalIP,
				UDPConfig:    ipsectransport.UDPConfig{LocalPort: secure.LocalPort, RemotePort: secure.RemotePort, RemoteIP: remoteIP},
				OutboundSPI:  secure.OutboundSPI, InboundSPI: secure.InboundSPI,
				Encryption: secure.Encryption, EncryptionKey: secure.EncryptionKey,
				Integrity: secure.Integrity, IntegrityKey: secure.IntegrityKey,
				Mode: secure.Mode, OutboundSalt: secure.OutboundSalt, InboundSalt: secure.InboundSalt, Associations: associations,
			})
		},
		ListenSecureUDP: func(ctx context.Context, secure imssession.SecureUDPConfig) (imssession.Transport, error) {
			if err := enable(ctx, secure.Mode); err != nil {
				return nil, err
			}
			return netstack.ListenSecureUDP(ctx, ipsectransport.SecureUDPConfig{
				InnerLocalIP: secure.InnerLocalIP,
				UDPConfig:    ipsectransport.UDPConfig{LocalPort: secure.LocalPort, RemotePort: secure.RemotePort, RemoteIP: remoteIP},
				OutboundSPI:  secure.OutboundSPI, InboundSPI: secure.InboundSPI,
				Encryption: secure.Encryption, EncryptionKey: secure.EncryptionKey,
				Integrity: secure.Integrity, IntegrityKey: secure.IntegrityKey,
				Mode: secure.Mode, OutboundSalt: secure.OutboundSalt, InboundSalt: secure.InboundSalt, Associations: associations,
			})
		},
		DialSecureTCP: func(ctx context.Context, secure imssession.SecureTCPConfig) (imssession.Transport, error) {
			if err := enable(ctx, secure.Mode); err != nil {
				return nil, err
			}
			return netstack.DialSecureTCP(ctx, ipsectransport.SecureTCPConfig{
				InnerLocalIP: secure.InnerLocalIP,
				TCPConfig:    ipsectransport.TCPConfig{LocalPort: secure.LocalPort, RemotePort: secure.RemotePort, RemoteIP: remoteIP},
				OutboundSPI:  secure.OutboundSPI, InboundSPI: secure.InboundSPI,
				Encryption: secure.Encryption, EncryptionKey: secure.EncryptionKey,
				Integrity: secure.Integrity, IntegrityKey: secure.IntegrityKey,
				Mode: secure.Mode, OutboundSalt: secure.OutboundSalt, InboundSalt: secure.InboundSalt, Associations: associations,
			})
		},
		ListenSecureTCP: func(ctx context.Context, secure imssession.SecureTCPConfig) (imssession.Transport, error) {
			if err := enable(ctx, secure.Mode); err != nil {
				return nil, err
			}
			return netstack.ListenSecureTCP(ctx, ipsectransport.SecureTCPConfig{
				InnerLocalIP: secure.InnerLocalIP,
				TCPConfig:    ipsectransport.TCPConfig{LocalPort: secure.LocalPort, RemotePort: secure.RemotePort, RemoteIP: remoteIP},
				OutboundSPI:  secure.OutboundSPI, InboundSPI: secure.InboundSPI,
				Encryption: secure.Encryption, EncryptionKey: secure.EncryptionKey,
				Integrity: secure.Integrity, IntegrityKey: secure.IntegrityKey,
				Mode: secure.Mode, OutboundSalt: secure.OutboundSalt, InboundSalt: secure.InboundSalt, Associations: associations,
			})
		},
	}
}

func (a *voLTEAccess) openMedia(ctx context.Context, cfg imsvoice.MediaConfig) (imsvoice.MediaTransport, error) {
	a.mu.Lock()
	// Reselection and shutdown replace these values without mutating their slices.
	info, sipLocalIP := a.info, a.sipLocalIP
	a.mu.Unlock()
	if info.VoPSKnown && !info.VoPSSupported {
		return nil, errors.New("opening voice media transport: LTE IMS voice over PS is unavailable")
	}
	route, ok := info.RouteTo(cfg.RemoteIP)
	if !ok {
		return nil, errors.New("opening voice media transport: local IMS PDN address is unavailable")
	}
	if len(sipLocalIP) == 0 {
		return nil, errors.New("opening voice media transport: registered SIP local address is unavailable")
	}
	if !route.LocalIP.Equal(sipLocalIP) {
		return nil, errors.New("opening voice media transport: media address family differs from registered SIP flow")
	}
	return openVoLTEMediaTransport(ctx, a.network, route.LocalIP, cfg)
}

func (a *voLTEAccess) Close() error {
	a.mu.Lock()
	netstack := a.netstack
	a.netstack = nil
	ipsecSession := a.ipsec
	a.ipsec = nil
	a.sipLocalIP = nil
	pdn := a.pdn
	a.pdn = nil
	a.mu.Unlock()

	err := closeVoLTESecurity(netstack, ipsecSession)
	if pdn != nil {
		err = errors.Join(err, pdn.Close())
	}
	return err
}

func (a *voLTEAccess) PCSCFCandidateCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.info.PCSCFCandidateCount()
}

func (a *voLTEAccess) SelectNextPCSCF() error {
	a.mu.Lock()
	peer := a.currentPCSCF
	if len(peer) == 0 {
		peer = a.info.DefaultPCSCFIP()
	}
	next, ok := a.info.WithNextPCSCFAfter(peer)
	if !ok {
		a.mu.Unlock()
		return errors.New("selecting next P-CSCF: no alternate P-CSCF")
	}
	netstack := a.netstack
	a.netstack = nil
	ipsecSession := a.ipsec
	a.ipsec = nil
	a.sipLocalIP = nil
	a.mu.Unlock()
	if err := closeVoLTESecurity(netstack, ipsecSession); err != nil {
		return fmt.Errorf("selecting next P-CSCF: %w", err)
	}
	a.mu.Lock()
	a.info = next
	a.currentPCSCF = nil
	a.mu.Unlock()
	return nil
}

func closeVoLTESecurity(netstack *ipsectransport.Netstack, ipsecSession *lteipsec.Session) error {
	var err error
	if netstack != nil {
		if closeErr := netstack.Close(); closeErr != nil {
			err = fmt.Errorf("closing VoLTE userspace network stack: %w", closeErr)
		}
	}
	if ipsecSession != nil {
		if closeErr := ipsecSession.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing LTE IPsec session: %w", closeErr))
		}
	}
	return err
}

func applyVoLTEPDNConfig(cfg lte.Config, info lte.PDNInfo) lte.PDNInfo {
	if len(cfg.PCSCFIPs) != 0 {
		info.PCSCFIPs = cloneNetIPs(cfg.PCSCFIPs)
	}
	switch lte.PDNType(cfg.PDNType) {
	case lte.PDNTypeIPv4:
		info.LocalIPv6 = nil
	case lte.PDNTypeIPv6:
		info.LocalIPv4 = nil
	}
	return info
}

func cloneNetIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		out = append(out, append(net.IP(nil), ip...))
	}
	return out
}
