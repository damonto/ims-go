package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	imssession "github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ipsec/packet"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/gonet"
)

const (
	netstackTCPMSS          = 1024
	netstackTCPCloseTimeout = 500 * time.Millisecond
	netstackEphemeralBase   = 40000
	netstackEphemeralRange  = 20000
)

var (
	_ imssession.Transport = (*NetstackTCPConn)(nil)
	_ imssession.Transport = (*NetstackUDPConn)(nil)
)

type recoverableTCPConnectionError struct{ err error }

func (e *recoverableTCPConnectionError) Error() string         { return e.err.Error() }
func (e *recoverableTCPConnectionError) Unwrap() error         { return e.err }
func (e *recoverableTCPConnectionError) TransportUsable() bool { return true }

type TCPConfig struct {
	LocalPort  int
	RemotePort int
	RemoteIP   net.IP
}

type SecureTCPConfig struct {
	TCPConfig
	InnerLocalIP net.IP
	OutboundSPI  uint32
	InboundSPI   uint32
	Encryption   string
	Integrity    string
	Mode         string
	Associations *SecurityAssociations

	EncryptionKey []byte
	IntegrityKey  []byte
	OutboundSalt  [4]byte
	InboundSalt   [4]byte
}

type UDPConfig struct {
	LocalPort  int
	RemotePort int
	RemoteIP   net.IP
}

type SecureUDPConfig struct {
	UDPConfig
	InnerLocalIP net.IP
	OutboundSPI  uint32
	InboundSPI   uint32
	Encryption   string
	Integrity    string
	Mode         string
	Associations *SecurityAssociations

	EncryptionKey []byte
	IntegrityKey  []byte
	OutboundSalt  [4]byte
	InboundSalt   [4]byte
}

type tcpEndpointSet struct {
	local         *net.TCPAddr
	remote        *net.TCPAddr
	outerLocalIP  net.IP
	outerRemoteIP net.IP
	network       tcpip.NetworkProtocolNumber
}

type NetstackTCPConn struct {
	netstack *Netstack
	local    *net.TCPAddr
	remote   *net.TCPAddr
	passive  bool
	policy   *netstackSecurityPolicy

	mu     sync.Mutex
	conn   net.Conn
	server *netstackTCPListener
	closed bool

	readMu    sync.Mutex
	writeGate chan struct{}
	streamMu  sync.Mutex
	stream    []byte
	queued    [][]byte
	done      chan struct{}
	accept    chan net.Conn
	errCh     chan error
	closeOnce sync.Once
	closeErr  error
}

type netstackTCPListener struct {
	netstack   *Netstack
	key        netstackTCPListenerKey
	listener   net.Listener
	transports map[*NetstackTCPConn]struct{}
	done       chan struct{}
	exited     chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

type NetstackUDPConn struct {
	netstack *Netstack
	conn     net.PacketConn
	local    *net.UDPAddr
	remote   *net.UDPAddr
	policy   *netstackSecurityPolicy
	done     chan struct{}

	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

func (n *Netstack) DialTCP(ctx context.Context, cfg TCPConfig) (*NetstackTCPConn, error) {
	return n.dialTCP(ctx, cfg, nil)
}

func (n *Netstack) DialSecureTCP(ctx context.Context, cfg SecureTCPConfig) (*NetstackTCPConn, error) {
	return n.dialTCP(ctx, cfg.TCPConfig, &cfg)
}

func (n *Netstack) ListenSecureTCP(ctx context.Context, cfg SecureTCPConfig) (*NetstackTCPConn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	endpoints, err := n.tcpEndpoints(cfg.TCPConfig, cfg.InnerLocalIP, cfg.Mode)
	if err != nil {
		return nil, fmt.Errorf("listening IMS netstack TCP: %w", err)
	}
	policy, err := n.registerTCPPolicy(endpoints.local, endpoints.remote, endpoints.outerLocalIP, endpoints.outerRemoteIP, cfg)
	if err != nil {
		return nil, fmt.Errorf("listening IMS netstack TCP: %w", err)
	}
	conn := &NetstackTCPConn{
		writeGate: make(chan struct{}, 1),
		netstack:  n,
		local:     endpoints.local,
		remote:    endpoints.remote,
		passive:   true,
		policy:    policy,
		done:      make(chan struct{}),
		accept:    make(chan net.Conn, 1),
		errCh:     make(chan error, 1),
	}
	if err := n.registerTCPListener(conn, endpoints.network); err != nil {
		n.removeSecurity(policy)
		return nil, fmt.Errorf("listening IMS netstack TCP: %w", err)
	}
	return conn, nil
}

func (n *Netstack) registerTCPListener(conn *NetstackTCPConn, network tcpip.NetworkProtocolNumber) error {
	key := netstackTCPListenerKey{localIP: conn.local.IP.String(), port: conn.local.Port}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return n.closedErr()
	}
	listener := n.tcpListeners[key]
	start := false
	if listener == nil {
		opened, err := gonet.ListenTCPWithMaxSeg(n.stack, netstackFullAddress(conn.local.IP, conn.local.Port), network, netstackTCPMSS)
		if err != nil {
			n.mu.Unlock()
			return err
		}
		listener = &netstackTCPListener{
			netstack: n, key: key, listener: opened,
			transports: make(map[*NetstackTCPConn]struct{}), done: make(chan struct{}), exited: make(chan struct{}),
		}
		n.tcpListeners[key] = listener
		start = true
	}
	listener.transports[conn] = struct{}{}
	conn.server = listener
	n.mu.Unlock()
	if start {
		go listener.acceptLoop()
	}
	return nil
}

func (l *netstackTCPListener) acceptLoop() {
	defer close(l.exited)
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			l.netstack.mu.Lock()
			transports := make([]*NetstackTCPConn, 0, len(l.transports))
			for transport := range l.transports {
				transports = append(transports, transport)
			}
			l.netstack.mu.Unlock()
			for _, transport := range transports {
				select {
				case transport.errCh <- fmt.Errorf("accepting IMS netstack TCP connection: %w", err):
				default:
				}
			}
			return
		}

		// RemoteAddr takes the TCP endpoint lock. TCP writes can hold that
		// lock while acquiring netstack.mu.
		remote := conn.RemoteAddr()
		l.netstack.mu.Lock()
		var target *NetstackTCPConn
		for transport := range l.transports {
			if sameTCPAddr(remote, transport.remote) {
				target = transport
				break
			}
		}
		l.netstack.mu.Unlock()
		if target == nil {
			l.reportCloseError(conn.Close())
			continue
		}
		select {
		case target.accept <- conn:
		case <-target.done:
			l.reportCloseError(conn.Close())
		case <-l.done:
			l.reportCloseError(conn.Close())
			return
		}
	}
}

func (l *netstackTCPListener) reportCloseError(err error) {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return
	}
	l.netstack.session.Logger().Debug("closing unmatched IMS netstack TCP connection failed", "err", err)
}

func (n *Netstack) releaseTCPListener(listener *netstackTCPListener, conn *NetstackTCPConn) error {
	if listener == nil {
		return nil
	}
	n.mu.Lock()
	delete(listener.transports, conn)
	stop := len(listener.transports) == 0 && n.tcpListeners[listener.key] == listener
	if stop {
		delete(n.tcpListeners, listener.key)
	}
	n.mu.Unlock()
	if stop {
		return listener.stop()
	}
	return nil
}

func (n *Netstack) retireTCPPolicy(conn net.Conn, policy *netstackSecurityPolicy, key netstackFlowKey) {
	tcpConn, ok := conn.(*gonet.TCPConn)
	n.mu.Lock()
	closed := n.closed
	if ok && !closed {
		n.wg.Add(1)
	}
	n.mu.Unlock()
	if !ok || closed {
		n.removeSecurity(policy)
		n.clearFlow(key)
		return
	}
	go func() {
		defer n.wg.Done()
		ctx, cancel := contextWithDone(n.done)
		defer cancel()
		if err := tcpConn.WaitClosed(ctx); err != nil && !errors.Is(err, context.Canceled) {
			n.session.Logger().Debug("waiting for IMS netstack TCP connection close failed", "err", err)
		}
		n.removeSecurity(policy)
		n.clearFlow(key)
	}()
}

func (l *netstackTCPListener) stop() error {
	l.closeOnce.Do(func() {
		close(l.done)
		l.closeErr = netstackCloseError(l.listener.Close())
		<-l.exited
	})
	return l.closeErr
}

func (n *Netstack) dialTCP(ctx context.Context, cfg TCPConfig, secure *SecureTCPConfig) (*NetstackTCPConn, error) {
	var innerLocalIP net.IP
	var mode string
	if secure != nil {
		innerLocalIP = secure.InnerLocalIP
		mode = secure.Mode
	}
	endpoints, err := n.tcpEndpoints(cfg, innerLocalIP, mode)
	if err != nil {
		return nil, fmt.Errorf("dialing IMS netstack TCP: %w", err)
	}
	var policy *netstackSecurityPolicy
	if secure != nil {
		policy, err = n.registerTCPPolicy(endpoints.local, endpoints.remote, endpoints.outerLocalIP, endpoints.outerRemoteIP, *secure)
		if err != nil {
			return nil, fmt.Errorf("dialing IMS netstack TCP: %w", err)
		}
	}
	key := netstackFlowKeyForAddresses(packet.ProtocolTCP, endpoints.local.IP, endpoints.remote.IP, endpoints.local.Port, endpoints.remote.Port)
	var conn net.Conn
	err = n.withWriteContext(ctx, key, func() error {
		opened, dialErr := gonet.DialTCPWithBindAndMaxSeg(ctx, n.stack, netstackFullAddress(endpoints.local.IP, endpoints.local.Port), netstackFullAddress(endpoints.remote.IP, endpoints.remote.Port), endpoints.network, netstackTCPMSS)
		conn = opened
		return dialErr
	})
	if err != nil {
		n.removeSecurity(policy)
		return nil, fmt.Errorf("dialing IMS netstack TCP: %w", n.transportError(key, err))
	}
	local := cloneTCPAddr(conn.LocalAddr().(*net.TCPAddr))
	return &NetstackTCPConn{
		writeGate: make(chan struct{}, 1),
		netstack:  n,
		local:     local,
		remote:    endpoints.remote,
		policy:    policy,
		conn:      conn,
		done:      make(chan struct{}),
		accept:    make(chan net.Conn, 1),
		errCh:     make(chan error, 1),
	}, nil
}

func (n *Netstack) tcpEndpoints(cfg TCPConfig, configuredInnerLocalIP net.IP, mode string) (tcpEndpointSet, error) {
	outerLocal, outerRemote, err := connectedUDPAddrs(n.session, cfg.RemoteIP)
	if err != nil {
		return tcpEndpointSet{}, err
	}
	innerLocalIP, err := secureInnerLocalIP(configuredInnerLocalIP, outerLocal.IP, mode)
	if err != nil {
		return tcpEndpointSet{}, err
	}
	remotePort := cfg.RemotePort
	if remotePort == 0 {
		remotePort = standardSIPPort
	}
	localPort := cfg.LocalPort
	if localPort == 0 {
		random := randomUint32()
		localPort = netstackEphemeralBase + int(random%netstackEphemeralRange)
	}
	network, err := n.ensureAddress(innerLocalIP)
	if err != nil {
		return tcpEndpointSet{}, err
	}
	_, remoteNetwork, _, err := netstackIP(outerRemote.IP)
	if err != nil {
		return tcpEndpointSet{}, err
	}
	if remoteNetwork != network {
		return tcpEndpointSet{}, errors.New("local and remote TCP address families differ")
	}
	return tcpEndpointSet{
		local:         &net.TCPAddr{IP: append(net.IP(nil), innerLocalIP...), Port: localPort},
		remote:        tcpRemoteAddr(outerRemote, remotePort, cfg.RemoteIP),
		outerLocalIP:  append(net.IP(nil), outerLocal.IP...),
		outerRemoteIP: append(net.IP(nil), outerRemote.IP...),
		network:       network,
	}, nil
}

func (n *Netstack) registerTCPPolicy(local, remote *net.TCPAddr, outerLocalIP, outerRemoteIP net.IP, cfg SecureTCPConfig) (*netstackSecurityPolicy, error) {
	return n.registerSecurity(netstackSecurityConfig{
		protocol: packet.ProtocolTCP, localIP: local.IP, remoteIP: remote.IP,
		outerLocalIP: outerLocalIP, outerRemoteIP: outerRemoteIP,
		localPort: local.Port, remotePort: remote.Port, mode: cfg.Mode,
		outboundSPI: cfg.OutboundSPI, inboundSPI: cfg.InboundSPI,
		encryption: cfg.Encryption, integrity: cfg.Integrity, associations: cfg.Associations,
		encryptionKey: cfg.EncryptionKey, integrityKey: cfg.IntegrityKey,
		outboundSalt: cfg.OutboundSalt, inboundSalt: cfg.InboundSalt,
	})
}

func (n *Netstack) DialUDP(ctx context.Context, cfg UDPConfig) (*NetstackUDPConn, error) {
	return n.openUDP(ctx, cfg, nil, true)
}

func (n *Netstack) ListenUDP(ctx context.Context, cfg UDPConfig) (*NetstackUDPConn, error) {
	return n.openUDP(ctx, cfg, nil, false)
}

func (n *Netstack) DialSecureUDP(ctx context.Context, cfg SecureUDPConfig) (*NetstackUDPConn, error) {
	return n.openUDP(ctx, cfg.UDPConfig, &cfg, true)
}

func (n *Netstack) ListenSecureUDP(ctx context.Context, cfg SecureUDPConfig) (*NetstackUDPConn, error) {
	return n.openUDP(ctx, cfg.UDPConfig, &cfg, true)
}

func (n *Netstack) openUDP(ctx context.Context, cfg UDPConfig, secure *SecureUDPConfig, connected bool) (*NetstackUDPConn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	outerLocal, outerRemote, err := connectedUDPAddrs(n.session, cfg.RemoteIP)
	if err != nil {
		return nil, fmt.Errorf("opening IMS netstack UDP: %w", err)
	}
	innerLocalIP := outerLocal.IP
	if secure != nil {
		innerLocalIP, err = secureInnerLocalIP(secure.InnerLocalIP, outerLocal.IP, secure.Mode)
		if err != nil {
			return nil, fmt.Errorf("opening IMS netstack UDP: %w", err)
		}
	}
	network, err := n.ensureAddress(innerLocalIP)
	if err != nil {
		return nil, fmt.Errorf("opening IMS netstack UDP: %w", err)
	}
	local := &net.UDPAddr{IP: append(net.IP(nil), innerLocalIP...), Port: cfg.LocalPort}
	remote := udpRemoteAddr(outerRemote, cfg.RemotePort, cfg.RemoteIP)
	var policy *netstackSecurityPolicy
	if secure != nil {
		policy, err = n.registerSecurity(netstackSecurityConfig{
			protocol: packet.ProtocolUDP, localIP: local.IP, remoteIP: remote.IP,
			outerLocalIP: outerLocal.IP, outerRemoteIP: outerRemote.IP,
			localPort: local.Port, remotePort: remote.Port, mode: secure.Mode,
			outboundSPI: secure.OutboundSPI, inboundSPI: secure.InboundSPI,
			encryption: secure.Encryption, integrity: secure.Integrity, associations: secure.Associations,
			encryptionKey: secure.EncryptionKey, integrityKey: secure.IntegrityKey,
			outboundSalt: secure.OutboundSalt, inboundSalt: secure.InboundSalt,
		})
		if err != nil {
			return nil, fmt.Errorf("opening IMS netstack UDP: %w", err)
		}
	}
	var remoteAddress *tcpip.FullAddress
	if connected {
		remoteAddress = fullAddress(remote)
	}
	conn, err := gonet.DialUDP(n.stack, fullAddress(local), remoteAddress, network)
	if err != nil {
		n.removeSecurity(policy)
		return nil, fmt.Errorf("opening IMS netstack UDP: %w", err)
	}
	local = cloneUDPAddr(conn.LocalAddr().(*net.UDPAddr))
	if !connected {
		remote = nil
	}
	return &NetstackUDPConn{netstack: n, conn: conn, local: local, remote: remote, policy: policy, done: make(chan struct{})}, nil
}

func fullAddress(addr *net.UDPAddr) *tcpip.FullAddress {
	if addr == nil {
		return nil
	}
	full := netstackFullAddress(addr.IP, addr.Port)
	return &full
}

func (t *NetstackTCPConn) LocalAddr() net.Addr  { return cloneTCPAddr(t.local) }
func (t *NetstackTCPConn) RemoteAddr() net.Addr { return cloneTCPAddr(t.remote) }

// OutboundCapable reports whether this transport owns an initiated connection.
func (t *NetstackTCPConn) OutboundCapable() bool { return !t.passive }

// SecureTransport reports whether the connection is protected by an IPsec policy.
func (t *NetstackTCPConn) SecureTransport() bool { return t.policy != nil }

// SecurityAssociationID identifies the security context protecting the connection.
func (t *NetstackTCPConn) SecurityAssociationID() string {
	if t.policy == nil {
		return ""
	}
	return t.policy.associationID
}

func (t *NetstackTCPConn) flowKey() netstackFlowKey {
	return netstackFlowKeyForAddresses(packet.ProtocolTCP, t.local.IP, t.remote.IP, t.local.Port, t.remote.Port)
}

// acquireWrite includes queueing behind another write in the operation deadline.
func (t *NetstackTCPConn) acquireWrite(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case t.writeGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-t.writeGate
			return err
		}
		return nil
	}
}

func (t *NetstackTCPConn) WritePacket(ctx context.Context, data []byte) error {
	opCtx, cancel := t.operationContext(ctx)
	defer cancel()
	if err := t.acquireWrite(opCtx); err != nil {
		return err
	}
	defer func() { <-t.writeGate }()
	conn, err := t.awaitConn(opCtx)
	if err != nil {
		return err
	}
	err = t.netstack.withWriteContext(opCtx, t.flowKey(), func() error {
		return writeTCPConn(opCtx, conn, data)
	})
	if err != nil {
		return t.connectionErrorLocked("writing IMS netstack TCP packet", conn, err)
	}
	return nil
}

func (t *NetstackTCPConn) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	opCtx, cancel := t.operationContext(ctx)
	defer cancel()
	for {
		if err := opCtx.Err(); err != nil {
			return nil, nil, fmt.Errorf("reading IMS netstack TCP packet: %w", err)
		}
		t.streamMu.Lock()
		if msg, ok := t.dequeue(); ok {
			t.streamMu.Unlock()
			return msg, t.RemoteAddr(), nil
		}
		t.streamMu.Unlock()
		conn, err := t.awaitConn(opCtx)
		if err != nil {
			return nil, nil, err
		}
		buf := make([]byte, 64*1024)
		n, err := readTCPConn(opCtx, conn, buf)
		if n > 0 {
			t.streamMu.Lock()
			t.stream = append(t.stream, buf[:n]...)
			for {
				keepalive, rest, ok := netstackCRLFKeepAlive(t.stream)
				if !ok {
					break
				}
				t.queued = append(t.queued, keepalive)
				t.stream = rest
			}
			messages, rest, parseErr := imssession.StageSIPMessages(t.stream)
			if parseErr != nil {
				t.streamMu.Unlock()
				return nil, nil, fmt.Errorf("reading IMS netstack TCP packet: %w", parseErr)
			}
			t.stream = append([]byte(nil), rest...)
			t.queued = append(t.queued, messages...)
			t.streamMu.Unlock()
			if ctxErr := opCtx.Err(); ctxErr != nil {
				return nil, nil, fmt.Errorf("reading IMS netstack TCP packet: %w", ctxErr)
			}
			continue
		}
		if err == nil {
			continue
		}
		if ctxErr := opCtx.Err(); ctxErr != nil {
			return nil, nil, fmt.Errorf("reading IMS netstack TCP packet: %w", ctxErr)
		}
		return nil, nil, t.connectionError(opCtx, conn, netstackReadError(err))
	}
}

func (t *NetstackTCPConn) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-t.done:
			cancel()
		case <-stop:
		}
	}()
	return ctx, func() {
		once.Do(func() {
			close(stop)
			cancel()
		})
	}
}

func writeTCPConn(ctx context.Context, conn net.Conn, data []byte) (resultErr error) {
	if err := setConnDeadline(ctx, conn, true); err != nil {
		return fmt.Errorf("setting IMS netstack TCP write deadline: %w", err)
	}
	interrupted := make(chan struct{})
	var interruptErr error
	stopInterrupt := context.AfterFunc(ctx, func() {
		interruptErr = conn.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stopInterrupt() {
			<-interrupted
		}
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("clearing IMS netstack TCP write deadline: %w", err))
		}
		resultErr = errors.Join(resultErr, interruptErr)
	}()
	for written := 0; written < len(data); {
		n, err := conn.Write(data[written:])
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("zero bytes written")
		}
		written += n
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func readTCPConn(ctx context.Context, conn net.Conn, buf []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := setConnDeadline(ctx, conn, false); err != nil {
		return 0, err
	}
	interrupted := make(chan struct{})
	var interruptErr error
	stopInterrupt := context.AfterFunc(ctx, func() {
		interruptErr = conn.SetReadDeadline(time.Now())
		close(interrupted)
	})
	n, err := conn.Read(buf)
	if !stopInterrupt() {
		<-interrupted
	}
	if clearErr := conn.SetReadDeadline(time.Time{}); err == nil {
		err = clearErr
	}
	err = errors.Join(err, interruptErr)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, err
}

func (t *NetstackTCPConn) awaitConn(ctx context.Context) (net.Conn, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("using IMS netstack TCP connection: transport is closed")
	}
	if t.conn != nil {
		conn := t.conn
		t.mu.Unlock()
		return conn, nil
	}
	t.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, errors.New("using IMS netstack TCP connection: transport is closed")
	case err := <-t.errCh:
		return nil, t.netstack.transportError(t.flowKey(), err)
	case conn := <-t.accept:
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, errors.Join(errors.New("using IMS netstack TCP connection: transport is closed"), netstackCloseError(conn.Close()))
		}
		t.conn = conn
		t.mu.Unlock()
		return conn, nil
	}
}

func (t *NetstackTCPConn) connectionError(ctx context.Context, conn net.Conn, err error) error {
	if lockErr := t.acquireWrite(ctx); lockErr != nil {
		return lockErr
	}
	defer func() { <-t.writeGate }()
	return t.connectionErrorLocked("reading IMS netstack TCP packet", conn, err)
}

func (t *NetstackTCPConn) connectionErrorLocked(action string, conn net.Conn, err error) error {
	err = t.netstack.transportError(t.flowKey(), err)
	if t.netstack.terminalErr() != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if !t.passive {
		return fmt.Errorf("%s: %w", action, err)
	}
	t.mu.Lock()
	if t.conn == conn {
		t.conn = nil
		t.streamMu.Lock()
		t.stream = nil
		t.queued = nil
		t.streamMu.Unlock()
	}
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), netstackTCPCloseTimeout)
	closeErr := t.netstack.withWriteContext(ctx, t.flowKey(), conn.Close)
	cancel()
	return &recoverableTCPConnectionError{err: errors.Join(fmt.Errorf("%s: %w", action, err), netstackCloseError(closeErr))}
}

func (t *NetstackTCPConn) dequeue() ([]byte, bool) {
	if len(t.queued) == 0 {
		return nil, false
	}
	msg := t.queued[0]
	t.queued[0] = nil
	t.queued = t.queued[1:]
	return msg, true
}

func netstackCRLFKeepAlive(stream []byte) ([]byte, []byte, bool) {
	if len(stream) >= 4 && string(stream[:4]) == "\r\n\r\n" {
		return append([]byte(nil), stream[:4]...), stream[4:], true
	}
	if len(stream) >= 2 && string(stream[:2]) == "\r\n" {
		return append([]byte(nil), stream[:2]...), stream[2:], true
	}
	return nil, stream, false
}

func (t *NetstackTCPConn) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		conn := t.conn
		server := t.server
		t.conn = nil
		t.mu.Unlock()
		close(t.done)
		// Closing done cancels the writer before waiting for its slot.
		t.writeGate <- struct{}{}
		defer func() { <-t.writeGate }()
		if conn != nil {
			ctx, cancel := context.WithTimeout(context.Background(), netstackTCPCloseTimeout)
			t.closeErr = errors.Join(t.closeErr, netstackCloseError(t.netstack.withWriteContext(ctx, t.flowKey(), conn.Close)))
			cancel()
		}
		t.closeErr = errors.Join(t.closeErr, t.netstack.releaseTCPListener(server, t))
		if conn != nil {
			t.netstack.retireTCPPolicy(conn, t.policy, t.flowKey())
		} else {
			t.netstack.removeSecurity(t.policy)
			t.netstack.clearFlow(t.flowKey())
		}
	})
	return t.closeErr
}

func (t *NetstackUDPConn) LocalAddr() net.Addr  { return cloneUDPAddr(t.local) }
func (t *NetstackUDPConn) RemoteAddr() net.Addr { return cloneUDPAddr(t.remote) }

// SecureTransport reports whether the connection is protected by an IPsec policy.
func (t *NetstackUDPConn) SecureTransport() bool { return t.policy != nil }

// SecurityAssociationID identifies the security context protecting the connection.
func (t *NetstackUDPConn) SecurityAssociationID() string {
	if t.policy == nil {
		return ""
	}
	return t.policy.associationID
}

func (t *NetstackUDPConn) flowKey(remote *net.UDPAddr) netstackFlowKey {
	return netstackFlowKeyForAddresses(packet.ProtocolUDP, t.local.IP, remote.IP, t.local.Port, remote.Port)
}

func (t *NetstackUDPConn) WritePacket(ctx context.Context, data []byte) error {
	return t.WritePacketTo(ctx, data, nil)
}

func (t *NetstackUDPConn) WritePacketTo(ctx context.Context, data []byte, addr net.Addr) (resultErr error) {
	remote := net.Addr(t.remote)
	if t.policy == nil && addr != nil {
		remote = addr
	}
	if remote == nil {
		return errors.New("writing IMS netstack UDP packet: remote address is required")
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if err := setPacketDeadline(ctx, t.conn, true); err != nil {
		return fmt.Errorf("writing IMS netstack UDP packet: %w", err)
	}
	defer func() {
		if err := t.conn.SetWriteDeadline(time.Time{}); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("clearing IMS netstack UDP write deadline: %w", err))
		}
	}()
	remoteUDP, ok := remote.(*net.UDPAddr)
	if !ok || remoteUDP == nil {
		return errors.New("writing IMS netstack UDP packet: remote address is invalid")
	}
	key := t.flowKey(remoteUDP)
	err := t.netstack.withWriteContext(ctx, key, func() error {
		_, writeErr := t.conn.WriteTo(data, remote)
		return writeErr
	})
	if err != nil {
		return fmt.Errorf("writing IMS netstack UDP packet: %w", t.netstack.transportError(key, err))
	}
	return nil
}

func (t *NetstackUDPConn) ReadPacket(ctx context.Context) (data []byte, addr net.Addr, resultErr error) {
	if err := setPacketDeadline(ctx, t.conn, false); err != nil {
		return nil, nil, t.readError(ctx, err)
	}
	defer func() {
		if err := t.conn.SetReadDeadline(time.Time{}); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("clearing IMS netstack UDP read deadline: %w", err))
		}
	}()
	buf := make([]byte, 65535)
	n, addr, err := t.conn.ReadFrom(buf)
	if err != nil {
		return nil, nil, t.readError(ctx, err)
	}
	return append([]byte(nil), buf[:n]...), addr, nil
}

func (t *NetstackUDPConn) readError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	} else if terminalErr := t.netstack.terminalErr(); terminalErr != nil {
		err = terminalErr
	} else if errors.Is(err, io.EOF) {
		err = net.ErrClosed
	}
	return fmt.Errorf("reading IMS netstack UDP packet: %w", err)
}

func (t *NetstackUDPConn) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = netstackCloseError(t.conn.Close())
		t.netstack.removeSecurity(t.policy)
		if t.remote != nil {
			t.netstack.clearFlow(t.flowKey(t.remote))
		}
		close(t.done)
	})
	return t.closeErr
}

func netstackCloseError(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func setConnDeadline(ctx context.Context, conn net.Conn, write bool) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Time{}
	}
	if write {
		return conn.SetWriteDeadline(deadline)
	}
	return conn.SetReadDeadline(deadline)
}

func setPacketDeadline(ctx context.Context, conn net.PacketConn, write bool) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Time{}
	}
	if write {
		return conn.SetWriteDeadline(deadline)
	}
	return conn.SetReadDeadline(deadline)
}

func netstackReadError(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("peer closed connection")
	}
	return err
}

func sameTCPAddr(addr net.Addr, want *net.TCPAddr) bool {
	got, ok := addr.(*net.TCPAddr)
	return ok && want != nil && got.Port == want.Port && got.IP.Equal(want.IP)
}
