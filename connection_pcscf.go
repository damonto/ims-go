package ims

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	imssession "github.com/damonto/ims-go/ims/session"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
)

// A Client has one subscriber and access configuration. Keep Retry-After
// deadlines across access sessions (TS 24.229 §§5.1.1.2.1, 5.1.1.4.1).
type pcscfRetryState struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (s *pcscfRetryState) deferAddress(ip net.IP, until time.Time) {
	if len(ip) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = make(map[string]time.Time)
	}
	key := ip.String()
	if until.After(s.until[key]) {
		s.until[key] = until
	}
}

type retryDeadline struct {
	operation string
	until     time.Time
}

func (e *retryDeadline) Error() string {
	return e.operation + " unavailable until " + e.until.Format(time.RFC3339Nano)
}

// available preserves discovery order and, if all candidates are blocked,
// reports when the first can be used again.
func (s *pcscfRetryState) available(ips []net.IP, now time.Time) ([]net.IP, error) {
	if s == nil {
		return ips, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, until := range s.until {
		if !now.Before(until) {
			delete(s.until, key)
		}
	}
	if len(s.until) == 0 || len(ips) == 0 {
		return ips, nil
	}
	allowed := make([]net.IP, 0, len(ips))
	var earliest time.Time
	for _, ip := range ips {
		until, blocked := s.until[ip.String()]
		if !blocked {
			allowed = append(allowed, ip)
		} else if earliest.IsZero() || until.Before(earliest) {
			earliest = until
		}
	}
	if len(allowed) == 0 {
		return nil, &retryDeadline{operation: "all P-CSCF addresses", until: earliest}
	}
	return allowed, nil
}

func (c *Client) openIMSWithPCSCFFailover(ctx context.Context, setup *connectSetup) error {
	reselector, ok := setup.access.(pcscfReselectingAccess)
	if !ok {
		return c.openIMS(ctx, setup)
	}
	// Selection removes the failed address. Only the remaining candidates
	// count toward the retry budget, including during IMS restoration.
	attempts := max(reselector.PCSCFCandidateCount(), 1)
	var errs error
	for attempt := range attempts {
		err := c.openIMS(ctx, setup)
		if err == nil {
			return nil
		}
		attemptErr := err
		if attempts > 1 {
			attemptErr = fmt.Errorf("connecting P-CSCF attempt %d: %w", attempt+1, err)
		}
		errs = errors.Join(errs, attemptErr)
		if closeErr := setup.closeIMS(); closeErr != nil {
			return errors.Join(errs, fmt.Errorf("closing failed IMS attempt: %w", closeErr))
		}
		if attempt+1 == attempts || ctx.Err() != nil || !pcscfFailoverRequired(err, setup.imsCfg.SIPTimers.TF) {
			return errs
		}
		c.finishConnectionProgress(setup.progressAttempt, err)
		if err := reselector.SelectNextPCSCF(); err != nil {
			return errors.Join(errs, err)
		}
	}
	return errs
}

func pcscfFailoverRequired(err error, timerF time.Duration) bool {
	if timerF <= 0 {
		timerF = imssession.DefaultTransactionTimers().TF
	}
	if registration.PCSCFFailoverRequired(err, timerF) ||
		imssession.TransactionTimerExpired(err, "B") ||
		imssession.TransactionTimerExpired(err, "F") ||
		imssession.TransportFailed(err) {
		return true
	}
	netErr, ok := errors.AsType[net.Error](err)
	return ok && netErr.Timeout()
}

func (r *connectionRunner) restoreIMSAfterSWUPCSCF(cause error) (bool, error) {
	if r.active == nil || r.active.tunnel == nil {
		return false, cause
	}
	if !swutunnel.PCSCFReselectionRequested(cause) {
		return false, cause
	}
	if err := r.client.restoreIMSAfterPCSCFReselection(r.active, cause); err != nil {
		return false, fmt.Errorf("restoring IMS after P-CSCF reselection: %w", err)
	}
	r.client.logger.Info("IMS restored after P-CSCF reselection")
	return true, nil
}

func (r *connectionRunner) restoreIMSAfterRegistrationPCSCF(cause error) (bool, error) {
	if r.active == nil || !pcscfFailoverRequired(cause, r.client.cfg.IMS.SIPTimers.TF) {
		return false, cause
	}
	var err error
	if r.active.tunnel != nil {
		err = r.client.restoreIMSAfterRegistrationPCSCFReselection(r.active)
	} else if access, ok := r.active.access.(pcscfReselectingAccess); ok {
		err = r.client.restoreIMSWithNextLTEPCSCF(r.active, access)
	} else {
		return false, cause
	}
	if err != nil {
		return false, errors.Join(cause, fmt.Errorf("restoring IMS after registration P-CSCF reselection: %w", err))
	}
	r.client.logger.Info("IMS restored after registration P-CSCF reselection")
	return true, nil
}

func (c *Client) restoreIMSWithNextLTEPCSCF(active *activeConn, access pcscfReselectingAccess) error {
	return c.restoreIMS(active, func() (accessSession, error) {
		if err := c.closeIMS(active); err != nil {
			return nil, err
		}
		if err := access.SelectNextPCSCF(); err != nil {
			return nil, err
		}
		return access, nil
	})
}

func (c *Client) restoreIMSAfterPCSCFReselection(active *activeConn, cause error) error {
	if active.tunnel == nil {
		return errors.New("tunnel is missing")
	}
	tunnelInfo, ok := swutunnel.PCSCFReselectionInfo(cause)
	if !ok {
		tunnelInfo = active.tunnel.Info()
	}
	return c.restoreIMSWithTunnelInfo(active, tunnelInfo)
}

func (c *Client) restoreIMSAfterRegistrationPCSCFReselection(active *activeConn) error {
	if active.tunnel == nil {
		return errors.New("tunnel is missing")
	}
	tunnelInfo := active.tunnel.Info()
	if access, ok := active.access.(*voWiFiAccess); ok {
		tunnelInfo = access.pcscfInfo()
	}
	stack := c.state.imsSnapshot(active)
	if stack.sip == nil {
		return c.state.connectionError(ErrClientNotConnected)
	}
	current := pcscfIPFromAddr(stack.sip.RemoteAddr())
	tunnelInfo, ok := nextPCSCFInfo(tunnelInfo, current)
	if !ok {
		return errors.New("no alternate P-CSCF")
	}
	return c.restoreIMSWithTunnelInfo(active, tunnelInfo)
}

func (c *Client) restoreIMSWithTunnelInfo(active *activeConn, info swutunnel.Info) error {
	return c.restoreIMS(active, func() (accessSession, error) {
		wifi, ok := active.access.(*voWiFiAccess)
		if !ok || wifi.netstack == nil {
			return nil, errors.New("VoWiFi userspace network stack is missing")
		}
		if err := c.closeIMS(active); err != nil {
			return nil, err
		}
		cfg := c.cfg.Access.VoWiFi.Tunnel
		cfg.RemoteAddr = c.cfg.Access.VoWiFi.EPDG
		return &voWiFiAccess{
			session:   active.tunnel,
			netstack:  wifi.netstack,
			tunnelCfg: cfg,
			info:      info,
		}, nil
	})
}

// Restoration replaces only IMS. The active connection retains ownership of
// the access resources even when opening or committing the new stack fails.
func (c *Client) restoreIMS(active *activeConn, prepareAccess func() (accessSession, error)) (resultErr error) {
	progressAttempt := c.beginConnectionProgress(stagePCSCF)
	defer func() {
		if resultErr != nil {
			c.finishConnectionProgress(progressAttempt, resultErr)
		}
	}()

	access, err := prepareAccess()
	if err != nil {
		return err
	}
	ctx, cancel := c.newIMSRestoreContext(active.scope)
	defer cancel()
	setup := &connectSetup{
		progressAttempt: progressAttempt,
		access:          access,
		imsCfg:          c.cfg.IMS,
	}
	if err := c.openIMSWithPCSCFFailover(ctx, setup); err != nil {
		return setup.closeIMSAfterFailure(err)
	}
	if err := c.commitIMSRestore(active, setup); err != nil {
		return setup.closeIMSAfterFailure(err)
	}
	c.emitStatus(StatusRegistered)
	return nil
}

func nextPCSCFInfo(info swutunnel.Info, current net.IP) (swutunnel.Info, bool) {
	ips := pcscfCandidateIPs(info)
	if len(ips) < 2 {
		return info, false
	}
	if len(current) == 0 {
		current = ips[0]
	}
	currentIndex := -1
	for i, ip := range ips {
		if ip.Equal(current) {
			currentIndex = i
			break
		}
	}
	if currentIndex < 0 {
		return info, false
	}
	remaining := make([]net.IP, 0, len(ips)-1)
	for offset := 1; offset < len(ips); offset++ {
		next := (currentIndex + offset) % len(ips)
		remaining = append(remaining, ips[next])
	}
	info.PCSCFIPs = remaining
	return info, true
}

func pcscfIPFromAddr(addr net.Addr) net.IP {
	switch addr := addr.(type) {
	case *net.TCPAddr:
		return append(net.IP(nil), addr.IP...)
	case *net.UDPAddr:
		return append(net.IP(nil), addr.IP...)
	default:
		return nil
	}
}

func (c *Client) commitIMSRestore(active *activeConn, setup *connectSetup) error {
	if err := c.state.restoreIMS(active, setup.ims, setup.access); err != nil {
		return err
	}
	active.progressAttempt = setup.progressAttempt
	c.notifyRegistrationChange()
	setup.ims = imsStack{}
	setup.access = nil
	c.clearUSSDSessionBindings()
	return nil
}

func (c *Client) newIMSRestoreContext(scope *connectionScope) (context.Context, context.CancelFunc) {
	setupCtx, stop := scope.context()
	if reconnectAttemptTimeout <= 0 {
		return setupCtx, stop
	}
	timeoutCtx, timeoutCancel := context.WithTimeout(setupCtx, reconnectAttemptTimeout)
	return timeoutCtx, func() {
		timeoutCancel()
		stop()
	}
}
