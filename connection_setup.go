package ims

import (
	"context"
	"errors"
	"fmt"
	"time"

	swutunnel "github.com/damonto/ims-go/swu/tunnel"
	"github.com/damonto/ims-go/wfcsetup"
)

type connectSetup struct {
	progressAttempt uint64
	client          *Client
	setupStop       context.CancelFunc
	scope           *connectionScope
	access          accessSession
	tunnelCfg       swutunnel.Config
	imsCfg          ServiceConfig
	tunnel          *swutunnel.Session
	ims             imsStack
}

func (c *Client) connectOnce(ctx context.Context, internal bool, purpose wfcsetup.Purpose) (_ *activeConn, resultErr error) {
	if err := c.state.reserveConnect(internal); err != nil {
		return nil, fmt.Errorf("connecting client: %w", err)
	}
	progressAttempt := c.beginConnectionProgress("")
	defer func() {
		if resultErr != nil {
			c.finishConnectionProgress(progressAttempt, resultErr)
		}
	}()

	setup, setupCtx, err := c.prepareConnect(ctx, internal, purpose, progressAttempt)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := setup.rollback(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("rolling back connection setup: %w", err))
		}
		if resultErr != nil && !internal {
			c.emitConnectFailure(ctx, resultErr)
		}
	}()

	if !internal {
		c.emitStatus(StatusConnecting)
	}
	if err := c.openAccess(setupCtx, setup); err != nil {
		if c.cfg.usesVoWiFi() {
			c.recordSWUBackoff(err, time.Now())
		}
		return nil, err
	}
	if c.cfg.usesVoWiFi() {
		c.clearCurrentSWUBackoff()
	}

	// Access setup and SIP have distinct budgets. A short access
	// reconnect timeout must not cut off REGISTER or its authentication
	// challenge. Caller deadlines and client closure still win.
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	imsCtx, stopIMS := c.newSetupContext(ctx, internal, setup.imsCfg.SIPTimers.TF)
	defer stopIMS()
	if err := c.openIMSWithPCSCFFailover(imsCtx, setup); err != nil {
		return nil, err
	}

	active, err := c.commitConnect(setup)
	if err != nil {
		return nil, err
	}

	c.logger.Info("IMS registered")
	if !internal {
		c.emitStatus(StatusRegistered)
	}
	return active, nil
}

func (c *Client) prepareConnect(ctx context.Context, internal bool, purpose wfcsetup.Purpose, progressAttempt uint64) (*connectSetup, context.Context, error) {
	setupCtx, setupStop := c.newSetupContext(ctx, internal, 0)
	fail := func(err error) (*connectSetup, context.Context, error) {
		setupStop()
		c.finishConnectAttempt()
		return nil, nil, err
	}
	if err := c.ensureReady(setupCtx, purpose, progressAttempt); err != nil {
		return fail(err)
	}

	var tunnelCfg swutunnel.Config
	if c.cfg.usesVoWiFi() {
		if err := c.waitSWUBackoff(setupCtx, progressAttempt); err != nil {
			return fail(err)
		}
		tunnelCfg = c.cfg.Access.VoWiFi.Tunnel
		tunnelCfg.RemoteAddr = c.cfg.Access.VoWiFi.EPDG
		c.applySWUPDNTypeRestriction(&tunnelCfg)

		if tunnelCfg.RemoteAddr == "" {
			c.connectionStage(progressAttempt, stageEPDGResolve)
			return fail(errors.New("preparing connect: tunnel remote address is empty"))
		}
	}

	return &connectSetup{
		progressAttempt: progressAttempt,
		client:          c,
		setupStop:       setupStop,
		scope:           newConnectionScope(),
		tunnelCfg:       tunnelCfg,
		imsCfg:          c.cfg.IMS,
	}, setupCtx, nil
}

func (c *Client) ensureReady(ctx context.Context, purpose wfcsetup.Purpose, progressAttempt uint64) error {
	c.state.mu.Lock()
	if c.state.closed {
		c.state.mu.Unlock()
		return fmt.Errorf("connecting client: %w", ErrClientClosed)
	}
	reader, cfg, card := c.reader, c.cfg, c.card
	if c.state.wfcRecheckRequired || (!c.state.wfcRefreshAt.IsZero() && !time.Now().Before(c.state.wfcRefreshAt)) {
		purpose = wfcsetup.PurposeActivationRecheck
	}
	c.state.mu.Unlock()

	cached := card != nil
	if cached && (!cfg.usesVoWiFi() || purpose != wfcsetup.PurposeActivationRecheck) {
		return nil
	}
	if !cached {
		c.connectionStage(progressAttempt, stageSIMSetup)
		var err error
		card, err = loadSessionCard(ctx, reader, cfg.Logger)
		if err != nil {
			return fmt.Errorf("loading USIM: %w", err)
		}
		cfg, err = cfg.normalized(card)
		if err != nil {
			return err
		}
	}

	var checkErr error
	if cfg.usesVoWiFi() {
		c.connectionStage(progressAttempt, stageWFCSetup)
		checkErr = c.checkWFCSetup(ctx, &cfg, card, purpose)
	}

	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	// A carrier may skip the initial activation, but a failed recheck
	// must be retried even if the SIM has not been cached yet.
	if purpose == wfcsetup.PurposeActivationRecheck {
		c.state.wfcRecheckRequired = checkErr != nil
	}
	if checkErr != nil {
		return checkErr
	}
	if c.state.closed {
		return fmt.Errorf("connecting client: %w", ErrClientClosed)
	}
	if cached {
		// NSDS can supply the MSISDN for the first time on recheck.
		c.cfg.IMS.PublicIdentity = cfg.IMS.PublicIdentity
	} else {
		c.card = card
		c.cfg = cfg
	}
	return nil
}

func (c *Client) openAccess(ctx context.Context, setup *connectSetup) error {
	var (
		access accessSession
		err    error
	)
	switch {
	case c.cfg.Access.VoWiFi != nil:
		access, err = c.openVoWiFiAccess(ctx, setup)
	case c.cfg.Access.VoLTE != nil:
		access, err = c.openVoLTEAccess(ctx, setup)
	default:
		err = errors.New("opening access: access config is empty")
	}
	if err != nil {
		return err
	}
	setup.access = access
	return nil
}

func (c *Client) commitConnect(setup *connectSetup) (*activeConn, error) {
	active := &activeConn{
		progressAttempt: setup.progressAttempt,
		scope:           setup.scope,
		access:          setup.access,
		tunnel:          setup.tunnel,
		ims:             setup.ims,
	}

	if err := c.state.commitActive(active); err != nil {
		return nil, fmt.Errorf("connecting client: %w", err)
	}
	c.notifyRegistrationChange()
	if setup.setupStop != nil {
		setup.setupStop()
		setup.setupStop = nil
	}
	setup.client = nil
	setup.scope = nil
	setup.access = nil
	setup.tunnel = nil
	setup.ims = imsStack{}
	return active, nil
}

func (s *connectSetup) rollback() error {
	if s.client != nil {
		// A new attempt may reuse the same modem and network interface.
		defer s.client.finishConnectAttempt()
	}
	if s.setupStop != nil {
		s.setupStop()
	}
	if s.scope == nil {
		return nil
	}
	s.scope.stop()
	return errors.Join(s.closeIMS(), closeAccess(s.access, s.tunnel))
}

func (c *Client) finishConnectAttempt() {
	c.state.finishConnectAttempt()
}

func (c *Client) newSetupContext(ctx context.Context, internal bool, timerF time.Duration) (context.Context, context.CancelFunc) {
	timeout := initialConnectTimeout
	if internal {
		timeout = reconnectAttemptTimeout
	}
	if timerF > 0 {
		// IMS needs time for a REGISTER challenge, the authenticated
		// request and SUBSCRIBE. Access setup has no SIP transaction.
		timeout = max(timeout, 3*min(timerF, time.Duration(1<<63-1)/3))
	}
	parent, stop := c.state.context(ctx)
	timed, cancel := context.WithTimeout(parent, timeout)
	return timed, func() {
		cancel()
		stop()
	}
}
