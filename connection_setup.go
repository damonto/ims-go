package ims

import (
	"context"
	"errors"
	"fmt"
	"time"

	swutunnel "github.com/damonto/ims-go/swu/tunnel"
	"github.com/damonto/ims-go/wfcsetup"
	usim "github.com/damonto/wwan-go/sim"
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

	if err := c.openIMSWithPCSCFFailover(setupCtx, setup); err != nil {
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
	setupCtx, setupStop := c.newSetupContext(ctx, internal)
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
	if c.card != nil {
		c.state.mu.Unlock()
		return nil
	}
	reader, cfg := c.reader, c.cfg
	c.state.mu.Unlock()

	c.connectionStage(progressAttempt, stageSIMSetup)
	card, err := usim.New(ctx, reader, cfg.Logger)
	if err != nil {
		return fmt.Errorf("loading USIM: %w", err)
	}
	readyCfg, err := cfg.normalized(card)
	if err != nil {
		return err
	}
	if readyCfg.usesVoWiFi() {
		c.connectionStage(progressAttempt, stageWFCSetup)
		if err := c.checkWFCSetup(ctx, &readyCfg, card, purpose); err != nil {
			return err
		}
	}

	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed {
		return fmt.Errorf("connecting client: %w", ErrClientClosed)
	}
	c.card = card
	c.cfg = readyCfg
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
	c.clearUSSDSessionBindings()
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

func (c *Client) newSetupContext(ctx context.Context, internal bool) (context.Context, context.CancelFunc) {
	setupCtx, stop := c.state.context(ctx)
	timeout := initialConnectTimeout
	if internal {
		timeout = reconnectAttemptTimeout
	}
	timeoutCtx, timeoutCancel := context.WithTimeout(setupCtx, timeout)
	return timeoutCtx, func() {
		timeoutCancel()
		stop()
	}
}
