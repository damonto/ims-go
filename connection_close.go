package ims

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	imssip "github.com/damonto/ims-go/ims/sip"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
)

// Close releases local resources. A SIP rejection of deregistration is logged;
// transport, protocol, and local cleanup errors are returned to the caller.
// Concurrent and repeated calls return the same cleanup result.
func (c *Client) Close() error {
	return c.close(defaultCloseTimeout)
}

func (c *Client) close(waitTimeout time.Duration) error {
	return c.state.doClose(func() error {
		var err error
		active, ok := c.state.beginClose()
		if !ok {
			return nil
		}
		reader := c.reader
		c.notifyRegistrationChange()
		c.reader = nil

		if active != nil && active.scope != nil {
			active.scope.stop()
		}
		if c.state.waitCloseTasks(waitTimeout) {
			if c.cfg.IMS.RegistrationGroup != nil {
				err = errors.Join(err, c.deregisterActive(active))
			}
		} else {
			err = errors.Join(err, context.DeadlineExceeded)
		}
		err = errors.Join(err, c.closeActive(active))
		if reader != nil {
			err = errors.Join(err, wrapCloseError(closeActionReader, reader.Close()))
		}
		c.emitStatus(StatusClosed)
		c.events.close()
		return err
	})
}

func normalizeCloseError(err error) error {
	if allErrorLeaves(err, func(cause error) bool {
		return errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded)
	}) {
		return nil
	}
	return err
}

// A joined error may contain both an expected cancellation and a resource
// failure. Only suppress it when every leaf matches.
func allErrorLeaves(err error, match func(error) bool) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		children := wrapped.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !allErrorLeaves(child, match) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return allErrorLeaves(wrapped.Unwrap(), match)
	default:
		return match(err)
	}
}

type closeAction uint8

const (
	closeActionReader closeAction = iota
	closeActionAccess
	closeActionTunnel
	closeActionUSSDEndpoint
	closeActionVoiceEndpoint
	closeActionSMSEndpoint
	closeActionRegistrar
	closeActionIMSSession
)

func (a closeAction) String() string {
	switch a {
	case closeActionReader:
		return "closing reader"
	case closeActionAccess:
		return "closing access"
	case closeActionTunnel:
		return "closing tunnel"
	case closeActionUSSDEndpoint:
		return "closing USSD endpoint"
	case closeActionVoiceEndpoint:
		return "closing voice endpoint"
	case closeActionSMSEndpoint:
		return "closing SMS endpoint"
	case closeActionRegistrar:
		return "closing IMS registrar"
	case closeActionIMSSession:
		return "closing IMS session"
	default:
		return "closing resource"
	}
}

func wrapCloseError(action closeAction, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}

func (c *Client) closeActive(active *activeConn) error {
	if active == nil {
		return nil
	}
	return errors.Join(c.closeIMS(active), closeAccess(active.access, active.tunnel))
}

// Once opened, the access session owns the tunnel. Partial setup can leave
// the tunnel as the only resource to release.
func closeAccess(access accessSession, tunnel *swutunnel.Session) error {
	if access != nil {
		return wrapCloseError(closeActionAccess, normalizeCloseError(access.Close()))
	}
	if tunnel != nil {
		return wrapCloseError(closeActionTunnel, normalizeCloseError(tunnel.Close()))
	}
	return nil
}

func (c *Client) deregisterActive(active *activeConn) error {
	if active == nil {
		return nil
	}
	err := deregisterRegistrar(c.state.imsSnapshot(active).reg)
	if allErrorLeaves(err, func(cause error) bool {
		_, rejected := errors.AsType[*imssip.ResponseError](cause)
		return rejected
	}) {
		// A remote rejection cannot prevent local shutdown. Other failures may
		// originate in local registration cleanup and must remain observable.
		c.logger.Warn("IMS deregistration rejected during close", "err", err)
		return nil
	}
	return err
}

func deregisterRegistrar(reg *registration.Registrar) error {
	if reg == nil || !reg.State().Registered {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()
	return reg.DeregisterForShutdown(ctx)
}

func (c *Client) closeIMS(active *activeConn) error {
	stack := c.state.detachIMS(active)
	c.notifyRegistrationChange()
	c.clearUSSDSessionBindings()
	return stack.close()
}

func (s *connectSetup) closeIMS() error {
	var err error
	if s.imsCfg.RegistrationGroup != nil {
		err = deregisterRegistrar(s.ims.reg)
	}
	return errors.Join(err, s.ims.close())
}

func (s *connectSetup) closeIMSAfterFailure(cause error) error {
	if err := s.closeIMS(); err != nil {
		return errors.Join(cause, fmt.Errorf("closing failed IMS setup: %w", err))
	}
	return cause
}

func (r *imsStack) close() error {
	var err error
	if r.ussd != nil {
		err = errors.Join(err, wrapCloseError(closeActionUSSDEndpoint, r.ussd.Close()))
	}
	if r.voice != nil {
		err = errors.Join(err, wrapCloseError(closeActionVoiceEndpoint, r.voice.Close()))
	}
	if r.sms != nil {
		err = errors.Join(err, wrapCloseError(closeActionSMSEndpoint, r.sms.Close()))
	}
	if r.reg != nil {
		err = errors.Join(err, wrapCloseError(closeActionRegistrar, r.reg.Close()))
	}
	if r.sip != nil {
		err = errors.Join(err, wrapCloseError(closeActionIMSSession, normalizeCloseError(r.sip.Close())))
	}
	*r = imsStack{}
	return err
}
