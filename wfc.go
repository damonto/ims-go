package ims

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/damonto/ims-go/wfcsetup"
)

func (c *Client) checkWFCSetup(ctx context.Context, cfg *Config, card Card, purpose wfcsetup.Purpose) error {
	terminal := cfg.Terminal.trimmed()
	var httpClient *http.Client
	if cfg.Access.VoWiFi != nil && cfg.Access.VoWiFi.Underlay != nil {
		httpClient = underlayHTTPClient(cfg.Access.VoWiFi.Underlay)
	}
	result, err := wfcsetup.Check(ctx, wfcsetup.Request{
		Card:            card,
		WFC:             cfg.WFC,
		AuthenticateAKA: cfg.IMS.coordinatedAKA(card.EAPAKA),
		Device: wfcsetup.Device{
			IMEI:            terminal.ID,
			Vendor:          terminal.Vendor,
			Model:           terminal.Model,
			SoftwareVersion: terminal.SoftwareVersion,
		},
		Purpose:    purpose,
		Logger:     cfg.Logger,
		HTTPClient: httpClient,
	})
	if err == nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if result.Scheme == wfcsetup.SchemeO2UK {
		c.recordO2Decision(&result, err)
	}
	// Some carriers return a decision alongside an error. Skip callbacks
	// only when the check failed before producing a decision.
	if cfg.OnWFCSetup != nil && (err == nil || result.Action != wfcsetup.ActionNone) {
		cfg.OnWFCSetup(result.Clone())
	}
	if err != nil {
		if purpose == wfcsetup.PurposeActivationRecheck {
			if _, ok := errors.AsType[*wfcsetup.Error](err); !ok {
				return &wfcsetup.Error{Err: err, Result: result}
			}
		}
		return err
	}
	if err := wfcSetupResultError(result); err != nil {
		return err
	}
	applyWFCSetupMSISDN(cfg, result.MSISDN, card.MCC())
	return nil
}

func wfcSetupResultError(result wfcsetup.Result) error {
	err := wfcsetup.ErrDenied
	switch result.Action {
	case wfcsetup.ActionNone, wfcsetup.ActionAllowActivation:
		if result.Entitled {
			return nil
		}
	case wfcsetup.ActionOpenWebsheet:
		if result.Entitled && result.OptionalWebsheet {
			return nil
		}
		err = wfcsetup.ErrUserActionRequired
	case wfcsetup.ActionWait:
		err = wfcsetup.ErrPending
	}
	return &wfcsetup.Error{Err: err, Result: result}
}

func applyWFCSetupMSISDN(cfg *Config, msisdn, mcc string) {
	if strings.TrimSpace(cfg.IMS.PublicIdentity) != "" {
		return
	}
	msisdn = wfcSetupPublicMSISDN(msisdn, mcc)
	if msisdn == "" || cfg.IMS.HomeDomain == "" {
		return
	}
	cfg.IMS.PublicIdentity = "sip:" + msisdn + "@" + cfg.IMS.HomeDomain
}

func wfcSetupPublicMSISDN(msisdn, mcc string) string {
	msisdn = strings.TrimSpace(msisdn)
	if msisdn == "" {
		return ""
	}
	digits := strings.TrimPrefix(msisdn, "+")
	if digits == "" || len(digits) > 15 || strings.Trim(digits, "0123456789") != "" {
		return ""
	}
	if strings.HasPrefix(msisdn, "+") {
		return msisdn
	}
	// Only infer a NANP country code for US and Canadian subscriptions.
	switch mcc {
	case "302", "310", "311", "312", "313", "314", "315", "316":
	default:
		return msisdn
	}
	switch {
	case len(msisdn) == 10:
		return "+1" + msisdn
	case len(msisdn) == 11 && strings.HasPrefix(msisdn, "1"):
		return "+" + msisdn
	default:
		return msisdn
	}
}

// The client owns a single subscription. Retain its last positive O2 polling
// interval when a subsequent authorization omits poll-interval.
func (c *Client) recordO2Decision(result *wfcsetup.Result, err error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if err != nil || !result.Entitled {
		// Never reuse a cached grant after an explicit denial.
		if result.Action == wfcsetup.ActionDenied {
			c.state.wfcRecheckRequired = true
		}
		return
	}
	c.state.wfcRefreshRetries = 0
	c.state.wfcRecheckRequired = false
	if result.RefreshAfter > 0 {
		c.state.wfcRefreshInterval = result.RefreshAfter
	}
	result.RefreshAfter = c.state.wfcRefreshInterval
	if result.RefreshAfter > 0 {
		c.state.wfcRefreshAt = time.Now().Add(result.RefreshAfter)
	}
}

func (c *Client) nextWFCRefresh() time.Time {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	return c.state.wfcRefreshAt
}

// O2UkJobService schedules up to five half-hour retries for a temporary
// failure, separately from normal polling. Leave an existing IMS call intact.
func (c *Client) runWFCRefresh(ctx context.Context, check func(context.Context) error) {
	for {
		next := c.nextWFCRefresh()
		if next.IsZero() || sleepContext(ctx, time.Until(next)) != nil || ctx.Err() != nil {
			return
		}
		checkCtx, cancel := context.WithTimeout(ctx, initialConnectTimeout)
		err := check(checkCtx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			// A check that no longer supplies a schedule must not spin.
			if !c.nextWFCRefresh().After(next) {
				return
			}
			continue
		}
		c.emitError(err)
		c.state.mu.Lock()
		wait := c.state.wfcRefreshInterval
		if !c.state.wfcRecheckRequired && c.state.wfcRefreshRetries < 5 {
			c.state.wfcRefreshRetries++
			wait = max(30*time.Minute, ConnectRetryAfter(err))
		} else {
			c.state.wfcRefreshRetries = 0
		}
		c.state.wfcRefreshAt = time.Now().Add(wait)
		c.state.mu.Unlock()
	}
}
