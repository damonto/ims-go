package registration

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	"github.com/damonto/ims-go/ipsec"
)

type refreshRegisterState struct {
	adjustedExpires bool
	natPortAdjusted bool
	flow            Flow
}

// RFC 3261 delta-seconds is 1*DIGIT. Saturate values beyond the local
// duration range so a large Retry-After cannot wrap to a short wait.
func parseDeltaSeconds(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Trim(value, "0123456789") != "" {
		return 0, false
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds > uint64(math.MaxInt64/int64(time.Second)) {
		return time.Duration(math.MaxInt64), true
	}
	return time.Duration(seconds) * time.Second, true
}

func parseExpires(value string) (time.Duration, bool) {
	expires, ok := parseDeltaSeconds(value)
	// RFC 3261 §10.3 permits treating larger expirations as 2^32-1.
	return min(expires, math.MaxUint32*time.Second), ok
}

func retryAfterDelay(msg sip.Message) (time.Duration, bool) {
	value := strings.TrimSpace(msg.Header("Retry-After"))
	if value == "" {
		return 0, false
	}
	if cut := strings.IndexAny(value, ";("); cut >= 0 {
		value = value[:cut]
	}
	delay, ok := parseDeltaSeconds(value)
	return delay, ok && delay > 0
}

func statusClass(status int) int {
	return status / 100
}

// InitialRegistrationRetryAfter returns the Retry-After delay carried by an
// initial registration error or the remaining probation period from reginfo.
func InitialRegistrationRetryAfter(err error) (time.Duration, bool) {
	initial, ok := errors.AsType[*initialRegistrationRequired](err)
	if !ok {
		return 0, false
	}
	delay := max(initial.retryAfter, time.Until(initial.retryAt))
	return delay, delay > 0
}

// responseRecovery keeps the instructions from a failed response with that
// response when errors from several P-CSCFs are joined.
type responseRecovery struct {
	*sip.ResponseError
	delay    time.Duration
	reselect bool
}

func (e *responseRecovery) Unwrap() error { return e.ResponseError }

func firstResponseRecovery(err error) (*sip.ResponseError, *responseRecovery) {
	response, _ := errors.AsType[*sip.ResponseError](err)
	recovery, ok := errors.AsType[*responseRecovery](err)
	if ok && recovery.ResponseError == response {
		return response, recovery
	}
	return response, nil
}

// A REGISTER carrying AUTS can receive the same recovery instructions as a refresh.
func registerResponseError(resp sip.Message) error {
	switch resp.StatusCode() {
	case sipStatusUseProxy:
		return pcscfReselectionRequiredError(resp)
	case sipStatusForbidden, sipStatusRequestTimeout, sipStatusServerInternalError, sipStatusServerTimeout:
		return initialRegistrationRequiredError(resp)
	}
	err := sip.NewResponseError(resp)
	if delay, ok := retryAfterDelay(resp); ok && initialRegistrationRetryResponse(resp) {
		return &responseRecovery{ResponseError: err, delay: delay}
	}
	return err
}

// RetryAfterDelay reports the positive Retry-After for the first SIP response
// in err, or the remaining reginfo probation period when there is no response.
func RetryAfterDelay(err error) (time.Duration, bool) {
	response, recovery := firstResponseRecovery(err)
	if response == nil {
		return InitialRegistrationRetryAfter(err)
	}
	if recovery == nil || recovery.delay <= 0 {
		return 0, false
	}
	return recovery.delay, true
}

func (s *Registrar) reportRegisterRetryAfter(err error) {
	if s.cfg.OnRegisterRetryAfter != nil {
		if delay, ok := RetryAfterDelay(err); ok {
			s.cfg.OnRegisterRetryAfter(delay)
		}
	}
}

func InitialRegistrationRequired(err error) bool {
	_, ok := errors.AsType[*initialRegistrationRequired](err)
	return ok
}

func PCSCFReselectionRequired(err error) bool {
	_, recovery := firstResponseRecovery(err)
	return recovery != nil && recovery.reselect
}

// PCSCFFailoverRequired reports whether a registration response makes the
// current P-CSCF unavailable under TS 24.229 registration recovery rules.
func PCSCFFailoverRequired(err error, timerF time.Duration) bool {
	response, recovery := firstResponseRecovery(err)
	if response == nil {
		return false
	}
	if recovery != nil && recovery.reselect {
		return true
	}
	hasDelay := recovery != nil && recovery.delay > 0
	switch response.StatusCode {
	case sipStatusServerTimeout:
		return true
	case sipStatusServiceUnavailable:
		return !hasDelay || recovery.delay > timerF
	default:
		if statusClass(response.StatusCode) < 4 || statusClass(response.StatusCode) > 6 {
			return false
		}
		return !hasDelay
	}
}

func (s *Registrar) adjustRegisterExpiresFrom423(resp sip.Message, adjusted *bool) error {
	if *adjusted {
		return errors.New("repeated 423 response")
	}
	minExpires, ok := parseExpires(resp.Header("Min-Expires"))
	if !ok {
		return errors.New("invalid Min-Expires in 423 response")
	}
	s.mu.Lock()
	s.requestedExpires = max(s.requestedExpires, minExpires)
	s.mu.Unlock()
	*adjusted = true
	return nil
}

func (s *Registrar) buildRefreshRegister(ctx context.Context, flow Flow) (sip.Message, *security.Authorization, error) {
	auth, err := s.buildRegisterAuthorization(ctx, s.currentAuthChallenge())
	if err != nil {
		return sip.Message{}, nil, err
	}
	return s.buildRegisterForFlow(auth, flow.SecurityVerify, flow), auth, nil
}

func (s *Registrar) handleRefreshRegistration(ctx context.Context, resp sip.Message, state *refreshRegisterState, auth *security.Authorization) (bool, error) {
	if incompatibleNetworkAddressResponse(resp) && state.flow.SecurityVerify != nil && ipsec.ModeMatches(state.flow.SecurityVerify.Mod, ipsec.ModeUDPEncTunnel) {
		if state.natPortAdjusted {
			return false, errors.New("repeated incompatible network address response")
		}
		rotateNATProtectedPorts(&state.flow, false)
		state.natPortAdjusted = true
		return false, nil
	}
	switch resp.StatusCode() {
	case sipStatusOK:
		if err := s.verifyAuthenticationInfo(resp, auth); err != nil {
			return false, err
		}
		grant, err := s.checkRegisterResponse(resp, state.flow)
		if err != nil {
			return false, err
		}
		s.registrationCommitMu.Lock()
		if channelClosed(s.registrationMaintenanceStop) {
			s.registrationCommitMu.Unlock()
			return false, errRegistrationStopped
		}
		s.applyRegisterSuccess(resp, grant)
		s.registrationCommitMu.Unlock()
		return true, nil
	case sipStatusUnauthorized, sipStatusProxyAuthenticationRequired:
		if err := s.reauthenticateRefresh(ctx, resp, state.flow); err != nil {
			return false, err
		}
		return true, nil
	case sipStatusIntervalTooBrief:
		if err := s.adjustRegisterExpiresFrom423(resp, &state.adjustedExpires); err != nil {
			return false, err
		}
		return false, nil
	default:
		return false, fmt.Errorf("unexpected response: %w", registerResponseError(resp))
	}
}

func incompatibleNetworkAddressResponse(resp sip.Message) bool {
	if resp.StatusCode() != sipStatusBadRequest {
		return false
	}
	for _, warning := range sip.ParseWarningValues(resp.HeadersByName("Warning")) {
		if warning.Code == 301 && strings.Contains(strings.ToLower(warning.Text), "incompatible network address") {
			return true
		}
	}
	return false
}

func initialNATPortCollisionResponse(resp sip.Message) bool {
	if !incompatibleNetworkAddressResponse(resp) {
		return false
	}
	_, behindNAT, err := registerResponseNAT(resp)
	return err == nil && behindNAT
}

func initialRegistrationRetryResponse(resp sip.Message) bool {
	return statusClass(resp.StatusCode()) == 4 || statusClass(resp.StatusCode()) == 5 || statusClass(resp.StatusCode()) == 6
}

func registrationTimeoutRequiresInitial(err error) bool {
	return session.TimerF.Expired(err) || session.TransportFailed(err)
}

func initialRegistrationRequiredError(resp sip.Message) error {
	delay, _ := retryAfterDelay(resp)
	failure := &responseRecovery{ResponseError: sip.NewResponseError(resp), delay: delay}
	return fmt.Errorf("%w after %w", &initialRegistrationRequired{retryAfter: delay}, failure)
}

func initialRegistrationRequiredAfterError(err error) error {
	return fmt.Errorf("%w after %w", &initialRegistrationRequired{}, err)
}

func pcscfReselectionRequiredError(resp sip.Message) error {
	delay, _ := retryAfterDelay(resp)
	failure := &responseRecovery{ResponseError: sip.NewResponseError(resp), delay: delay, reselect: true}
	return fmt.Errorf("p-cscf reselection required after %w", failure)
}
