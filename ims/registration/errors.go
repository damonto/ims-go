package registration

import (
	"errors"
	"time"
)

// ErrRegistrationReplaced means a preferred access flow successfully replaced
// this registrar's network binding.
var ErrRegistrationReplaced = errors.New("ims registration replaced by preferred flow")

var (
	errRegisterBindingMissing    = errors.New("register response omitted current binding")
	errRegistrationStopped       = errors.New("ims registration flow is stopping")
	errNetworkDeregistered       = errors.New("ims registration terminated by network")
	errInitialRegistrationNeeded = errors.New("initial registration required")
	errSecureSAExpired           = errors.New("ims security association lifetime expired")
	errSecurityAgreementInvalid  = errors.New("security agreement is invalid")
)

type initialRegistrationRequired struct {
	retryAfter time.Duration
	retryAt    time.Time // absolute probation deadline from reginfo
}

func (e *initialRegistrationRequired) Error() string {
	return errInitialRegistrationNeeded.Error()
}

func (e *initialRegistrationRequired) Is(target error) bool {
	return target == errInitialRegistrationNeeded
}
