package sms

import "slices"

// RetryAdvice applies only to a segment explicitly rejected by the SMSC.
// The library never automatically resends a segment.
type RetryAdvice string

const (
	NoRetry    RetryAdvice = ""
	RetryIMS   RetryAdvice = "retry_ims"
	FallbackCS RetryAdvice = "fallback_cs"
)

// RetryPolicy overrides the Android RP-ERROR mapping by cause.
// Fallback takes precedence when a cause occurs in both lists.
type RetryPolicy struct {
	RetryIMS   []byte
	FallbackCS []byte
}

// Clone detaches the carrier policy from caller-owned slices.
func (p RetryPolicy) Clone() RetryPolicy {
	return RetryPolicy{RetryIMS: slices.Clone(p.RetryIMS), FallbackCS: slices.Clone(p.FallbackCS)}
}

// Advice follows AOSP SmsRPErrorCause and SmsRLStateMachine.getSendStatus.
func (p RetryPolicy) Advice(cause byte) RetryAdvice {
	if slices.Contains(p.FallbackCS, cause) {
		return FallbackCS
	}
	if slices.Contains(p.RetryIMS, cause) {
		return RetryIMS
	}
	switch cause {
	case 0, rpCauseUnassignedNumber, rpCauseOperatorDeterminedBarring, rpCauseCallBarred,
		rpCauseReserved, rpCauseNetworkOutOfOrder, rpCauseInvalidShortMessageTransferReference,
		rpCauseSemanticallyIncorrectMessage, rpCauseInvalidMandatoryInformation,
		rpCauseMessageNotCompatibleWithState, rpCauseInformationElementNotImplemented,
		rpCauseProtocolErrorUnspecified, rpCauseInterworkingUnspecified:
		return NoRetry
	case rpCauseShortMessageTransferRejected, rpCauseDestinationOutOfOrder, rpCauseUnidentifiedSubscriber,
		rpCauseFacilityRejected, rpCauseUnknownSubscriber, rpCauseCongestion, rpCauseResourcesUnavailable,
		rpCauseRequestedFacilityNotSubscribed, rpCauseRequestedFacilityNotImplemented, rpCauseMessageTypeNotImplemented:
		return FallbackCS
	default:
		// TS 24.011 table 8.4 (part 1) treats unlisted MO causes as
		// temporary failure (41). Keep the original cause on the report.
		return RetryIMS
	}
}
