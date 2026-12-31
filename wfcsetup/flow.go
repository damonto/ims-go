// Package wfcsetup implements carrier Wi-Fi Calling entitlement and activation flows.
package wfcsetup

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
)

type flow interface {
	Check(context.Context) (Result, error)
	E911UpdateSupport(context.Context) (E911UpdateSupport, error)
}

type flowFactory func(Request) (flow, bool, error)

// A request URL may include an IMSI or access token. Keep the original
// error available to errors.Is and errors.AsType without printing the URL.
type privateRequestError struct{ cause error }

func (e privateRequestError) Unwrap() error { return e.cause }
func (e privateRequestError) Error() string { return "HTTP request failed" }

func redactRequestURL(err error) error {
	if _, ok := errors.AsType[*url.Error](err); ok {
		return privateRequestError{cause: err}
	}
	return err
}

func logCloseError(logger *slog.Logger, action string, closer io.Closer) {
	if err := closer.Close(); err != nil {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Debug(action, "err", err)
	}
}

func Check(ctx context.Context, req Request) (Result, error) {
	if err := req.validate(); err != nil {
		return Result{}, err
	}
	f, fallback, err := resolve(req)
	if err != nil {
		return Result{}, err
	}
	if f == nil {
		return fallback, nil
	}
	return f.Check(ctx)
}

func CheckE911UpdateSupport(ctx context.Context, req Request) (E911UpdateSupport, error) {
	req.Purpose = PurposeEmergencyAddressUpdate
	if err := req.validate(); err != nil {
		return E911UpdateSupport{}, err
	}
	f, _, err := resolve(req)
	if err != nil {
		return E911UpdateSupport{}, err
	}
	if f == nil {
		return E911UpdateSupport{
			Supported: false,
			Reason:    "no wfc setup profile matched",
		}, nil
	}
	return f.E911UpdateSupport(ctx)
}

func resolve(req Request) (flow, Result, error) {
	factories := [...]flowFactory{
		newVZWFlow,
		newTelusFlow,
		newO2UKFlow,
		newNSDSFlow,
		newTS43Flow,
		// A matched TS.43 profile takes precedence over a legacy Canada portal.
		newCanadaFlow,
	}
	for _, factory := range factories {
		f, ok, err := factory(req)
		if err != nil {
			return nil, Result{}, err
		}
		if ok {
			return f, Result{}, nil
		}
	}
	return nil, configNotFoundResult(req.Purpose), nil
}

func configNotFoundResult(purpose Purpose) Result {
	switch purpose {
	case PurposeActivation:
		return Result{Action: ActionAllowActivation, Entitled: true}
	case PurposeActivationRecheck:
		return Result{Action: ActionNone}
	case PurposeEmergencyAddressRecheck:
		return Result{Action: ActionNone}
	default:
		return Result{Action: ActionDenied}
	}
}

// Bound the decoded JSON, including the inflated contents of NSDS gzip
// responses. Entitlement replies normally contain just a few records.
const maxSetupResponseSize = 1 << 20

func readSetupResponse(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxSetupResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSetupResponseSize {
		return nil, errors.New("entitlement response exceeds 1 MiB")
	}
	return data, nil
}

func wrapResultError(result Result, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	return &Error{Err: err, Result: result}
}
