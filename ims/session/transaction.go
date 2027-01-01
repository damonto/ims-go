package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

type TransactionTimers struct {
	T1 time.Duration
	T2 time.Duration
	T4 time.Duration
	TB time.Duration
	TD time.Duration
	TF time.Duration
	TH time.Duration
	TJ time.Duration
	TL time.Duration
	TM time.Duration
}

type clientTransaction struct {
	session   *Stack
	transport Transport
	request   sip.Message
	key       string
	method    sip.Method
	reliable  bool
	timers    TransactionTimers

	responseCh chan inboundMessage
	resultCh   chan transactionResult
	cancelCh   chan struct{}

	cancelOnce sync.Once
	opts       ExchangeOptions
}

type clientTransactionState uint8

const (
	clientTransactionCalling clientTransactionState = iota
	clientTransactionTrying
	clientTransactionProceeding
	clientTransactionCompleted
	clientTransactionAccepted
	clientTransactionTerminated
)

type transactionResult struct {
	msg sip.Message
	err error
}

type TransactionTimeoutError struct {
	Method string
	Timer  string
}

// TransactionTimer identifies a SIP timer reported on transaction timeout.
type TransactionTimer string

const (
	TimerB TransactionTimer = "B"
	TimerF TransactionTimer = "F"
	TimerH TransactionTimer = "H"
)

// Expired reports whether err is a timeout for this timer.
func (timer TransactionTimer) Expired(err error) bool {
	return TransactionTimerExpired(err, string(timer))
}

func (timer TransactionTimer) timeout(method sip.Method) *TransactionTimeoutError {
	return &TransactionTimeoutError{Method: string(method), Timer: string(timer)}
}

func (e *TransactionTimeoutError) Error() string {
	return fmt.Sprintf("waiting for %s response: transaction timeout", e.Method)
}

func TransactionTimerExpired(err error, timer string) bool {
	timeout, ok := errors.AsType[*TransactionTimeoutError](err)
	if !ok {
		return false
	}
	return strings.EqualFold(timeout.Timer, timer)
}

type transactionSendError struct {
	err error
}

func (e *transactionSendError) Error() string {
	return e.err.Error()
}

func (e *transactionSendError) Unwrap() error {
	return e.err
}

func (e *transactionSendError) TransportFailed() bool {
	return true
}

type transportFailureError struct {
	err error
}

func (e *transportFailureError) Error() string {
	return e.err.Error()
}

func (e *transportFailureError) Unwrap() error {
	return e.err
}

func (e *transportFailureError) TransportFailed() bool {
	return true
}

type transportFailure interface {
	error
	TransportFailed() bool
}

func markTransportFailed(err error) error {
	if TransportFailed(err) {
		return err
	}
	return &transportFailureError{err: err}
}

// TransportFailed reports a fatal SIP transport failure. Context cancellation
// belongs to the caller's lifecycle and does not make a transport unavailable.
func TransportFailed(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	failure, ok := errors.AsType[transportFailure](err)
	return ok && failure.TransportFailed()
}

// DefaultTransactionTimers returns the default SIP transaction timers.
func DefaultTransactionTimers() TransactionTimers {
	return TransactionTimers{
		T1: 500 * time.Millisecond,
		T2: 4 * time.Second,
		T4: 5 * time.Second,
		TB: 32 * time.Second,
		TD: 32 * time.Second,
		TF: 32 * time.Second,
		TH: 32 * time.Second,
		TJ: 32 * time.Second,
		TL: 32 * time.Second,
		TM: 32 * time.Second,
	}
}

func (tt TransactionTimers) Normalized() (TransactionTimers, error) {
	if tt.T1 < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: T1 must be >= 0")
	}
	if tt.T2 < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: T2 must be >= 0")
	}
	if tt.T4 < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: T4 must be >= 0")
	}
	if tt.TB < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer B must be >= 0")
	}
	if tt.TD < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer D must be >= 0")
	}
	if tt.TF < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer F must be >= 0")
	}
	if tt.TH < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer H must be >= 0")
	}
	if tt.TJ < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer J must be >= 0")
	}
	if tt.TL < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer L must be >= 0")
	}
	if tt.TM < 0 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: Timer M must be >= 0")
	}
	if tt.T1 > time.Duration(1<<63-1)/64 {
		return TransactionTimers{}, errors.New("normalizing transaction timers: 64*T1 exceeds duration range")
	}
	defaults := DefaultTransactionTimers()
	if tt.T1 == 0 {
		tt.T1 = defaults.T1
	}
	if tt.T2 == 0 {
		tt.T2 = defaults.T2
	}
	if tt.T4 == 0 {
		tt.T4 = defaults.T4
	}
	if tt.TB == 0 {
		tt.TB = 64 * tt.T1
	}
	if tt.TD == 0 {
		tt.TD = defaults.TD
	}
	if tt.TF == 0 {
		tt.TF = 64 * tt.T1
	}
	if tt.TH == 0 {
		tt.TH = 64 * tt.T1
	}
	if tt.TJ == 0 {
		tt.TJ = 64 * tt.T1
	}
	if tt.TL == 0 {
		tt.TL = 64 * tt.T1
	}
	if tt.TM == 0 {
		tt.TM = 64 * tt.T1
	}
	return tt, nil
}

func newClientTransaction(s *Stack, transport Transport, req sip.Message, opts ExchangeOptions) *clientTransaction {
	return &clientTransaction{
		session:    s,
		transport:  transport,
		request:    req,
		key:        sip.PendingKey(req),
		method:     req.RequestMethod(),
		reliable:   transportIsReliable(transport),
		timers:     s.cfg.TransactionTimers,
		responseCh: make(chan inboundMessage, 8),
		resultCh:   make(chan transactionResult, 1),
		cancelCh:   make(chan struct{}),
		opts:       opts,
	}
}

func (tx *clientTransaction) start(ctx context.Context) error {
	if err := tx.session.registerTransaction(tx); err != nil {
		return err
	}
	timer, timeout := tx.initialTimer()
	timeoutErr := timer.timeout(tx.method)
	deadline := time.Now().Add(timeout)
	sendCtx, cancel := context.WithDeadlineCause(ctx, deadline, timeoutErr)
	err := tx.send(sendCtx, tx.request)
	cause := context.Cause(sendCtx)
	cancel()
	if errors.Is(cause, timeoutErr) {
		tx.abort(nil)
		tx.session.reportTransportFailure(tx.transport, timeoutErr)
		return timeoutErr
	}
	if err != nil {
		tx.abort(nil)
		transportErr := &transactionSendError{err: err}
		if TransportFailed(transportErr) {
			tx.session.reportTransportFailure(tx.transport, transportErr)
		}
		return transportErr
	}
	if tx.opts.OnSent != nil {
		tx.opts.OnSent(time.Now())
		tx.opts.OnSent = nil
	}
	go tx.run(deadline)
	return nil
}

func (tx *clientTransaction) initialTimer() (TransactionTimer, time.Duration) {
	if tx.method == sip.MethodInvite {
		return TimerB, tx.timers.TB
	}
	if limit := tx.opts.TimerFLimit; limit > 0 {
		return TimerF, min(tx.timers.TF, limit)
	}
	return TimerF, tx.timers.TF
}

func (tx *clientTransaction) await(ctx context.Context) (sip.Message, error) {
	select {
	case <-ctx.Done():
		tx.abort(nil)
		return sip.Message{}, ctx.Err()
	case result := <-tx.resultCh:
		if result.err != nil {
			return sip.Message{}, result.err
		}
		return result.msg, nil
	}
}

func (tx *clientTransaction) handleResponse(inbound inboundMessage) {
	select {
	case tx.responseCh <- inbound:
	case <-tx.cancelCh:
	}
}

func (tx *clientTransaction) acceptsResponse(msg sip.Message) bool {
	return responseMatchesRequestTransaction(tx.request, msg)
}

func (tx *clientTransaction) abort(err error) {
	tx.cancelOnce.Do(func() {
		close(tx.cancelCh)
		tx.session.unregisterTransaction(tx)
		if err != nil {
			tx.deliverError(err)
		}
	})
}

func (tx *clientTransaction) terminate() {
	tx.abort(nil)
}

func (tx *clientTransaction) deliverResponse(msg sip.Message) {
	select {
	case tx.resultCh <- transactionResult{msg: msg}:
	default:
	}
}

func (tx *clientTransaction) deliverError(err error) {
	select {
	case tx.resultCh <- transactionResult{err: err}:
	default:
	}
}

func (tx *clientTransaction) run(deadline time.Time) {
	if tx.method == sip.MethodInvite {
		tx.runInvite(deadline)
		return
	}
	tx.runNonInvite(deadline)
}

func (tx *clientTransaction) runNonInvite(deadline time.Time) {
	timerF := time.NewTimer(max(time.Until(deadline), 0))
	defer timerF.Stop()

	retransmitDelay := tx.timers.T1
	state := clientTransactionTrying
	var timerEC <-chan time.Time
	timerE := (*time.Timer)(nil)
	if !tx.reliable {
		timerE = time.NewTimer(retransmitDelay)
		timerEC = timerE.C
		defer timerE.Stop()
	}

	for {
		select {
		case <-tx.cancelCh:
			return
		case <-timerF.C:
			err := TimerF.timeout(tx.method)
			tx.abort(err)
			if state == clientTransactionTrying {
				tx.session.reportTransportFailure(tx.transport, err)
			}
			return
		case <-timerEC:
			if !tx.resend(state == clientTransactionTrying) {
				return
			}
			if state == clientTransactionProceeding {
				retransmitDelay = tx.timers.T2
			} else if retransmitDelay < tx.timers.T2 {
				retransmitDelay *= 2
				retransmitDelay = min(retransmitDelay, tx.timers.T2)
			}
			timerE.Reset(retransmitDelay)
		case inbound := <-tx.responseCh:
			if tx.opts.AcceptResponseTransport != nil && !tx.opts.AcceptResponseTransport(inbound.transport) {
				continue
			}
			resp := inbound.msg
			if isProvisionalResponse(resp) {
				if err := tx.notifyProvisional(resp); err != nil {
					tx.abort(err)
					return
				}
				state = clientTransactionProceeding
				continue
			}
			state = clientTransactionCompleted
			tx.deliverResponse(resp)
			if tx.reliable {
				tx.terminate()
				return
			}
			tx.awaitDrain(tx.timers.T4)
			return
		}
	}
}

func (tx *clientTransaction) runInvite(deadline time.Time) {
	timerB := time.NewTimer(max(time.Until(deadline), 0))
	defer timerB.Stop()

	retransmitDelay := tx.timers.T1
	state := clientTransactionCalling
	timerBC := timerB.C
	var timerAC <-chan time.Time
	timerA := (*time.Timer)(nil)
	if !tx.reliable {
		timerA = time.NewTimer(retransmitDelay)
		timerAC = timerA.C
		defer timerA.Stop()
	}

	for {
		select {
		case <-tx.cancelCh:
			return
		case <-timerBC:
			if state != clientTransactionCalling {
				continue
			}
			err := TimerB.timeout(tx.method)
			tx.abort(err)
			tx.session.reportTransportFailure(tx.transport, err)
			return
		case <-timerAC:
			if !tx.resend(true) {
				return
			}
			retransmitDelay *= 2
			timerA.Reset(retransmitDelay)
		case inbound := <-tx.responseCh:
			if tx.opts.AcceptResponseTransport != nil && !tx.opts.AcceptResponseTransport(inbound.transport) {
				continue
			}
			resp := inbound.msg
			switch {
			case isProvisionalResponse(resp):
				if err := tx.notifyProvisional(resp); err != nil {
					tx.abort(err)
					return
				}
				state = clientTransactionProceeding
				timerAC = nil
				stopTimer(timerA)
				timerBC = nil
				stopTimer(timerB)
			case resp.StatusCode() >= 200 && resp.StatusCode() < 300:
				state = clientTransactionAccepted
				if tx.opts.OnInviteAccepted != nil {
					tx.opts.OnInviteAccepted(resp)
				}
				tx.deliverResponse(resp)
				tx.awaitInviteAccepted(tx.timers.TM)
				return
			default:
				state = clientTransactionCompleted
				ack := buildInviteErrorACK(tx.request, resp)
				tx.deliverResponse(resp)
				if err := tx.sendACK(ack); err != nil {
					tx.abort(nil)
					tx.session.notifyProcessors(err)
					return
				}
				if tx.reliable {
					state = clientTransactionTerminated
					tx.terminate()
					return
				}
				tx.awaitInviteCompleted(ack, tx.timerD())
				return
			}
		}
	}
}

func (tx *clientTransaction) awaitInviteAccepted(timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-tx.cancelCh:
			return
		case <-timer.C:
			tx.terminate()
			return
		case inbound := <-tx.responseCh:
			if tx.opts.AcceptResponseTransport != nil && !tx.opts.AcceptResponseTransport(inbound.transport) {
				continue
			}
			resp := inbound.msg
			if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
				continue
			}
			ctx, cancel := tx.session.timeoutContext(max(tx.timers.T1, 250*time.Millisecond))
			err := tx.session.handleInboundResponse(ctx, resp)
			cancel()
			if err != nil {
				tx.session.logger.Warn("handling additional invite success response", "call_id", resp.Header("Call-ID"), "cseq", resp.Header("CSeq"), "err", err)
			}
		}
	}
}

func (tx *clientTransaction) notifyProvisional(resp sip.Message) error {
	ctx, cancel := tx.session.timeoutContext(max(tx.timers.T1, 250*time.Millisecond))
	defer cancel()
	if err := tx.session.handleInboundResponse(ctx, resp); err != nil {
		return fmt.Errorf("handling provisional %s response: %w", tx.method, err)
	}
	if tx.opts.OnProvisional != nil {
		tx.opts.OnProvisional(resp)
	}
	return nil
}

func (tx *clientTransaction) resend(reportFailure bool) bool {
	ctx, cancel := tx.session.timeoutContext(max(tx.timers.T1, 250*time.Millisecond))
	defer cancel()
	if err := tx.send(ctx, tx.request); err != nil {
		transportErr := &transactionSendError{err: fmt.Errorf("sending %s retransmission: %w", tx.method, err)}
		tx.abort(transportErr)
		if reportFailure && TransportFailed(transportErr) {
			tx.session.reportTransportFailure(tx.transport, transportErr)
		}
		return false
	}
	return true
}

func (s *Stack) reportTransportFailure(transport Transport, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return
	}
	for _, pending := range s.transportQueue {
		if pending.transport == transport {
			return
		}
	}
	s.transportQueue = append(s.transportQueue, inboundMessage{
		transport: transport,
		err:       markTransportFailed(err),
	})
	select {
	case s.transportErrs <- struct{}{}:
	default:
	}
}

func (s *Stack) nextTransportFailure() (inboundMessage, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.transportQueue) == 0 {
		return inboundMessage{}, false
	}
	failure := s.transportQueue[0]
	s.transportQueue[0] = inboundMessage{}
	s.transportQueue = s.transportQueue[1:]
	return failure, true
}

func (tx *clientTransaction) send(ctx context.Context, req sip.Message) error {
	return tx.session.writeRequest(ctx, tx.transport, req)
}

func (tx *clientTransaction) awaitDrain(timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-tx.cancelCh:
			return
		case <-timer.C:
			tx.terminate()
			return
		case <-tx.responseCh:
		}
	}
}

func (tx *clientTransaction) awaitInviteCompleted(ack sip.Message, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-tx.cancelCh:
			return
		case <-timer.C:
			tx.terminate()
			return
		case inbound := <-tx.responseCh:
			if tx.opts.AcceptResponseTransport != nil && !tx.opts.AcceptResponseTransport(inbound.transport) {
				continue
			}
			resp := inbound.msg
			if resp.StatusCode() >= 200 && resp.StatusCode() < 300 {
				tx.terminate()
				ctx, cancel := tx.session.timeoutContext(max(tx.timers.T1, 250*time.Millisecond))
				err := tx.session.handleInboundResponse(ctx, resp)
				cancel()
				if err != nil {
					tx.session.logger.Warn("handling late invite success response", "call_id", resp.Header("Call-ID"), "cseq", resp.Header("CSeq"), "err", err)
				}
				return
			}
			if resp.StatusCode() >= 300 && resp.StatusCode() < 700 {
				if err := tx.sendACK(ack); err != nil {
					tx.abort(nil)
					tx.session.notifyProcessors(err)
					return
				}
			}
		}
	}
}

func (tx *clientTransaction) sendACK(ack sip.Message) error {
	ctx, cancel := tx.session.timeoutContext(max(tx.timers.T1, 250*time.Millisecond))
	defer cancel()
	if err := tx.send(ctx, ack); err != nil {
		return fmt.Errorf("sending invite error ACK: %w", err)
	}
	return nil
}

func (tx *clientTransaction) timerD() time.Duration {
	if tx.reliable {
		return 0
	}
	if tx.timers.TD > 0 {
		return tx.timers.TD
	}
	return 32 * time.Second
}

func (s *Stack) registerTransaction(tx *clientTransaction) error {
	if tx.key == "" {
		return errors.New("registering transaction: key is empty")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("registering transaction: session is closed")
	}
	if _, exists := s.transactions[tx.key]; exists {
		s.mu.Unlock()
		return fmt.Errorf("registering transaction: duplicate key %q", tx.key)
	}
	s.transactions[tx.key] = tx
	s.notifyTransactionsChanged()
	s.mu.Unlock()
	return nil
}

func (s *Stack) unregisterTransaction(tx *clientTransaction) {
	s.mu.Lock()
	if current, ok := s.transactions[tx.key]; ok && current == tx {
		delete(s.transactions, tx.key)
		s.notifyTransactionsChanged()
	}
	s.mu.Unlock()
}

func (s *Stack) abortTransactions(err error) {
	s.mu.Lock()
	transactions := make([]*clientTransaction, 0, len(s.transactions))
	for _, tx := range s.transactions {
		transactions = append(transactions, tx)
	}
	s.mu.Unlock()
	for _, tx := range transactions {
		tx.abort(err)
	}
}

func (s *Stack) abortTransportTransactions(transport Transport, err error) {
	s.mu.Lock()
	clientTxs := make([]*clientTransaction, 0)
	for _, tx := range s.transactions {
		if tx.transport == transport || slices.Contains(tx.opts.ResponseTransports, transport) {
			clientTxs = append(clientTxs, tx)
		}
	}
	serverTxs := make([]*serverTransaction, 0)
	for _, tx := range s.serverTxs {
		if tx.transport == transport {
			serverTxs = append(serverTxs, tx)
		}
	}
	s.mu.Unlock()
	for _, tx := range clientTxs {
		tx.abort(err)
	}
	for _, tx := range serverTxs {
		tx.terminate()
	}
}

func transportIsReliable(transport Transport) bool {
	return sip.TransportForAddr(transport.LocalAddr()) == sip.TransportTCP
}

func buildInviteErrorACK(req, resp sip.Message) sip.Message {
	ack := sip.MethodACK.NewRequest(sip.RequestURI(req))
	ack.Headers.Add("Via", req.Header("Via"))
	for _, route := range req.HeadersByName("Route") {
		ack.Headers.Add("Route", route)
	}
	ack.Headers.Add("Max-Forwards", strconv.Itoa(sip.DefaultMaxForwards))
	ack.Headers.Add("From", req.Header("From"))
	ack.Headers.Add("To", resp.Header("To"))
	ack.Headers.Add("Call-ID", req.Header("Call-ID"))
	ack.SetRequestCSeq(sip.CSeqNumber(req.Header("CSeq")))
	if securityVerify := strings.TrimSpace(req.Header("Security-Verify")); securityVerify != "" {
		ack.Headers.Add("Security-Verify", securityVerify)
	}
	return ack
}

func stopTimer(timer *time.Timer) {
	if timer == nil {
		return
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
