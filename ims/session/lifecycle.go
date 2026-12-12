package session

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Run dispatches incoming messages until cancellation or a terminal error.
// It can be called only once. Cancel its context to stop dispatch.
func (s *Stack) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("running session: session is closed")
	}
	if s.started {
		s.mu.Unlock()
		return errors.New("running session: already started")
	}
	startErr := s.primaryErr
	if startErr == nil {
		startErr = ctx.Err()
	}
	s.started = true
	s.startErr = startErr
	s.running = startErr == nil
	inboundCh := s.inbound
	close(s.startedCh)
	s.mu.Unlock()
	defer s.finishRunning()
	if startErr != nil {
		return startErr
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.transportErrs:
			for {
				failure, ok := s.nextTransportFailure()
				if !ok {
					break
				}
				if err := s.handleTransportError(ctx, failure); err != nil {
					return err
				}
			}
		case inbound := <-inboundCh:
			if inbound.err != nil {
				if err := s.handleTransportError(ctx, inbound); err != nil {
					return err
				}
				continue
			}
			if err := s.dispatchInbound(ctx, inbound); err != nil {
				return err
			}
		}
	}
}

// StartupDone closes when Run has recorded its startup result. WaitStarted
// returns that result. Use WaitStarted directly when waiting for cancellation
// or for the stack to close before Run starts.
func (s *Stack) StartupDone() <-chan struct{} {
	return s.startedCh
}

// WaitStarted waits for Run to accept the primary transport or report a startup error.
func (s *Stack) WaitStarted(ctx context.Context) error {
	select {
	case <-s.startedCh:
	case <-s.closedCh:
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.started:
		return s.startErr
	case s.closed:
		return errors.New("waiting for session start: session is closed")
	default:
		return ctx.Err()
	}
}

func (s *Stack) finishRunning() {
	s.mu.Lock()
	s.running = false
	s.transportQueue = nil
	s.mu.Unlock()
}

func (s *Stack) timeoutContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	s.mu.Lock()
	closedCh := s.closedCh
	s.mu.Unlock()
	return contextWithDoneTimeout(closedCh, timeout)
}

func contextWithDone(done <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-done:
			cancel()
		case <-stop:
		}
	}()
	return ctx, func() {
		once.Do(func() {
			close(stop)
			cancel()
		})
	}
}

func contextWithDoneTimeout(done <-chan struct{}, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, stop := contextWithDone(done)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return ctx, func() {
		cancel()
		stop()
	}
}

var errSessionClosed = errors.New("session is closed")

// Close releases active transports and waits a bounded time for readers.
// Repeated calls do not close the transports again.
func (s *Stack) Close() error {
	return s.close(closeWaitTimeout)
}

func (s *Stack) close(waitTimeout time.Duration) error {
	state, ok := s.beginClose()
	if !ok {
		return nil
	}

	closeErr := closeTransports(state.transports)
	notifyErr := closeErr
	if notifyErr == nil {
		notifyErr = errSessionClosed
	}
	s.finishClose(state.processors, notifyErr)
	return errors.Join(closeErr, s.waitReadLoops(waitTimeout))
}

type closeState struct {
	transports []Transport
	processors []*processorEntry
}

func (s *Stack) beginClose() (closeState, bool) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return closeState{}, false
	}
	s.closed = true
	primary := s.primary
	aux := append([]Transport(nil), s.aux...)
	transports := make([]Transport, 0, len(aux)+1)
	for _, transport := range append(aux, primary) {
		if _, ok := s.active[transport]; ok {
			transports = append(transports, transport)
		}
	}
	transports = uniqueTransports(transports)
	processors := s.processorSnapshotCopy()
	closedCh := s.closedCh
	for _, attachment := range s.attachments {
		attachment.closed = true
	}
	s.attachments = make(map[Transport]*transportAttachment)
	s.active = make(map[Transport]struct{})
	s.responseRoutes = make(map[Transport]Transport)
	s.mu.Unlock()
	close(closedCh)

	return closeState{
		transports: transports,
		processors: processors,
	}, true
}

func closeTransports(transports []Transport) error {
	var err error
	for _, transport := range transports {
		err = errors.Join(err, transport.Close())
	}
	return err
}

func (s *Stack) finishClose(processors []*processorEntry, notifyErr error) {
	s.abortTransactions(notifyErr)
	s.clearServerTransactions()
	s.notifyProcessorsOnce(processors, notifyErr)
}

func (s *Stack) waitReadLoops(timeout time.Duration) error {
	s.readMu.Lock()
	s.readClosed = true
	s.readMu.Unlock()

	done := make(chan struct{})
	go func() {
		s.readWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return context.DeadlineExceeded
	}
}
