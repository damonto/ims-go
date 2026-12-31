package ims

import (
	"context"
	"errors"
	"fmt"

	"github.com/damonto/ims-go/ims/registration"
	"github.com/damonto/ims-go/wfcsetup"
)

type connectionRunner struct {
	client    *Client
	active    *activeConn
	done      func()
	reconnect func(error) (*activeConn, error)
	initial   bool
}

func (c *Client) startConnectionRunner(active *activeConn, done func()) <-chan struct{} {
	runner := connectionRunner{
		client:    c,
		active:    active,
		done:      done,
		reconnect: c.reconnect,
		initial:   true,
	}
	return runner.start()
}

func (r connectionRunner) start() <-chan struct{} {
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		r.run()
	}()
	return runDone
}

func (r *connectionRunner) run() {
	defer r.done()
	for {
		if !r.runOnce() {
			return
		}
	}
}

func (r *connectionRunner) runOnce() bool {
	started, err := r.runIMS()
	initial := r.initial
	r.initial = false
	// Connect still owns cleanup until the first SIP stack starts.
	if err == nil || r.active.scope.stopped() || (initial && !started) {
		return false
	}
	return r.recover(err)
}

func (r *connectionRunner) recover(cause error) bool {
	if !errors.Is(cause, registration.ErrRegistrationReplaced) {
		progress := r.client.ConnectionProgress()
		if progress.Status == ProgressReady {
			r.client.connectionStage(progress.Attempt, stageIMSLost)
		}
		r.client.finishConnectionProgress(progress.Attempt, cause)
	}
	restored, cause := r.restoreIMSAfterSWUPCSCF(cause)
	if restored {
		return true
	}
	restored, cause = r.restoreIMSAfterRegistrationPCSCF(cause)
	if restored {
		return true
	}
	return r.reconnectAfterIMSFailure(cause)
}

type imsRunResult struct {
	task imsTask
	err  error
}

type imsTask uint8

const (
	imsTaskRunSession imsTask = iota
	imsTaskMaintainRegistration
)

func (t imsTask) String() string {
	switch t {
	case imsTaskRunSession:
		return "running IMS session"
	case imsTaskMaintainRegistration:
		return "maintaining IMS registration"
	default:
		return "running IMS"
	}
}

func (r *connectionRunner) runIMS() (bool, error) {
	stack := r.client.state.imsSnapshot(r.active)
	if stack.sip == nil || stack.reg == nil {
		return false, r.client.state.connectionError(ErrClientNotConnected)
	}
	runCtx, cancel := r.active.scope.context()
	defer cancel()

	var refreshDone chan struct{}
	if !r.client.nextWFCRefresh().IsZero() {
		refreshDone = make(chan struct{})
		go func() {
			defer close(refreshDone)
			r.client.runWFCRefresh(runCtx, func(ctx context.Context) error {
				cfg := r.client.cfg
				return r.client.checkWFCSetup(ctx, &cfg, r.client.card, wfcsetup.PurposeActivationRecheck)
			})
		}()
	}
	results := make(chan imsRunResult, 2)
	go func() {
		results <- imsRunResult{task: imsTaskRunSession, err: stack.sip.Run(runCtx)}
	}()
	go func() {
		results <- imsRunResult{task: imsTaskMaintainRegistration, err: stack.reg.Maintain(runCtx)}
	}()

	var first imsRunResult
	select {
	case <-stack.sip.StartupDone():
		if stack.sip.WaitStarted(runCtx) == nil {
			r.client.finishConnectionProgress(r.active.progressAttempt, nil)
		}
		first = <-results
	case first = <-results:
	}
	cancel()
	second := <-results
	if refreshDone != nil {
		<-refreshDone
	}
	started := stack.sip.WaitStarted(runCtx) == nil

	return started, errors.Join(first.failure(), second.failure())
}

func (result imsRunResult) failure() error {
	if result.err == nil || allErrorLeaves(result.err, func(cause error) bool {
		return errors.Is(cause, context.Canceled)
	}) {
		return nil
	}
	return fmt.Errorf("%s: %w", result.task, result.err)
}
