package ims

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	imssms "github.com/damonto/ims-go/ims/sms"
)

type SMS struct {
	CallID        string
	From          string
	FromURI       string
	To            string
	ToURI         string
	ServiceCenter string
	Text          string
	ReceivedAt    time.Time
}

// SMSSubmissionState describes one stage of an outbound SMS submission.
type SMSSubmissionState uint8

const (
	SMSSubmissionStateUnknown SMSSubmissionState = iota
	SMSSubmittedToIMS
	SMSAcceptedBySMSC
	SMSRejectedBySMSC
	SMSSubmitUnknown
	SMSDelivered
	SMSDeliveryCompleted
	SMSDeliveryRetrying
	SMSDeliveryFailed
	SMSDeliveryUnknown
)

func (s SMSSubmissionState) String() string {
	switch s {
	case SMSSubmittedToIMS:
		return "submitted_to_ims"
	case SMSAcceptedBySMSC:
		return "accepted_by_smsc"
	case SMSRejectedBySMSC:
		return "rejected_by_smsc"
	case SMSSubmitUnknown:
		return "submit_unknown"
	case SMSDelivered:
		return "delivered"
	case SMSDeliveryCompleted:
		return "delivery_completed"
	case SMSDeliveryRetrying:
		return "delivery_retrying"
	case SMSDeliveryFailed:
		return "delivery_failed"
	case SMSDeliveryUnknown:
		return "delivery_unknown"
	default:
		return "unknown"
	}
}

type SMSReport struct {
	SubmissionID          string
	SegmentIndex          int
	SegmentCount          int
	ServiceCenter         string
	Recipient             string
	MessageReference      byte
	Status                imssms.ReportStatus
	MoreMessagesWaiting   bool
	LoopPrevention        bool
	FromCommand           bool
	HasUserDataHeader     bool
	ServiceCenterTime     time.Time
	DischargeTime         time.Time
	ProtocolIdentifier    byte
	HasProtocolIdentifier bool
	DataCodingScheme      byte
	HasDataCodingScheme   bool
	UserDataLength        int
	UserData              []byte
	ReceivedAt            time.Time
}

// SMSSubmission describes an outbound SMS accepted by the IMS stack.
//
// Updates is ordered per submission and carries both submit-report and
// delivery-report state. When delivery reports are requested, Updates can stay
// open until every segment receives a final delivery report; call Close to stop
// tracking when the caller no longer needs updates.
type SMSSubmission struct {
	ID           string
	To           string
	Text         string
	SubmittedAt  time.Time
	SegmentCount int
	Segments     []SMSSubmissionSegment
	Updates      <-chan SMSSubmissionUpdate

	closeFn func()
}

// SMSSubmissionSegment describes one TPDU segment in an outbound SMS.
type SMSSubmissionSegment struct {
	Index         int
	SubmittedAt   time.Time
	Recipient     string
	ServiceCenter string
	CallID        string
	RPReference   byte
	TPReference   byte
}

// SMSSubmissionUpdate reports one state transition for one SMS segment.
type SMSSubmissionUpdate struct {
	SubmissionID  string
	SegmentIndex  int
	SegmentCount  int
	ServiceCenter string
	Recipient     string
	CallID        string
	RPReference   byte
	TPReference   byte
	State         SMSSubmissionState
	RPCause       byte
	HasRPCause    bool
	// RetryAdvice describes a possible next action for an explicitly rejected segment.
	RetryAdvice imssms.RetryAdvice
	Status      imssms.ReportStatus
	HasStatus   bool
	ReceivedAt  time.Time
}

// Close stops per-submission tracking and closes Updates.
func (s SMSSubmission) Close() {
	if s.closeFn != nil {
		s.closeFn()
	}
}

type SMSClient struct {
	client   *Client
	tracking *smsTracking
}

type smsTracking struct {
	sequence      atomic.Uint64
	memoryGateway atomic.Pointer[string]
	mu            sync.Mutex
	reports       map[byte][]smsReportLink
}

func (s *SMSClient) rememberMemoryGateway(gateway string) {
	s.tracking.memoryGateway.Store(&gateway)
}

type smsReportLink struct {
	submissionID  string
	segmentIndex  int
	segmentCount  int
	recipient     string
	serviceCenter string
	callID        string
	rpReference   byte
	tpReference   byte
	sink          *smsSubmissionSink
}

type smsSinkState uint8

const (
	smsSinkOpen smsSinkState = iota
	smsSinkDraining
	smsSinkCanceled
)

type smsSubmissionSink struct {
	mu              sync.Mutex
	updates         chan SMSSubmissionUpdate
	queue           []SMSSubmissionUpdate
	notify          chan struct{}
	done            chan struct{}
	state           smsSinkState
	submitDone      bool
	cancelOnce      sync.Once
	cleanupOnce     sync.Once
	onClose         func()
	deliveryPending map[int]SMSSubmissionUpdate
	deliveryTimeout time.Duration
	deliveryTimer   *time.Timer
}

// NotifyMemoryAvailable tells the network that the client can store SMS again
// and waits for the network's acknowledgement. It uses the gateway from the
// most recent storage rejection, even across reconnects, or the service center
// if no gateway is known. Call it outside the AcceptIncomingSMS callback.
func (s *SMSClient) NotifyMemoryAvailable(ctx context.Context) error {
	low, err := s.client.currentSMSClient()
	if err != nil {
		return fmt.Errorf("notifying SMS memory available: %w", err)
	}
	gateway := s.tracking.memoryGateway.Load()
	var target string
	if gateway != nil {
		target = *gateway
	}
	if err := low.NotifyMemoryAvailable(ctx, target); err != nil {
		return err
	}
	// A new rejection may have arrived while waiting for RP-ACK, even from
	// the same gateway. Only clear the rejection we just acknowledged.
	s.tracking.memoryGateway.CompareAndSwap(gateway, nil)
	return nil
}

func (s *SMSClient) Send(ctx context.Context, to, text string) (SMSSubmission, error) {
	low, err := s.client.currentSMSClient()
	if err != nil {
		return SMSSubmission{}, fmt.Errorf("sending SMS: %w", err)
	}

	s.client.logger.Info("sending SMS")
	submittedAt := time.Now()
	lowSubmission, err := low.Send(ctx, to, text)
	if err != nil {
		partial, ok := errors.AsType[*imssms.PartialSubmissionError](err)
		if !ok || len(partial.Submission.Segments) == 0 {
			return SMSSubmission{}, err
		}
		lowSubmission = partial.Submission
	}
	submission := s.newSMSSubmission(to, text, submittedAt, lowSubmission)
	if err != nil {
		return submission, err
	}
	s.client.logger.Info("SMS submitted", "id", submission.ID, "segments", submission.SegmentCount)
	return submission, nil
}

func (s *SMSClient) newSMSSubmission(to, text string, submittedAt time.Time, lowSubmission imssms.Submission) SMSSubmission {
	segments := lowSubmission.Segments
	id := fmt.Sprintf("sms-%d", s.tracking.sequence.Add(1))
	sink := newSMSSubmissionSink(len(segments), s.client.cfg.smsRequestStatusReport, s.client.cfg.IMS.SMSDeliveryReportTimeout)
	sink.onClose = func() {
		s.tracking.untrack(id, sink)
	}

	submission := SMSSubmission{
		ID:           id,
		To:           to,
		Text:         text,
		SubmittedAt:  submittedAt,
		SegmentCount: len(segments),
		Segments:     make([]SMSSubmissionSegment, 0, len(segments)),
		Updates:      sink.updates,
	}
	for _, segment := range segments {
		submission.Segments = append(submission.Segments, SMSSubmissionSegment{
			Index:         segment.Index,
			SubmittedAt:   segment.SubmittedAt,
			Recipient:     segment.Recipient,
			ServiceCenter: segment.ServiceCenter,
			CallID:        segment.CallID,
			RPReference:   segment.RPReference,
			TPReference:   segment.TPReference,
		})
	}
	submission.closeFn = sink.cancel
	s.tracking.track(submission, sink)
	go sink.forwardSubmitUpdates(submission.ID, lowSubmission.Updates)
	return submission
}

func (c *Client) currentSMSClient() (*imssms.Endpoint, error) {
	return currentIMSEndpoint(c, func(ims imsStack) *imssms.Endpoint { return ims.sms })
}

func (c *Client) handleSMS(msg imssms.Incoming) {
	c.emitSMS(SMS{
		CallID:        msg.CallID,
		From:          msg.From,
		FromURI:       msg.FromURI,
		To:            msg.To,
		ToURI:         msg.ToURI,
		ServiceCenter: msg.ServiceCenter,
		Text:          msg.Text,
		ReceivedAt:    time.Now(),
	})
}

func (s *SMSClient) handleStatusReport(report imssms.StatusReport) {
	link, matched := s.tracking.match(report)

	event := SMSReport{
		SubmissionID:          link.submissionID,
		SegmentIndex:          link.segmentIndex,
		SegmentCount:          link.segmentCount,
		ServiceCenter:         report.ServiceCenter,
		Recipient:             report.Recipient,
		MessageReference:      report.MessageReference,
		Status:                report.Status,
		MoreMessagesWaiting:   report.MoreMessagesWaiting,
		LoopPrevention:        report.LoopPrevention,
		FromCommand:           report.FromCommand,
		HasUserDataHeader:     report.HasUserDataHeader,
		ServiceCenterTime:     report.ServiceCenterTime,
		DischargeTime:         report.DischargeTime,
		ProtocolIdentifier:    report.ProtocolIdentifier,
		HasProtocolIdentifier: report.HasProtocolIdentifier,
		DataCodingScheme:      report.DataCodingScheme,
		HasDataCodingScheme:   report.HasDataCodingScheme,
		UserDataLength:        report.UserDataLength,
		UserData:              append([]byte(nil), report.UserData...),
		ReceivedAt:            time.Now(),
	}
	s.client.emitSMSReport(event)
	if matched && link.sink != nil {
		link.sink.publish(smsStatusReportUpdate(event, link))
	}
}

func (tracking *smsTracking) track(submission SMSSubmission, sink *smsSubmissionSink) {
	tracking.mu.Lock()
	defer tracking.mu.Unlock()

	for _, segment := range submission.Segments {
		link := smsReportLink{
			submissionID:  submission.ID,
			segmentIndex:  segment.Index,
			segmentCount:  submission.SegmentCount,
			recipient:     segment.Recipient,
			serviceCenter: segment.ServiceCenter,
			callID:        segment.CallID,
			rpReference:   segment.RPReference,
			tpReference:   segment.TPReference,
			sink:          sink,
		}
		if sink != nil {
			sink.trackDeliverySegment(link)
		}
		tracking.reports[segment.TPReference] = append(tracking.reports[segment.TPReference], link)
	}
}

func (tracking *smsTracking) match(report imssms.StatusReport) (smsReportLink, bool) {
	tracking.mu.Lock()
	defer tracking.mu.Unlock()

	links := tracking.reports[report.MessageReference]
	index := smsReportIndex(links, report.Recipient)
	if index < 0 {
		return smsReportLink{}, false
	}
	link := links[index]
	if report.Status.Final() {
		links = slices.Delete(links, index, index+1)
		if len(links) == 0 {
			delete(tracking.reports, report.MessageReference)
		} else {
			tracking.reports[report.MessageReference] = links
		}
	}
	return link, true
}

func smsReportIndex(links []smsReportLink, recipient string) int {
	match := -1
	for index, link := range links {
		if link.recipient != "" && recipient != "" && link.recipient != recipient {
			continue
		}
		if match >= 0 {
			return -1
		}
		match = index
	}
	return match
}

func newSMSSubmissionSink(segmentCount int, waitDelivery bool, timeout time.Duration) *smsSubmissionSink {
	sink := &smsSubmissionSink{
		updates:         make(chan SMSSubmissionUpdate, max(1, segmentCount*4)),
		notify:          make(chan struct{}, 1),
		done:            make(chan struct{}),
		deliveryTimeout: timeout,
	}
	if waitDelivery {
		sink.deliveryPending = make(map[int]SMSSubmissionUpdate, segmentCount)
	}
	go sink.run()
	return sink
}

func (s *smsSubmissionSink) trackDeliverySegment(link smsReportLink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deliveryPending == nil {
		return
	}
	s.deliveryPending[link.segmentIndex] = SMSSubmissionUpdate{
		SubmissionID:  link.submissionID,
		SegmentIndex:  link.segmentIndex,
		SegmentCount:  link.segmentCount,
		ServiceCenter: link.serviceCenter,
		Recipient:     link.recipient,
		CallID:        link.callID,
		RPReference:   link.rpReference,
		TPReference:   link.tpReference,
	}
}

func (s *smsSubmissionSink) publish(update SMSSubmissionUpdate) {
	s.mu.Lock()
	if s.state != smsSinkOpen {
		s.mu.Unlock()
		return
	}
	if update.HasStatus && s.deliveryPending != nil {
		if _, pending := s.deliveryPending[update.SegmentIndex]; !pending {
			s.mu.Unlock()
			return
		}
	}
	s.queue = append(s.queue, update)
	if update.State == SMSRejectedBySMSC || update.HasStatus && update.Status.Final() {
		delete(s.deliveryPending, update.SegmentIndex)
	}
	finished := s.submitDone && len(s.deliveryPending) == 0
	if finished {
		s.state = smsSinkDraining
	}
	s.mu.Unlock()
	if finished {
		s.cleanup()
	}
	s.signal()
}

func (s *smsSubmissionSink) signal() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *smsSubmissionSink) run() {
	defer close(s.updates)
	for {
		s.mu.Lock()
		if s.state == smsSinkCanceled {
			s.mu.Unlock()
			return
		}
		if len(s.queue) > 0 {
			update := s.queue[0]
			var zero SMSSubmissionUpdate
			s.queue[0] = zero
			s.queue = s.queue[1:]
			s.mu.Unlock()
			select {
			case s.updates <- update:
			case <-s.done:
				return
			}
			continue
		}
		if s.state == smsSinkDraining {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		select {
		case <-s.notify:
		case <-s.done:
			return
		}
	}
}

func (s *smsSubmissionSink) cancel() {
	s.cancelOnce.Do(func() {
		s.mu.Lock()
		s.state = smsSinkCanceled
		clear(s.queue)
		s.queue = nil
		s.mu.Unlock()

		s.cleanup()
		close(s.done)
		s.signal()
	})
}

func (s *smsSubmissionSink) cleanup() {
	s.cleanupOnce.Do(func() {
		s.mu.Lock()
		if s.deliveryTimer != nil {
			s.deliveryTimer.Stop()
			s.deliveryTimer = nil
		}
		s.mu.Unlock()
		if s.onClose != nil {
			s.onClose()
		}
	})
}

func (s *smsSubmissionSink) completeSubmit() {
	s.mu.Lock()
	if s.state != smsSinkOpen {
		s.mu.Unlock()
		return
	}
	s.submitDone = true
	if len(s.deliveryPending) > 0 {
		s.startDeliveryTimerLocked()
		s.mu.Unlock()
		return
	}
	s.state = smsSinkDraining
	s.mu.Unlock()

	s.cleanup()
	s.signal()
}

func (s *smsSubmissionSink) startDeliveryTimerLocked() {
	if s.deliveryTimeout <= 0 || s.deliveryTimer != nil {
		return
	}
	s.deliveryTimer = time.AfterFunc(s.deliveryTimeout, func() { s.expireDelivery(time.Now()) })
}

func (s *smsSubmissionSink) expireDelivery(now time.Time) {
	s.mu.Lock()
	if s.state != smsSinkOpen || len(s.deliveryPending) == 0 {
		s.mu.Unlock()
		return
	}
	unknown := make([]SMSSubmissionUpdate, 0, len(s.deliveryPending))
	for segmentIndex, update := range s.deliveryPending {
		update.State = SMSDeliveryUnknown
		update.ReceivedAt = now
		unknown = append(unknown, update)
		delete(s.deliveryPending, segmentIndex)
	}
	slices.SortFunc(unknown, func(a, b SMSSubmissionUpdate) int {
		return a.SegmentIndex - b.SegmentIndex
	})
	s.queue = append(s.queue, unknown...)
	s.state = smsSinkDraining
	s.mu.Unlock()

	s.cleanup()
	s.signal()
}

func (sink *smsSubmissionSink) forwardSubmitUpdates(submissionID string, updates <-chan imssms.SubmissionUpdate) {
	for {
		select {
		case <-sink.done:
			return
		case update, ok := <-updates:
			if !ok {
				sink.completeSubmit()
				return
			}
			sink.publish(smsSubmitUpdate(submissionID, update))
		}
	}
}

func smsSubmitUpdate(submissionID string, update imssms.SubmissionUpdate) SMSSubmissionUpdate {
	return SMSSubmissionUpdate{
		SubmissionID:  submissionID,
		SegmentIndex:  update.Index,
		SegmentCount:  update.Count,
		ServiceCenter: update.ServiceCenter,
		Recipient:     update.Recipient,
		CallID:        update.CallID,
		RPReference:   update.RPReference,
		TPReference:   update.TPReference,
		State:         smsSubmissionState(update.State),
		RPCause:       update.RPCause,
		HasRPCause:    update.HasRPCause,
		RetryAdvice:   update.RetryAdvice,
		ReceivedAt:    update.At,
	}
}

func smsSubmissionState(state imssms.SubmissionState) SMSSubmissionState {
	switch state {
	case imssms.SubmissionSubmittedToIMS:
		return SMSSubmittedToIMS
	case imssms.SubmissionAcceptedBySMSC:
		return SMSAcceptedBySMSC
	case imssms.SubmissionRejectedBySMSC:
		return SMSRejectedBySMSC
	case imssms.SubmissionSubmitUnknown:
		return SMSSubmitUnknown
	default:
		return SMSSubmissionStateUnknown
	}
}

func smsStatusReportUpdate(report SMSReport, link smsReportLink) SMSSubmissionUpdate {
	return SMSSubmissionUpdate{
		SubmissionID:  report.SubmissionID,
		SegmentIndex:  report.SegmentIndex,
		SegmentCount:  report.SegmentCount,
		ServiceCenter: report.ServiceCenter,
		Recipient:     report.Recipient,
		CallID:        link.callID,
		RPReference:   link.rpReference,
		TPReference:   link.tpReference,
		State:         smsDeliveryState(report.Status),
		Status:        report.Status,
		HasStatus:     true,
		ReceivedAt:    report.ReceivedAt,
	}
}

func smsDeliveryState(status imssms.ReportStatus) SMSSubmissionState {
	switch {
	case status.Delivered():
		return SMSDelivered
	case status.Failed():
		return SMSDeliveryFailed
	case status.Retrying():
		return SMSDeliveryRetrying
	default:
		return SMSDeliveryCompleted
	}
}

func (tracking *smsTracking) untrack(submissionID string, sink *smsSubmissionSink) {
	tracking.mu.Lock()
	defer tracking.mu.Unlock()

	for reference, links := range tracking.reports {
		filtered := slices.DeleteFunc(links, func(link smsReportLink) bool {
			return link.submissionID == submissionID && link.sink == sink
		})
		if len(filtered) == 0 {
			delete(tracking.reports, reference)
			continue
		}
		tracking.reports[reference] = filtered
	}
}
