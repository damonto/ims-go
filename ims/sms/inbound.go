package sms

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/identity"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	usimcard "github.com/damonto/wwan-go/sim/card"
)

func (s *Endpoint) handleMessageRequest(ctx context.Context, req session.Request) error {
	msg := req.Message
	payload, err := decodeMessagePayload(msg)
	if err != nil {
		s.logger.Debug("rejecting sms message payload", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "err", err)
		return s.writeMessageStatus(ctx, req, sipStatusUnsupportedMediaType, "Unsupported Media Type")
	}
	msg.Body = payload.RPDU
	var rp rpMessage
	if err := rp.UnmarshalBinary(msg.Body); err != nil {
		unsupportedType, ok := errors.AsType[unsupportedRPMessageTypeError](err)
		if ok && len(msg.Body) >= 2 {
			if err := s.writeMessageStatus(ctx, req, sipStatusOK, "OK"); err != nil {
				return err
			}
			s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(msg.Body[1], rpCauseMessageTypeNotImplemented), payload.Info)
			s.logger.Debug("rejecting unsupported sms rp message type", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", msg.Body[1], "rp_type", unsupportedType.Type)
			return nil
		}
		if report, ok := malformedNetworkSubmitReport(msg.Body); ok {
			if !s.knowsSubmit(report.Reference, time.Now()) {
				s.logger.Debug("submit report not matched", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", report.Reference, "err", err)
				return s.writeMessageStatus(ctx, req, sipStatusNotAcceptableHere, "Not Acceptable Here")
			}
			if err := s.writeMessageStatus(ctx, req, sipStatusOK, "OK"); err != nil {
				return err
			}
			switch report.Type {
			case rpAckNetworkToMS:
				s.logger.Debug("submit report invalid mandatory information", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", report.Reference, "err", err)
				s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(report.Reference, rpCauseInvalidMandatoryInformation), payload.Info)
			case rpErrorNetworkToMS:
				s.logger.Debug("submit report protocol error", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", report.Reference, "cause", rpCauseProtocolErrorUnspecified, "err", err)
				s.completePending(msg, report)
			}
			return nil
		}
		if err := s.writeMessageStatus(ctx, req, sipStatusOK, "OK"); err != nil {
			return err
		}
		if len(msg.Body) >= 2 && msg.Body[0] == rpDataNetworkToMS {
			if s.beginMTTransfer() {
				s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(msg.Body[1], rpCauseInvalidMandatoryInformation), payload.Info)
				s.endMTTransfer()
			} else {
				s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(msg.Body[1], rpCauseMessageNotCompatibleWithState), payload.Info)
			}
		}
		s.logger.Debug("ignoring malformed sms message", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "err", err)
		return nil
	}
	if isSubmitReport(rp) {
		if s.completePending(msg, rp) {
			return s.writeMessageStatus(ctx, req, sipStatusOK, "OK")
		}
		return s.writeMessageStatus(ctx, req, sipStatusNotAcceptableHere, "Not Acceptable Here")
	}
	if err := s.writeMessageStatus(ctx, req, sipStatusOK, "OK"); err != nil {
		return err
	}
	return s.handleInboundRP(ctx, msg, rp, payload.Info)
}

func (s *Endpoint) writeMessageStatus(ctx context.Context, req session.Request, code int, reason string) error {
	resp := sip.NewResponse(code, reason)
	resp.Headers = sip.ResponseHeaders(req.Message, code)
	if code == sipStatusUnsupportedMediaType {
		resp.Headers.Add("Accept", acceptHeader)
	}
	return s.sess.WriteResponse(ctx, req, resp)
}

func (s *Endpoint) handleInboundRP(ctx context.Context, msg sip.Message, rp rpMessage, info xmlInfo) error {
	if rp.Type != rpDataNetworkToMS {
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseMessageTypeNotImplemented), info)
		return nil
	}
	if !s.beginMTTransfer() {
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseMessageNotCompatibleWithState), info)
		return nil
	}
	defer s.endMTTransfer()

	mti, err := tpduMessageType(rp.TPDU)
	if err != nil {
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseInvalidMandatoryInformation), info)
		return nil
	}
	switch mti {
	case tpduMTIDeliver, tpduMTIReserved:
		fields, err := decodeDeliverFields(rp.TPDU)
		if err != nil {
			s.logger.Debug("rejecting inbound sms deliver", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "err", err)
			s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseInvalidMandatoryInformation), info)
			return nil
		}
		if isPPDataDownload(fields.part) {
			s.handlePPDataDownload(ctx, msg, rp, info)
			return nil
		}
		ackInfo := xmlInfo{}
		if strings.TrimSpace(fields.from) == dummyMSISDN {
			if !hasMSISDNLessFeatureCaps(msg) {
				s.logger.Debug("discarding msisdn-less sms without feature-caps", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference)
				return nil
			}
			if strings.TrimSpace(info.From) == "" {
				s.logger.Debug("discarding msisdn-less sms without xml From", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference)
				return nil
			}
			ackInfo = info
		}

		var tpdu deliverTPDU
		if err := tpdu.UnmarshalBinary(rp.TPDU); err != nil {
			s.logger.Debug("rejecting inbound sms deliver", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "err", err)
			s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseInvalidMandatoryInformation), ackInfo)
			return nil
		}
		if fromURI := strings.TrimSpace(ackInfo.From); fromURI != "" {
			tpdu.Message.FromURI = fromURI
			tpdu.Message.From = identity.MSISDN(fromURI)
		}
		report := s.deliverIncoming(ctx, msg, rp, tpdu)
		s.sendInboundDeliveryReport(ctx, msg, report, ackInfo)
	case tpduMTIStatusReport:
		var tpdu statusReportTPDU
		if err := tpdu.UnmarshalBinary(rp.TPDU); err != nil {
			s.logger.Debug("rejecting inbound sms status report", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "err", err)
			s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseInvalidMandatoryInformation), info)
			return nil
		}
		s.deliverIncomingStatusReport(msg, rp, tpdu.Message)
		s.sendInboundDeliveryReport(ctx, msg, newRPAckDeliverReportMessage(rp.Reference, nil), xmlInfo{})
	default:
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorMessage(rp.Reference, rpCauseInvalidMandatoryInformation), info)
	}
	return nil
}

func (s *Endpoint) handlePPDataDownload(ctx context.Context, msg sip.Message, rp rpMessage, info xmlInfo) {
	downloader, ok := s.card.(ppDownloader)
	if !ok {
		s.logger.Debug("rejecting sms-pp data download", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "err", "card does not support SMS-PP download")
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorDeliverReportMessage(rp.Reference, rpCauseProtocolErrorUnspecified, tpFailureCauseUSIMDataDownloadError), info)
		return
	}

	resp, err := downloader.SMSPPDownload(ctx, usimcard.SMSPPDownloadRequest{
		ServiceCenterAddress: rp.Originator,
		TPDU:                 rp.TPDU,
	})
	if err != nil {
		s.logger.Debug("rejecting sms-pp data download", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "err", err)
		s.sendInboundDeliveryReport(ctx, msg, newRPErrorDeliverReportMessage(rp.Reference, rpCauseProtocolErrorUnspecified, tpFailureCauseUSIMDataDownloadError), info)
		return
	}
	s.logger.Debug("sms-pp data download delivered", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "sw1", resp.SW1, "sw2", resp.SW2, "response_len", len(resp.Data))
	s.sendInboundDeliveryReport(ctx, msg, newRPAckDeliverReportMessage(rp.Reference, resp.Data), info)
}

func isSubmitReport(rp rpMessage) bool {
	return rp.Type == rpAckNetworkToMS || rp.Type == rpErrorNetworkToMS
}

func (s *Endpoint) sendInboundDeliveryReport(ctx context.Context, msg sip.Message, report rpMessage, info xmlInfo) {
	if !s.markDeliveryReportSent(msg) {
		return
	}

	started := s.startBackgroundTask(func(done <-chan struct{}) {
		reportCtx, cancel := contextWithDoneTimeout(done, s.cfg.DeliveryReportTimeout)
		defer cancel()
		if err := s.sendDeliveryReport(reportCtx, msg, report, info); err != nil {
			s.clearDeliveryReportSent(msg)
			if ctx.Err() == nil && !s.cleanupStopped() {
				s.logger.Warn("sending inbound sms delivery report", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "err", err)
			}
		}
	})
	if !started {
		s.clearDeliveryReportSent(msg)
	}
}

func (s *Endpoint) sendDeliveryReport(ctx context.Context, msg sip.Message, report rpMessage, info xmlInfo) error {
	target := s.reportTarget(msg)
	if target == "" {
		return errors.New("delivery report target is empty")
	}
	payload, err := report.MarshalBinary()
	if err != nil {
		return fmt.Errorf("building sms delivery report: %w", err)
	}
	reportMsg, err := s.buildDeliveryReportMessage(target, payload, msg.Header("Call-ID"), info)
	if err != nil {
		return err
	}
	resp, err := s.sess.Exchange(ctx, reportMsg)
	if err != nil {
		return fmt.Errorf("sending sms delivery report: %w", err)
	}
	if status := resp.StatusCode(); status != sipStatusOK && status != sipStatusAccepted {
		return fmt.Errorf("sending sms delivery report: unexpected response: %w", sip.NewResponseError(resp))
	}
	return nil
}

func (s *Endpoint) deliverIncoming(ctx context.Context, msg sip.Message, rp rpMessage, tpdu deliverTPDU) rpMessage {
	// A failed report can be retried without repeating the storage decision.
	if previous, fresh := s.markSeen(msg); !fresh {
		return incomingDeliveryReport(rp.Reference, previous.rejectCause)
	}
	incoming := tpdu.Message
	recipient := incomingRecipient(msg)
	incoming.CallID = strings.TrimSpace(msg.Header("Call-ID"))
	incoming.To = recipient.Number
	incoming.ToURI = recipient.URI
	incoming.ServiceCenter = rp.Originator
	if err := s.acceptIncoming(ctx, incoming); err != nil {
		cause := incomingRPCause(err)
		s.rememberRejection(msg, cause)
		if cause == rpCauseMemoryCapacityExceeded && s.cfg.OnMemoryCapacityExceeded != nil {
			s.cfg.OnMemoryCapacityExceeded(s.reportTarget(msg))
		}
		s.logger.Debug("rejecting inbound sms", "call_id", incoming.CallID, "cseq", msg.Header("CSeq"), "rp_ref", rp.Reference, "cause", cause, "err", err)
		return incomingDeliveryReport(rp.Reference, cause)
	}
	if tpdu.Concat != nil {
		s.deliverConcat(incoming, *tpdu.Concat)
	} else {
		s.deliverSingle(incoming)
	}
	return newRPAckDeliverReportMessage(rp.Reference, nil)
}

func (s *Endpoint) acceptIncoming(ctx context.Context, segment Incoming) error {
	if s.cfg.AcceptIncoming == nil {
		return nil
	}
	// The callback owns its copy. Reassembly still needs the original bytes.
	segment.RawTPDU = bytes.Clone(segment.RawTPDU)
	segment.UserData = bytes.Clone(segment.UserData)
	segment.UserDataHeader = bytes.Clone(segment.UserDataHeader)
	ctx, cancel := context.WithTimeout(ctx, s.cfg.DeliveryReportTimeout)
	defer cancel()
	return s.cfg.AcceptIncoming(ctx, segment)
}

func incomingRPCause(err error) byte {
	rpErr, ok := errors.AsType[*RPError](err)
	if !ok || rpErr == nil {
		return rpCauseProtocolErrorUnspecified
	}
	switch rpErr.Cause {
	case rpCauseMemoryCapacityExceeded,
		rpCauseInvalidShortMessageTransferReference,
		rpCauseSemanticallyIncorrectMessage,
		rpCauseInvalidMandatoryInformation,
		rpCauseMessageTypeNotImplemented,
		rpCauseMessageNotCompatibleWithState,
		rpCauseInformationElementNotImplemented,
		rpCauseProtocolErrorUnspecified:
		return rpErr.Cause
	default:
		return rpCauseProtocolErrorUnspecified
	}
}

func incomingDeliveryReport(reference, cause byte) rpMessage {
	if cause == 0 {
		return newRPAckDeliverReportMessage(reference, nil)
	}
	failure := byte(tpFailureCauseUnspecified)
	if cause == rpCauseMemoryCapacityExceeded {
		failure = tpFailureCauseMemoryCapacityExceeded
	}
	return newRPErrorDeliverReportMessage(reference, cause, failure)
}

func (s *Endpoint) deliverIncomingStatusReport(msg sip.Message, rp rpMessage, report StatusReport) {
	if s.cfg.OnStatusReport == nil {
		return
	}
	report.ServiceCenter = rp.Originator
	if _, fresh := s.markSeen(msg); fresh {
		s.cfg.OnStatusReport(report)
		return
	}
	s.logger.Debug("suppressing duplicate sms status report", "call_id", msg.Header("Call-ID"), "cseq", msg.Header("CSeq"), "message_reference", report.MessageReference, "status", report.Status)
}

type endpoint struct {
	Number string
	URI    string
}

func incomingRecipient(msg sip.Message) endpoint {
	for _, candidate := range []string{msg.Header("To"), sip.RequestURI(msg)} {
		if target := envelopeEndpoint(candidate); target.URI != "" || target.Number != "" {
			return target
		}
	}
	return endpoint{}
}

func envelopeEndpoint(value string) endpoint {
	uri := sip.AddressURI(value)
	if uri == "" {
		return endpoint{}
	}
	switch lower := strings.ToLower(uri); {
	case strings.HasPrefix(lower, "tel:"):
		return endpoint{Number: identity.MSISDN(uri), URI: uri}
	case strings.HasPrefix(lower, "sip:"), strings.HasPrefix(lower, "sips:"):
		return endpoint{Number: identity.MSISDN(uri), URI: uri}
	default:
		return endpoint{Number: uri}
	}
}

func (s *Endpoint) deliverSingle(incoming Incoming) {
	if s.cfg.OnIncoming == nil {
		return
	}
	s.cfg.OnIncoming(incoming)
}

func hasMSISDNLessFeatureCaps(msg sip.Message) bool {
	for _, value := range msg.HeadersByName("Feature-Caps") {
		for _, featureCap := range sip.SplitHeaderList(value) {
			for _, param := range strings.Split(featureCap, ";") {
				name, _, _ := strings.Cut(strings.TrimSpace(param), "=")
				if strings.EqualFold(name, ipMSISDNLessFeatureTag) {
					return true
				}
			}
		}
	}
	return false
}
