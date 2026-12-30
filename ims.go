package ims

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	imssession "github.com/damonto/ims-go/ims/session"
	imssms "github.com/damonto/ims-go/ims/sms"
	imsussd "github.com/damonto/ims-go/ims/ussd"
	imsvoice "github.com/damonto/ims-go/ims/voice"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
)

func (c *Client) openIMS(ctx context.Context, setup *connectSetup) error {
	if setup.access == nil {
		return errors.New("opening IMS: access session is missing")
	}
	c.connectionStage(setup.progressAttempt, stagePCSCF)
	accessIMS, err := setup.access.OpenIMS(ctx, accessIMSConfig{
		Transport:     setup.imsCfg.Transport,
		pcscfRetry:    &c.pcscfRetry,
		SIPServerPort: setup.imsCfg.SIPServerPort,
	})
	if err != nil {
		return err
	}
	if accessIMS.SIP == nil {
		return errors.New("opening IMS: SIP transport is nil")
	}
	// Check the actual peer too: a transport may have resolved a default address.
	peer := pcscfIPFromAddr(accessIMS.SIP.RemoteAddr())
	if _, err := c.pcscfRetry.available([]net.IP{peer}, time.Now()); err != nil {
		return errors.Join(err, accessIMS.SIP.Close())
	}
	if setup.imsCfg.AccessNetworkInfo == "" && accessIMS.AccessNetworkInfo != "" {
		setup.imsCfg.AccessNetworkInfo = accessIMS.AccessNetworkInfo
	}

	imsSession, err := imssession.Open(imssession.Config{
		Transport:             setup.imsCfg.Transport,
		Logger:                c.cfg.Logger,
		TransactionTimers:     setup.imsCfg.SIPTimers,
		OpenReliableTransport: accessIMS.OpenReliableSIP,
	}, accessIMS.SIP)
	if err != nil {
		return errors.Join(fmt.Errorf("opening IMS session: %w", err), accessIMS.SIP.Close())
	}
	setup.ims.sip = imsSession

	regConfig := c.buildRegistrationConfig(setup.imsCfg, accessIMS.Security)
	regConfig.OnRegisterRetryAfter = func(delay time.Duration) {
		c.pcscfRetry.deferAddress(peer, time.Now().Add(delay))
	}
	regConfig.OnRegistrationChange = c.notifyRegistrationChange
	progressAttempt := setup.progressAttempt
	regConfig.OnRegisterStage = func(stage registration.RegisterStage) {
		c.connectionStage(progressAttempt, ConnectionStage(stage))
	}
	reg, err := registration.New(regConfig, imsSession, c.card)
	if err != nil {
		return err
	}
	setup.ims.reg = reg

	sms, err := imssms.New(imssms.Config{
		ServiceCenter:         setup.imsCfg.ServiceCenter,
		DeliveryReportTimeout: setup.imsCfg.SMSDeliveryReportTimeout,
		RequestStatusReport:   c.cfg.smsRequestStatusReport,
		AcceptIncoming:        setup.imsCfg.AcceptIncomingSMS,
		OnIncoming:            c.handleSMS,
		OnStatusReport:        c.handleSMSStatusReport,
		OnError:               c.emitError,
		Logger:                c.cfg.Logger,
		OnMemoryCapacityExceeded: func(gateway string) {
			c.smsMemoryGateway.Store(&gateway)
		},
	}, imsSession, reg, c.card)
	if err != nil {
		return err
	}
	// Attach before REGISTER so bootstrap SIP reads can dispatch an MT SMS.
	setup.ims.sms = sms

	c.logger.Info("registering IMS")
	if err := reg.Establish(ctx); err != nil {
		return err
	}
	c.connectionStage(setup.progressAttempt, stageIMSStarting)
	if err := c.subscribeRegistration(ctx, reg, peer); err != nil {
		return err
	}

	ussd, err := imsussd.New(imsussd.Config{
		Language:           setup.imsCfg.USSDLanguage,
		PhoneContextDomain: setup.imsCfg.PhoneContextDomain,
		Domain:             imsussd.Domain(setup.imsCfg.USSDDomain),
		OnIncoming:         c.handleUSSD,
		Logger:             c.cfg.Logger,
	}, imsSession, reg)
	if err != nil {
		return err
	}
	setup.ims.ussd = ussd

	voiceCfg := setup.imsCfg.Voice
	voiceCfg.PhoneContextDomain = setup.imsCfg.PhoneContextDomain
	if voiceCfg.PrepareMedia == nil {
		voiceCfg.PrepareMedia = accessIMS.OpenMedia
	}
	if voiceCfg.OpenMedia == nil {
		voiceCfg.OpenMedia = accessIMS.OpenMedia
	}
	if voiceCfg.WaitMediaReady == nil {
		voiceCfg.WaitMediaReady = accessIMS.WaitMediaReady
	}
	voiceCfg.OnIncomingCall = c.handleIncomingVoice
	voiceCfg.OnCallEvent = c.handleVoiceEvent
	voiceCfg.OnDTMF = c.handleVoiceDTMF
	voiceCfg.OnError = c.emitError
	voiceCfg.Logger = c.cfg.Logger
	voice, err := imsvoice.New(voiceCfg, imsSession, reg)
	if err != nil {
		return err
	}
	setup.ims.voice = voice
	return nil
}

// TS 24.229 §5.1.2.2 defers a rejected initial reg-event SUBSCRIBE even
// when the subscriber has since registered through another P-CSCF.
func (c *Client) subscribeRegistration(ctx context.Context, reg *registration.Registrar, peer net.IP) error {
	c.state.mu.Lock()
	until := c.state.initialSubscribeAfter
	c.state.mu.Unlock()
	if time.Now().Before(until) {
		return &retryDeadline{operation: "initial reg-event SUBSCRIBE", until: until}
	}

	err := reg.Subscribe(ctx)
	if delay, ok := registration.RetryAfterDelay(err); ok {
		until = time.Now().Add(delay)
		c.state.mu.Lock()
		if until.After(c.state.initialSubscribeAfter) {
			c.state.initialSubscribeAfter = until
		}
		c.state.mu.Unlock()
		if pcscfFailoverRequired(err, c.cfg.IMS.SIPTimers.TF) {
			c.pcscfRetry.deferAddress(peer, until)
		}
	}
	return err
}

func pcscfCandidateIPs(info swutunnel.Info) []net.IP {
	return uniqueIPs(info.PCSCFAddresses())
}

func uniqueIPs(ips []net.IP) []net.IP {
	unique := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if len(ip) == 0 {
			continue
		}
		seen := false
		for _, existing := range unique {
			if existing.Equal(ip) {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, append(net.IP(nil), ip...))
		}
	}
	return unique
}

func ipLabel(ip net.IP) string {
	if len(ip) == 0 {
		return "default"
	}
	return ip.String()
}

func (c *Client) buildRegistrationConfig(cfg ServiceConfig, security imsSecurity) registration.Config {
	return registration.Config{
		PrivateIdentity:           cfg.PrivateIdentity,
		PublicIdentity:            cfg.PublicIdentity,
		HomeDomain:                cfg.HomeDomain,
		UserAgent:                 cfg.UserAgent,
		AccessNetworkInfo:         cfg.AccessNetworkInfo,
		WLANNodeID:                cfg.WLANNodeID,
		RegisterExpires:           cfg.RegisterExpires,
		IMEI:                      cfg.IMEI,
		AuthAlgorithm:             cfg.AuthAlgorithm,
		RegistrationGroup:         cfg.RegistrationGroup,
		RegistrationID:            cfg.RegistrationID,
		RegistrationPreference:    cfg.RegistrationPreference,
		IPSecIntegrityAlgorithms:  cfg.IPSecIntegrityAlgorithms,
		IPSecEncryptionAlgorithms: cfg.IPSecEncryptionAlgorithms,
		IPSecModes:                cfg.IPSecModes,
		GeolocationPIDFRegister:   cfg.GeolocationPIDFRegister,
		GeolocationCountry:        cfg.GeolocationCountry,
		UseTelURIForPIDFXML:       cfg.UseTelURIForPIDFXML,
		Logger:                    c.cfg.Logger,
		DialSecureTCP:             security.DialSecureTCP,
		DialSecureUDP:             security.DialSecureUDP,
		ListenSecureTCP:           security.ListenSecureTCP,
		ListenSecureUDP:           security.ListenSecureUDP,
	}
}
