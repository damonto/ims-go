package ims

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	imsvoice "github.com/damonto/ims-go/ims/voice"
	"github.com/damonto/ims-go/ipsec"
	ipsectransport "github.com/damonto/ims-go/ipsec/transport"
	"github.com/damonto/ims-go/lte"
	lteipsec "github.com/damonto/ims-go/lte/ipsec"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
)

func TestVoWiFiMediaReady(t *testing.T) {
	tests := []struct {
		name    string
		cancel  bool
		wantErr error
	}{
		{name: "active context"},
		{name: "canceled context", cancel: true, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			err := voWiFiMediaReady(ctx, imsvoice.MediaConfig{})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("voWiFiMediaReady() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

const testVoLTEPANI = "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=1112233C476B4321"

type imsPDNSessionStub struct {
	info       lte.PDNInfo
	closeCalls int
	onClose    func()
}

func TestVoLTEMediaReady(t *testing.T) {
	tests := []struct {
		name    string
		cancel  bool
		wantErr error
	}{
		{name: "RTP transport is ready"},
		{name: "canceled context", cancel: true, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			access := &voLTEAccess{}
			err := access.waitMediaReady(ctx, imsvoice.MediaConfig{RemotePort: 50000})
			if tt.wantErr == nil && err != nil {
				t.Fatalf("waitMediaReady() error = %v", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("waitMediaReady() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func (s *imsPDNSessionStub) Info() lte.PDNInfo {
	return s.info.Clone()
}

func (s *imsPDNSessionStub) Close() error {
	s.closeCalls++
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}

type imsPDNProviderFunc func(context.Context, lte.PDNRequest) (lte.PDNSession, error)

func (f imsPDNProviderFunc) OpenIMSPDN(ctx context.Context, req lte.PDNRequest) (lte.PDNSession, error) {
	return f(ctx, req)
}

func unexpectedIMSPDNOpen(context.Context, lte.PDNRequest) (lte.PDNSession, error) {
	return nil, errors.New("unexpected IMS PDN open")
}

func TestNewRequiresVoLTEPDNProvider(t *testing.T) {
	reader := &readerStub{}
	_, err := New(reader, &Config{
		Terminal: TerminalInfo{ID: testIMEI},
		Access:   VoLTE(lte.Config{AccessNetworkInfo: testVoLTEPANI}),
	})
	if err == nil || !strings.Contains(err.Error(), "IMS PDN provider is required") {
		t.Fatalf("New() error = %v, want missing IMS PDN provider", err)
	}
	if reader.closeCalls != 1 {
		t.Fatalf("reader Close() calls = %d, want 1", reader.closeCalls)
	}
}

func TestConfigNormalizedAccess(t *testing.T) {
	tests := []struct {
		name           string
		cfg            Config
		wantErr        bool
		wantVoLTE      bool
		wantEPDG       string
		wantAPN        string
		wantPDNType    string
		wantTransport  string
		wantAccessInfo string
	}{
		{
			name: "empty access fails",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
			},
			wantErr: true,
		},
		{
			name: "vowifi defaults from sim",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoWiFi(VoWiFiConfig{}),
			},
			wantEPDG:       "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org",
			wantTransport:  "tcp",
			wantAccessInfo: "IEEE-802.11",
		},
		{
			name: "volte defaults ims pdn",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen), AccessNetworkInfo: testVoLTEPANI}),
			},
			wantVoLTE:      true,
			wantAPN:        lte.DefaultAPN,
			wantPDNType:    lte.DefaultPDNType,
			wantTransport:  "udp",
			wantAccessInfo: testVoLTEPANI,
		},
		{
			name: "volte requires access network info",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen)}),
			},
			wantErr: true,
		},
		{
			name: "volte access network info feeds ims",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access: VoLTE(lte.Config{
					PDN:               imsPDNProviderFunc(unexpectedIMSPDNOpen),
					AccessNetworkInfo: " 3gpp-e-utran-fdd; utran-cell-id-3gpp=1112233c476b4321 ",
					APN:               " ims ",
					PDNType:           " IPV6 ",
				}),
			},
			wantVoLTE:      true,
			wantAPN:        lte.DefaultAPN,
			wantPDNType:    "ipv6",
			wantTransport:  "udp",
			wantAccessInfo: testVoLTEPANI,
		},
		{
			name: "volte accepts valid ims access network override",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen)}),
				IMS:      ServiceConfig{AccessNetworkInfo: testVoLTEPANI},
			},
			wantVoLTE:      true,
			wantAPN:        lte.DefaultAPN,
			wantPDNType:    lte.DefaultPDNType,
			wantTransport:  "udp",
			wantAccessInfo: testVoLTEPANI,
		},
		{
			name: "volte rejects WLAN access network override",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen)}),
				IMS:      ServiceConfig{AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbccddeeff"},
			},
			wantErr: true,
		},
		{
			name: "volte rejects E-UTRAN without cell identity",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen), AccessNetworkInfo: "3GPP-E-UTRAN-FDD"}),
			},
			wantErr: true,
		},
		{
			name: "invalid volte pdn type fails",
			cfg: Config{
				Terminal: TerminalInfo{ID: testIMEI},
				Access:   VoLTE(lte.Config{PDN: imsPDNProviderFunc(unexpectedIMSPDNOpen), PDNType: "ipv5"}),
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := withTestIPSecAlgorithms(tt.cfg).normalized(stubCard{})
			if tt.wantErr {
				if err == nil {
					t.Fatal("normalized() error = nil, want non-nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("normalized() error = %v", err)
			}
			if got.usesVoLTE() != tt.wantVoLTE {
				t.Fatalf("usesVoLTE() = %t, want %t", got.usesVoLTE(), tt.wantVoLTE)
			}
			if got.usesVoWiFi() != !tt.wantVoLTE {
				t.Fatalf("usesVoWiFi() = %t, want %t", got.usesVoWiFi(), !tt.wantVoLTE)
			}
			if gotEPDG := configEPDG(got); gotEPDG != tt.wantEPDG {
				t.Fatalf("EPDG = %q, want %q", gotEPDG, tt.wantEPDG)
			}
			if gotAPN := configVoLTE(got).APN; gotAPN != tt.wantAPN {
				t.Fatalf("Access.VoLTE.APN = %q, want %q", gotAPN, tt.wantAPN)
			}
			if gotPDNType := configVoLTE(got).PDNType; gotPDNType != tt.wantPDNType {
				t.Fatalf("Access.VoLTE.PDNType = %q, want %q", gotPDNType, tt.wantPDNType)
			}
			if got.IMS.Transport != tt.wantTransport {
				t.Fatalf("IMS.Transport = %q, want %q", got.IMS.Transport, tt.wantTransport)
			}
			if got.IMS.AccessNetworkInfo != tt.wantAccessInfo {
				t.Fatalf("IMS.AccessNetworkInfo = %q, want %q", got.IMS.AccessNetworkInfo, tt.wantAccessInfo)
			}
		})
	}
}

func TestApplyVoLTEPDNConfig(t *testing.T) {
	tests := []struct {
		name      string
		cfg       lte.Config
		pdn       lte.PDNInfo
		wantIPv4  net.IP
		wantIPv6  net.IP
		wantPCSCF []net.IP
		wantIF    string
	}{
		{
			name: "uses modem info",
			pdn: lte.PDNInfo{
				InterfaceName: "mbim7s1",
				LocalIPv4:     net.IPv4(10, 0, 0, 2),
				PCSCFIPs:      []net.IP{net.IPv4(198, 51, 100, 10)},
				VoPSKnown:     true,
				VoPSSupported: true,
			},
			wantIPv4:  net.IPv4(10, 0, 0, 2),
			wantPCSCF: []net.IP{net.IPv4(198, 51, 100, 10)},
			wantIF:    "mbim7s1",
		},
		{
			name: "configured P-CSCFs override modem info",
			cfg: lte.Config{
				PCSCFIPs: []net.IP{net.ParseIP("2001:db8::1")},
			},
			pdn: lte.PDNInfo{
				LocalIPv4: net.IPv4(10, 0, 0, 2),
				PCSCFIPs:  []net.IP{net.IPv4(198, 51, 100, 10)},
			},
			wantIPv4:  net.IPv4(10, 0, 0, 2),
			wantPCSCF: []net.IP{net.ParseIP("2001:db8::1")},
		},
		{
			name: "ipv4 PDN ignores unexpected modem IPv6 address",
			cfg:  lte.Config{PDNType: "ipv4"},
			pdn: lte.PDNInfo{
				LocalIPv4: net.IPv4(10, 0, 0, 2),
				LocalIPv6: net.ParseIP("2001:db8::2"),
			},
			wantIPv4: net.IPv4(10, 0, 0, 2),
		},
		{
			name: "ipv6 PDN ignores unexpected modem IPv4 address",
			cfg:  lte.Config{PDNType: "ipv6"},
			pdn: lte.PDNInfo{
				LocalIPv4: net.IPv4(10, 0, 0, 2),
				LocalIPv6: net.ParseIP("2001:db8::2"),
			},
			wantIPv6: net.ParseIP("2001:db8::2"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := applyVoLTEPDNConfig(tt.cfg, tt.pdn)
			if got.InterfaceName != tt.wantIF {
				t.Fatalf("InterfaceName = %q, want %q", got.InterfaceName, tt.wantIF)
			}
			if !got.LocalIPv4.Equal(tt.wantIPv4) {
				t.Fatalf("LocalIPv4 = %v, want %v", got.LocalIPv4, tt.wantIPv4)
			}
			if !got.LocalIPv6.Equal(tt.wantIPv6) {
				t.Fatalf("LocalIPv6 = %v, want %v", got.LocalIPv6, tt.wantIPv6)
			}
			if len(got.PCSCFIPs) != len(tt.wantPCSCF) {
				t.Fatalf("PCSCFIPs len = %d, want %d", len(got.PCSCFIPs), len(tt.wantPCSCF))
			}
			for i, want := range tt.wantPCSCF {
				if !got.PCSCFIPs[i].Equal(want) {
					t.Fatalf("PCSCFIPs[%d] = %v, want %v", i, got.PCSCFIPs[i], want)
				}
			}
			if got.VoPSKnown != tt.pdn.VoPSKnown || got.VoPSSupported != tt.pdn.VoPSSupported {
				t.Fatalf("VoPS = known %v supported %v, want known %v supported %v", got.VoPSKnown, got.VoPSSupported, tt.pdn.VoPSKnown, tt.pdn.VoPSSupported)
			}
		})
	}
}

func TestVoLTEPDNRetryAndFailover(t *testing.T) {
	interfaceErr := errors.New("IMS interface missing")
	reader := newReaderStubForUSIMLoad()
	var sessions []*imsPDNSessionStub
	provider := imsPDNProviderFunc(func(_ context.Context, req lte.PDNRequest) (lte.PDNSession, error) {
		want := lte.PDNRequest{APN: lte.DefaultAPN, PDNType: lte.DefaultPDNType}
		if req != want {
			t.Errorf("PDN request = %+v, want %+v", req, want)
		}
		session := &imsPDNSessionStub{info: lte.PDNInfo{
			InterfaceName: "ims-test0",
			LocalIPv4:     net.IPv4(192, 0, 2, 10),
			PCSCFIPs:      []net.IP{net.IPv4(198, 51, 100, 20), net.IPv4(198, 51, 100, 21)},
		}}
		sessions = append(sessions, session)
		return session, nil
	})
	cfg := withTestIPSecAlgorithms(Config{
		Logger:   testLogger(),
		Terminal: TerminalInfo{ID: testIMEI},
		Access:   VoLTE(lte.Config{PDN: provider, AccessNetworkInfo: testVoLTEPANI}),
	})
	client, err := New(reader, &cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	closeClientAfterTest(t, client)
	if len(sessions) != 0 {
		t.Fatal("New() opened an IMS PDN")
	}
	client.interfaceByName = func(name string) (*net.Interface, error) {
		if len(sessions) == 1 {
			return nil, interfaceErr
		}
		return &net.Interface{Name: name, Index: 1}, nil
	}
	if err := client.Connect(t.Context()); !errors.Is(err, interfaceErr) {
		t.Fatalf("Connect() error = %v, want %v", err, interfaceErr)
	}
	if len(sessions) != 1 || sessions[0].closeCalls != 1 || reader.closeCalls != 0 {
		t.Fatalf("after failed Connect() got %d sessions and %d reader closes", len(sessions), reader.closeCalls)
	}

	if err := client.state.reserveConnect(false); err != nil {
		t.Fatalf("reserveConnect() retry error = %v", err)
	}
	setup := &connectSetup{client: client, scope: newConnectionScope()}
	t.Cleanup(func() {
		if err := setup.rollback(); err != nil {
			t.Errorf("rollback() error = %v", err)
		}
	})
	if err := client.openAccess(t.Context(), setup); err != nil {
		t.Fatalf("openAccess() retry error = %v", err)
	}
	access := setup.access.(*voLTEAccess)
	if err := access.SelectNextPCSCF(); err != nil {
		t.Fatalf("SelectNextPCSCF() error = %v", err)
	}
	if got := access.info.DefaultPCSCFIP(); !got.Equal(net.IPv4(198, 51, 100, 21)) {
		t.Fatalf("selected P-CSCF = %v, want 198.51.100.21", got)
	}
	if len(sessions) != 2 || sessions[1].closeCalls != 0 {
		t.Fatal("P-CSCF switch opened or closed an IMS PDN session")
	}
	sessions[1].onClose = func() {
		if !client.State().Connecting {
			t.Error("client released the connection attempt before PDN cleanup")
		}
	}
	if err := setup.rollback(); err != nil {
		t.Fatalf("rollback() error = %v", err)
	}
	if sessions[1].closeCalls != 1 || reader.closeCalls != 0 {
		t.Fatalf("after rollback got %d session closes and %d reader closes", sessions[1].closeCalls, reader.closeCalls)
	}
	if client.State().Connecting {
		t.Fatal("client still connecting after rollback")
	}
}

func TestCancelVoLTEConnectStartKeepsReservationDuringCleanup(t *testing.T) {
	client := newClient(Config{Logger: testLogger()})
	closeClientAfterTest(t, client)
	pdn := &imsPDNSessionStub{onClose: func() {
		if client.State().Connecting {
			t.Error("client reports connecting while the detached PDN is closing")
		}
		if err := client.state.reserveConnect(false); err == nil {
			t.Error("a new connect attempt was accepted during PDN cleanup")
		}
	}}
	active := &activeConn{
		scope:  newConnectionScope(),
		access: &voLTEAccess{pdn: pdn},
	}
	if err := client.state.commitActive(active); err != nil {
		t.Fatalf("commitActive() error = %v", err)
	}
	if err := client.cancelConnectStart(active, nil); err != nil {
		t.Fatalf("cancelConnectStart() error = %v", err)
	}
	if pdn.closeCalls != 1 || client.State().Connecting {
		t.Fatalf("after cancelConnectStart got %d PDN closes and Connecting = %t", pdn.closeCalls, client.State().Connecting)
	}
	if err := client.state.reserveConnect(false); err != nil {
		t.Fatalf("reserveConnect() after cleanup error = %v", err)
	}
	client.finishConnectAttempt()
}

type failingVoLTEAttachment struct{ err error }

func (a failingVoLTEAttachment) Close() error { return a.err }

type voLTEPacketSessionStub struct {
	*lteipsec.Session
	attachment ipsec.Attachment
}

func (s voLTEPacketSessionStub) Attach(ipsec.InnerPacketProcessor) (ipsec.Attachment, error) {
	return s.attachment, nil
}

func TestVoLTEPCSCFFailoverClosesIPSecAfterNetstackCloseError(t *testing.T) {
	localIP, pcscf := net.IPv4(192, 0, 2, 10), net.IPv4(198, 51, 100, 20)
	session, err := lteipsec.NewSession(localIP, pcscf, testLogger())
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	closeErr := errors.New("close netstack attachment")
	netstack, err := ipsectransport.NewNetstack(voLTEPacketSessionStub{
		Session:    session,
		attachment: failingVoLTEAttachment{err: closeErr},
	})
	if err != nil {
		t.Fatalf("NewNetstack() error = %v", err)
	}
	access := &voLTEAccess{
		info: lte.PDNInfo{
			LocalIPv4: localIP,
			PCSCFIPs:  []net.IP{pcscf, net.IPv4(198, 51, 100, 21)},
		},
		netstack: netstack,
		ipsec:    session,
	}
	if err := access.SelectNextPCSCF(); !errors.Is(err, closeErr) {
		t.Fatalf("SelectNextPCSCF() error = %v, want %v", err, closeErr)
	}
	if _, err := session.Attach(netstack); err == nil {
		t.Fatal("old IPsec session still accepts attachments")
	}
}

func TestVoLTEMediaRejectsKnownUnsupportedVoPS(t *testing.T) {
	tests := []struct {
		name string
		info lte.PDNInfo
	}{
		{name: "known unsupported", info: lte.PDNInfo{VoPSKnown: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			access := &voLTEAccess{info: tt.info}
			transport, err := access.openMedia(t.Context(), imsvoice.MediaConfig{})
			if err == nil {
				if transport != nil {
					if closeErr := transport.Close(); closeErr != nil {
						t.Errorf("Close() error = %v", closeErr)
					}
				}
				t.Fatal("openMedia() error = nil, want VoPS unavailable error")
			}
		})
	}
}

func TestVoLTEMediaUsesRegisteredSIPFamily(t *testing.T) {
	tests := []struct {
		name       string
		info       lte.PDNInfo
		sipLocalIP net.IP
		remoteIP   net.IP
		wantErr    string
	}{
		{
			name: "rejects IPv4 media after IPv6 SIP registration",
			info: lte.PDNInfo{
				LocalIPv4: net.IPv4(192, 0, 2, 10),
				LocalIPv6: net.ParseIP("2001:db8::10"),
			},
			sipLocalIP: net.ParseIP("2001:db8::10"),
			remoteIP:   net.IPv4(198, 51, 100, 20),
			wantErr:    "differs from registered SIP flow",
		},
		{
			name: "rejects media before SIP flow is known",
			info: lte.PDNInfo{
				LocalIPv4: net.IPv4(192, 0, 2, 10),
			},
			remoteIP: net.IPv4(198, 51, 100, 20),
			wantErr:  "registered SIP local address is unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			access := &voLTEAccess{info: tt.info, sipLocalIP: tt.sipLocalIP}
			transport, err := access.openMedia(t.Context(), imsvoice.MediaConfig{RemoteIP: tt.remoteIP})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				if transport != nil {
					if closeErr := transport.Close(); closeErr != nil {
						t.Errorf("Close() error = %v", closeErr)
					}
				}
				t.Fatalf("openMedia() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func configEPDG(cfg Config) string {
	if cfg.Access.VoWiFi == nil {
		return ""
	}
	return cfg.Access.VoWiFi.EPDG
}

func configVoLTE(cfg Config) lte.Config {
	if cfg.Access.VoLTE == nil {
		return lte.Config{}
	}
	return *cfg.Access.VoLTE
}

func configTunnel(cfg Config) swutunnel.Config {
	if cfg.Access.VoWiFi == nil {
		return swutunnel.Config{}
	}
	return cfg.Access.VoWiFi.Tunnel
}

func testVoWiFiConfig(epdg string, tunnel swutunnel.Config) Config {
	return Config{
		Terminal: TerminalInfo{ID: testIMEI},
		Access: VoWiFi(VoWiFiConfig{
			EPDG:   epdg,
			Tunnel: tunnel,
		}),
	}
}

func TestPCSCFDialFailover(t *testing.T) {
	for _, tc := range []struct {
		errno syscall.Errno
		retry bool
	}{
		{syscall.ECONNREFUSED, true}, {syscall.ENETUNREACH, true}, {syscall.EHOSTUNREACH, true}, {syscall.EACCES, false}, {syscall.EADDRNOTAVAIL, false},
	} {
		t.Run(tc.errno.Error(), func(t *testing.T) {
			last := errors.New("second peer")
			stub := &pcscfReselectingAccessStub{openErrors: []error{&net.OpError{Op: "dial", Net: "tcp", Err: tc.errno}, last}}
			err := (&Client{}).openIMSWithPCSCFFailover(t.Context(), &connectSetup{access: stub})
			if (stub.selectCalls == 1) != tc.retry || errors.Is(err, last) != tc.retry || !errors.Is(err, tc.errno) {
				t.Errorf("selects=%d err=%v", stub.selectCalls, err)
			}
		})
	}
}

type bearerPDN struct {
	imsPDNSessionStub
	wait func(context.Context, lte.VoiceFlow) (<-chan struct{}, error)
}

func (p *bearerPDN) WaitVoiceBearer(ctx context.Context, flow lte.VoiceFlow) (<-chan struct{}, error) {
	return p.wait(ctx, flow)
}

func TestVoLTEVoiceBearer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &voLTEAccess{pdn: &imsPDNSessionStub{}, sipLocalIP: net.ParseIP("192.0.2.1"), bearerTimeout: time.Second}
		media := imsvoice.MediaConfig{RemoteIP: net.ParseIP("192.0.2.2"), LocalPort: 40000, RemotePort: 50000}
		if a.voiceBearerWaiter() != nil {
			t.Fatal("unexpected bearer waiter on a PDN without feedback")
		}
		a.requireBearer = true
		if _, err := a.voiceBearerWaiter()(t.Context(), media); err == nil {
			t.Fatal("strict mode accepted missing feedback")
		}
		pdn := &bearerPDN{wait: func(ctx context.Context, flow lte.VoiceFlow) (<-chan struct{}, error) {
			if !flow.LocalIP.Equal(a.sipLocalIP) || !flow.RemoteIP.Equal(media.RemoteIP) || flow.LocalPort != 40000 || flow.RemotePort != 50000 {
				t.Fatalf("unexpected bearer flow: %+v", flow)
			}
			flow.LocalIP[15] = 0
			flow.RemoteIP[15] = 0
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		a.pdn = pdn
		wait := a.voiceBearerWaiter()
		if _, err := wait(t.Context(), media); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("missing establishment timeout: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := wait(ctx, media); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation: %v", err)
		}
		if a.sipLocalIP[15] != 1 || media.RemoteIP[15] != 2 {
			t.Fatal("provider received aliased addresses")
		}
	})
}

func TestVoLTECurrentAccessNetworkInfo(t *testing.T) {
	value := testVoLTEPANI
	c := &Client{cfg: Config{Access: VoLTE(lte.Config{CurrentAccessNetworkInfo: func() string { return value }})}}
	get := c.buildRegistrationConfig(ServiceConfig{}, imsSecurity{}).CurrentAccessNetworkInfo
	if got := get(); got != value {
		t.Fatalf("PANI = %q, want %q", got, value)
	}
	for _, invalid := range []string{"", testVoLTEPANI + "\r\nX-Header: injected", "IEEE-802.11", "3GPP-NR-FDD"} {
		value = invalid
		if got := get(); got != "" {
			t.Fatalf("invalid PANI = %q", got)
		}
	}
}
