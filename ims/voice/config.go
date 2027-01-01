package voice

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/pidf"
)

type AudioCodec string

type RequestURIFormat string

const (
	CodecAMR            AudioCodec = "AMR"
	CodecAMRWB          AudioCodec = "AMR-WB"
	CodecEVS            AudioCodec = "EVS"
	CodecPCMU           AudioCodec = "PCMU"
	CodecTelephoneEvent AudioCodec = "telephone-event"
)

const (
	RequestURIFormatSIP RequestURIFormat = "sip"
	RequestURIFormatTEL RequestURIFormat = "tel"
)

type Config struct {
	Codecs                []AudioCodecConfig
	RTPProfile            string
	PTime                 time.Duration
	MaxPTime              time.Duration
	CellularAccess        bool
	GeolocationPIDFInvite []int
	GeolocationCountry    string
	PIDFShortCodes        []string
	UseTelURIForPIDFXML   bool
	RequestURIFormat      RequestURIFormat
	PhoneContextDomain    string
	Preconditions         bool
	ReliableProvisional   bool
	SessionTimer          bool
	SessionExpires        time.Duration
	MinSessionExpires     time.Duration
	SessionRefresher      string
	MOCallRequestTimeout  time.Duration
	RingbackTimeout       time.Duration
	RingingTimeout        time.Duration
	// IncomingPreconditionTimeout bounds how long an early incoming call
	// waits for mandatory peer preconditions. Zero uses the 30-second default.
	IncomingPreconditionTimeout   time.Duration
	AllowHoldDuringEmergency      bool
	AudioASBandwidthKbps          int
	RTPInactivityTimeout          *time.Duration
	RTCPInactivityTimeout         *time.Duration
	AudioInactivityCallEndReasons []AudioInactivityCallEndReason
	LocalRTPPortMin               int
	LocalRTPPortMax               int
	// PrepareMedia may reserve a local transport before the peer is known.
	// The call owns a non-nil transport returned on success.
	PrepareMedia func(ctx context.Context, c MediaConfig) (MediaTransport, error)
	// OpenMedia opens a transport for negotiated media and transfers ownership
	// to the call. An existing MediaTransportConfigurer can update the peer in place.
	OpenMedia func(ctx context.Context, c MediaConfig) (MediaTransport, error)
	// WaitMediaReady confirms that the network resources for the negotiated
	// media are available. A successful packet transport alone does not satisfy
	// IMS QoS preconditions. Without either callback, local QoS preconditions remain unmet.
	WaitMediaReady func(ctx context.Context, c MediaConfig) error
	// WaitMediaBearer additionally gates media transmission, including calls
	// without SIP preconditions. Return a channel closed on bearer loss,
	// independent of the wait context, which is canceled after establishment.
	WaitMediaBearer func(ctx context.Context, c MediaConfig) (<-chan struct{}, error)
	OnIncomingCall  func(IncomingCall)
	OnCallEvent     func(CallEvent)
	// OnDTMF runs on the media receive path and must not block.
	OnDTMF  func(DTMFEvent)
	OnMedia func(MediaEvent)
	OnError func(error)
	Logger  *slog.Logger
}

// Clone copies the codec preferences and media settings. Callbacks and the logger are shared.
func (c Config) Clone() Config {
	c.Codecs = cloneCodecConfigs(c.Codecs)
	c.GeolocationPIDFInvite = slices.Clone(c.GeolocationPIDFInvite)
	c.PIDFShortCodes = slices.Clone(c.PIDFShortCodes)
	c.AudioInactivityCallEndReasons = slices.Clone(c.AudioInactivityCallEndReasons)
	if c.RTPInactivityTimeout != nil {
		c.RTPInactivityTimeout = new(*c.RTPInactivityTimeout)
	}
	if c.RTCPInactivityTimeout != nil {
		c.RTCPInactivityTimeout = new(*c.RTCPInactivityTimeout)
	}
	return c
}

type AudioCodecConfig struct {
	Name          AudioCodec
	PayloadTypes  []int
	ClockRate     int
	Channels      int
	DTMFEventMask uint16
	// OctetAlign selects the AMR layout in local offers. Both layouts
	// are supported when answering a peer's offer.
	OctetAlign bool
	// For AMR and AMR-WB, ModeSet is the preferred set when answering
	// an offer without mode-set. The codecs support every speech mode.
	ModeSet   string
	Bitrate   string
	Bandwidth string
	ChAwRecv  *int
	HFOnly    bool
}

type AudioInactivityCallEndReason int

const (
	AudioInactivityRTCPOnHold      AudioInactivityCallEndReason = 0
	AudioInactivityRTCPOnConnected AudioInactivityCallEndReason = 1
	AudioInactivityRTPOnConnected  AudioInactivityCallEndReason = 2
	AudioInactivityE911RTCP        AudioInactivityCallEndReason = 3
	AudioInactivityE911RTP         AudioInactivityCallEndReason = 4
)

type MediaConfig struct {
	LocalPort        int
	LocalDescription MediaDescription
	RemoteIP         net.IP
	RemotePort       int
	RemoteRTCPIP     net.IP
	RemoteRTCPPort   int
	RTCPMux          bool
	Media            NegotiatedMedia
	// OnPacket belongs to this media configuration. Call it once for each
	// incoming packet, independently of ReadPacket, using MediaPacketFromPayload.
	// ConfigureRemote installs the callback together with the new peer.
	OnPacket func(MediaPacket)
}

type MediaPacket struct {
	RTCP    bool
	RTCPBye bool
	// RTCPSenderReport identifies the sender of the NTP timestamp in an SR.
	RTCPSenderReport  bool
	RTCPSenderSSRC    uint32
	RTCPSenderNTP     uint64
	RTPSequenceNumber uint16
	RTPTimestamp      uint32
	RTPSSRC           uint32
	RTPPayloadBytes   int
	RTPPayloadType    int
	// RTPPayload is an owned copy of the payload. Consumers must not modify it.
	RTPPayload []byte
	RTPMarker  bool
}

type MediaTransport interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	WritePacket(ctx context.Context, data []byte) error
	ReadPacket(ctx context.Context) ([]byte, net.Addr, error)
	Close() error
}

type RTCPMediaTransport interface {
	ReadRTCP(ctx context.Context) ([]byte, net.Addr, error)
	WriteRTCP(ctx context.Context, data []byte) error
}

type rtcpReader interface {
	ReadRTCP(ctx context.Context) ([]byte, net.Addr, error)
}

type rtcpWriter interface {
	WriteRTCP(ctx context.Context, data []byte) error
}

// MediaTransportConfigurer updates an existing transport after SDP negotiation
// or renegotiation changes the remote media description.
type MediaTransportConfigurer interface {
	ConfigureRemote(ctx context.Context, c MediaConfig) error
}

const (
	defaultRTPProfile                  = "RTP/AVP"
	defaultPTime                       = 20 * time.Millisecond
	defaultMaxPTime                    = 240 * time.Millisecond
	defaultSessionExpires              = 1800 * time.Second
	defaultMinSessionExpires           = 90 * time.Second
	defaultRTPInactivity               = 10 * time.Second
	defaultRTCPInactivity              = 30 * time.Second
	defaultIncomingPreconditionTimeout = 30 * time.Second
	defaultLocalRTPPortMin             = 40000
	defaultLocalRTPPortMax             = 40100
)

var defaultAudioInactivityCallEndReasons = []AudioInactivityCallEndReason{
	AudioInactivityRTCPOnHold,
	AudioInactivityRTPOnConnected,
	AudioInactivityE911RTP,
}

const (
	GeolocationPIDFNonEmergencyWiFi = pidf.GeolocationPIDFNonEmergencyWiFi
	GeolocationPIDFEmergencyWiFi    = pidf.GeolocationPIDFEmergencyWiFi
	GeolocationPIDFNonEmergencyCell = pidf.GeolocationPIDFNonEmergencyCell
	GeolocationPIDFEmergencyCell    = pidf.GeolocationPIDFEmergencyCell
)

func (c Config) Normalized() (Config, error) {
	c.RequestURIFormat = RequestURIFormat(strings.ToLower(strings.TrimSpace(string(c.RequestURIFormat))))
	c.PhoneContextDomain = strings.TrimSpace(c.PhoneContextDomain)
	if c.RequestURIFormat == "" {
		c.RequestURIFormat = RequestURIFormatSIP
	}
	switch c.RequestURIFormat {
	case RequestURIFormatSIP, RequestURIFormatTEL:
	default:
		return Config{}, fmt.Errorf("normalizing voice config: unsupported request URI format %q", c.RequestURIFormat)
	}
	c.RTPProfile = strings.TrimSpace(c.RTPProfile)
	if c.RTPProfile == "" {
		c.RTPProfile = defaultRTPProfile
	}
	if c.Preconditions {
		c.ReliableProvisional = true
	}
	c.GeolocationPIDFInvite = pidf.NormalizeTypes(c.GeolocationPIDFInvite)
	c.GeolocationCountry = strings.ToUpper(strings.TrimSpace(c.GeolocationCountry))
	c.PIDFShortCodes = normalizeShortCodes(c.PIDFShortCodes)
	if c.GeolocationCountry != "" && !pidf.ValidCountry(c.GeolocationCountry) {
		return Config{}, errors.New("normalizing voice config: geolocation country must be two letters")
	}
	if !strings.EqualFold(c.RTPProfile, defaultRTPProfile) {
		return Config{}, fmt.Errorf("normalizing voice config: unsupported rtp profile %q", c.RTPProfile)
	}
	if c.PTime < 0 {
		return Config{}, errors.New("normalizing voice config: ptime must be >= 0")
	}
	if c.PTime == 0 {
		c.PTime = defaultPTime
	}
	if c.MaxPTime < 0 {
		return Config{}, errors.New("normalizing voice config: maxptime must be >= 0")
	}
	if c.MaxPTime == 0 {
		c.MaxPTime = defaultMaxPTime
	}
	if c.MaxPTime < c.PTime {
		return Config{}, errors.New("normalizing voice config: maxptime must be >= ptime")
	}
	if c.AudioASBandwidthKbps < 0 {
		return Config{}, errors.New("normalizing voice config: audio AS bandwidth must be >= 0")
	}
	if c.SessionExpires < 0 {
		return Config{}, errors.New("normalizing voice config: session expires must be >= 0")
	}
	if c.SessionExpires > 0 && c.SessionExpires < time.Second {
		return Config{}, errors.New("normalizing voice config: session expires must be at least 1s")
	}
	if c.MinSessionExpires < 0 {
		return Config{}, errors.New("normalizing voice config: min session expires must be >= 0")
	}
	if c.MinSessionExpires > 0 && c.MinSessionExpires < time.Second {
		return Config{}, errors.New("normalizing voice config: min session expires must be at least 1s")
	}
	if c.SessionExpires > 0 && c.MinSessionExpires > c.SessionExpires {
		c.SessionExpires = c.MinSessionExpires
	}
	c.SessionRefresher = strings.ToLower(strings.TrimSpace(c.SessionRefresher))
	if c.SessionRefresher == "" {
		c.SessionRefresher = string(sessionRefresherNone)
	}
	switch sessionRefresher(c.SessionRefresher) {
	case sessionRefresherNone, sessionRefresherUAC, sessionRefresherUAS:
	default:
		return Config{}, fmt.Errorf("normalizing voice config: unsupported session refresher %q", c.SessionRefresher)
	}
	if c.MOCallRequestTimeout < 0 {
		return Config{}, errors.New("normalizing voice config: mo call request timeout must be >= 0")
	}
	if c.RingbackTimeout < 0 {
		return Config{}, errors.New("normalizing voice config: ringback timeout must be >= 0")
	}
	if c.RingingTimeout < 0 {
		return Config{}, errors.New("normalizing voice config: ringing timeout must be >= 0")
	}
	if c.IncomingPreconditionTimeout < 0 {
		return Config{}, errors.New("normalizing voice config: incoming precondition timeout must be >= 0")
	}
	if c.IncomingPreconditionTimeout == 0 {
		c.IncomingPreconditionTimeout = defaultIncomingPreconditionTimeout
	}
	var err error
	if c.RTPInactivityTimeout, err = normalizeDurationSetting(c.RTPInactivityTimeout, defaultRTPInactivity, durationSettingRTPInactivityTimeout); err != nil {
		return Config{}, err
	}
	if c.RTCPInactivityTimeout, err = normalizeDurationSetting(c.RTCPInactivityTimeout, defaultRTCPInactivity, durationSettingRTCPInactivityTimeout); err != nil {
		return Config{}, err
	}
	if c.AudioInactivityCallEndReasons == nil {
		c.AudioInactivityCallEndReasons = defaultAudioInactivityCallEndReasons
	}
	c.AudioInactivityCallEndReasons = slices.Clone(c.AudioInactivityCallEndReasons)
	for _, reason := range c.AudioInactivityCallEndReasons {
		switch reason {
		case AudioInactivityRTCPOnHold, AudioInactivityRTCPOnConnected, AudioInactivityRTPOnConnected, AudioInactivityE911RTCP, AudioInactivityE911RTP:
		default:
			return Config{}, fmt.Errorf("normalizing voice config: unsupported audio inactivity call end reason %d", reason)
		}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.LocalRTPPortMin == 0 {
		c.LocalRTPPortMin = defaultLocalRTPPortMin
	}
	if c.LocalRTPPortMax == 0 {
		c.LocalRTPPortMax = defaultLocalRTPPortMax
	}
	if c.LocalRTPPortMin < 1 || c.LocalRTPPortMin > 65535 || c.LocalRTPPortMax < 1 || c.LocalRTPPortMax > 65535 {
		return Config{}, errors.New("normalizing voice config: local rtp port range must be between 1 and 65535")
	}
	if c.LocalRTPPortMin > c.LocalRTPPortMax {
		return Config{}, errors.New("normalizing voice config: local rtp port min must be <= max")
	}
	codecs, err := normalizeCodecs(c.Codecs)
	if err != nil {
		return Config{}, err
	}
	c.Codecs = codecs
	return c, nil
}

// Duration returns a configured duration value. Passing zero explicitly disables timers that use nil for defaults.
func Duration(value time.Duration) *time.Duration {
	return &value
}

type durationSetting uint8

const (
	durationSettingRTPInactivityTimeout durationSetting = iota
	durationSettingRTCPInactivityTimeout
)

func (s durationSetting) String() string {
	switch s {
	case durationSettingRTPInactivityTimeout:
		return "rtp inactivity timeout"
	case durationSettingRTCPInactivityTimeout:
		return "rtcp inactivity timeout"
	default:
		return "duration setting"
	}
}

func normalizeDurationSetting(value *time.Duration, fallback time.Duration, setting durationSetting) (*time.Duration, error) {
	if value == nil {
		value = Duration(fallback)
	}
	if *value < 0 {
		return nil, fmt.Errorf("normalizing voice config: %s must be >= 0", setting)
	}
	return Duration(*value), nil
}

func (c Config) endsCallOnAudioInactivity(reason AudioInactivityCallEndReason) bool {
	return slices.Contains(c.AudioInactivityCallEndReasons, reason)
}

func normalizeShortCodes(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = normalizeDialString(value)
		if value == "" || slices.Contains(out, value) {
			continue
		}
		out = append(out, value)
	}
	return out
}

// Canonical returns the negotiated spelling for known codecs and preserves extension names.
func (name AudioCodec) Canonical() AudioCodec {
	trimmed := strings.TrimSpace(string(name))
	switch codec := AudioCodec(strings.ToUpper(trimmed)); codec {
	case CodecAMR, CodecAMRWB, CodecEVS, CodecPCMU:
		return codec
	case "AMRWB":
		return CodecAMRWB
	case "TELEPHONE-EVENT":
		return CodecTelephoneEvent
	default:
		return AudioCodec(trimmed)
	}
}

func normalizeCodecs(codecs []AudioCodecConfig) ([]AudioCodecConfig, error) {
	if len(codecs) == 0 {
		codecs = []AudioCodecConfig{
			{Name: CodecAMRWB, PayloadTypes: []int{104}, ClockRate: 16000},
			{Name: CodecAMR, PayloadTypes: []int{102}, ClockRate: 8000, ModeSet: "0,2,4,7"},
			{Name: CodecPCMU, PayloadTypes: []int{0}, ClockRate: 8000},
			{Name: CodecTelephoneEvent, PayloadTypes: []int{101}, ClockRate: 8000},
			{Name: CodecTelephoneEvent, PayloadTypes: []int{110}, ClockRate: 16000},
		}
	}
	normalized := make([]AudioCodecConfig, 0, len(codecs))
	seenPayload := make(map[int]struct{})
	for _, codec := range codecs {
		codec.Name = codec.Name.Canonical()
		switch codec.Name {
		case CodecAMR, CodecPCMU, CodecTelephoneEvent:
			if codec.ClockRate == 0 {
				codec.ClockRate = 8000
			}
		case CodecAMRWB, CodecEVS:
			if codec.ClockRate == 0 {
				codec.ClockRate = 16000
			}
		default:
			return nil, fmt.Errorf("normalizing voice config: unsupported codec %q", codec.Name)
		}
		if codec.Name == CodecTelephoneEvent && codec.DTMFEventMask == 0 {
			codec.DTMFEventMask = dtmfAllEventsMask
		}
		if codec.ClockRate <= 0 {
			return nil, fmt.Errorf("normalizing voice config: codec %s clock rate must be > 0", codec.Name)
		}
		if codec.Channels < 0 {
			return nil, fmt.Errorf("normalizing voice config: codec %s channels must be >= 0", codec.Name)
		}
		if len(codec.PayloadTypes) == 0 {
			return nil, fmt.Errorf("normalizing voice config: codec %s has no payload types", codec.Name)
		}
		for _, payloadType := range codec.PayloadTypes {
			if payloadType < 0 || payloadType > 127 {
				return nil, fmt.Errorf("normalizing voice config: codec %s payload type %d is outside 0..127", codec.Name, payloadType)
			}
			if _, ok := seenPayload[payloadType]; ok {
				return nil, fmt.Errorf("normalizing voice config: duplicate payload type %d", payloadType)
			}
			seenPayload[payloadType] = struct{}{}
		}
		codec.ModeSet = strings.TrimSpace(codec.ModeSet)
		codec.Bitrate = strings.TrimSpace(codec.Bitrate)
		codec.Bandwidth = strings.TrimSpace(codec.Bandwidth)
		normalized = append(normalized, cloneCodecConfig(codec))
	}
	return normalized, nil
}
