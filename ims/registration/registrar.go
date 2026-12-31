package registration

import (
	"context"
	cryptorand "crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	usim "github.com/damonto/wwan-go/sim"
)

const (
	sipStatusOK                          = 200
	sipStatusUseProxy                    = 305
	sipStatusBadRequest                  = 400
	sipStatusUnsupportedMediaType        = 415
	sipStatusUnauthorized                = 401
	sipStatusProxyAuthenticationRequired = 407
	sipStatusForbidden                   = 403
	sipStatusRequestTimeout              = 408
	sipStatusIntervalTooBrief            = 423
	sipStatusCallTransactionDoesNotExist = 481
	sipStatusBadEvent                    = 489
	sipStatusServerInternalError         = 500
	sipStatusServiceUnavailable          = 503
	sipStatusServerTimeout               = 504
)

// RegisterStage identifies a stage in initial IMS registration.
type RegisterStage string

// Initial registration stages reported by Config.OnRegisterStage.
const (
	StageRegistrationSlot  RegisterStage = "ims_registration_slot"
	StageRegisterChallenge RegisterStage = "ims_register_challenge"
	StageAKA               RegisterStage = "ims_aka"
	StageIPSec             RegisterStage = "ims_ipsec"
	StageRegisterFinal     RegisterStage = "ims_register_final"
)

// Config specifies registration identity, transport security, and notifications.
type Config struct {
	PrivateIdentity   string
	PublicIdentity    string
	HomeDomain        string
	UserAgent         string
	AccessNetworkInfo string
	// CurrentAccessNetworkInfo returns a validated, nonblocking access snapshot.
	CurrentAccessNetworkInfo  func() string
	WLANNodeID                string
	RegisterExpires           time.Duration
	IMEI                      string
	AuthAlgorithm             string
	RegistrationGroup         *Group
	RegistrationID            uint32
	RegistrationPreference    int
	IPSecIntegrityAlgorithms  []string
	IPSecEncryptionAlgorithms []string
	IPSecModes                []string
	CellularAccess            bool
	NetworkInitiatedUSSD      bool
	GeolocationPIDFRegister   []int
	GeolocationCountry        string
	UseTelURIForPIDFXML       bool
	Logger                    *slog.Logger
	// OnRegistrationChange must return promptly. Consumers read Info for the
	// latest state. Calls during establishment, refresh, expiry or cleanup may overlap.
	// It must not re-enter registration or cleanup operations on this registrar.
	OnRegistrationChange func()
	// OnRegisterStage observes initial registration synchronously and must return promptly.
	OnRegisterStage func(RegisterStage)
	// OnRegisterRetryAfter reports a network delay on a failed REGISTER for this
	// registrar's peer. It runs synchronously and must return promptly.
	OnRegisterRetryAfter func(time.Duration)

	DialSecureTCP   func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error)
	DialSecureUDP   func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error)
	ListenSecureTCP func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error)
	ListenSecureUDP func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error)
}

type Card interface {
	IMSI() string
	MCC() string
	MNC() string
	AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error)
}

type IdentityProvider interface {
	PrivateIdentity() string
	PublicIdentity() string
	HomeDomain() string
}

// State is a snapshot of the registrar and its current SIP flow.
type State struct {
	Registered bool
	// AssociatedURIs comes from the latest accepted REGISTER response.
	AssociatedURIs  []string
	PublicIdentity  string
	DefaultPublicID string
	PrivateIdentity string
	HomeDomain      string
	RegisterURI     string
	SIPPublicID     string
	TelPublicID     string
	Flow            Flow
	ServiceRoutes   []string
	SecurityClient  security.Param
	SecurityClients security.Params
	SecurityVerify  *security.Param
	RegisterExpires time.Duration
	ContactHost     string
	RegisterPort    int
	MessagePort     int
	ContactURI      string
	UserAgent       string
	// AccessNetworkInfo is the configured value. Use
	// Registrar.CurrentAccessNetworkInfo for the current serving cell.
	AccessNetworkInfo   string
	IMEI                string
	GeolocationCountry  string
	UseTelURIForPIDFXML bool
	registrationID      uint32
}

type Registrar struct {
	cfg               Config
	sess              *session.Stack
	card              Card
	logger            *slog.Logger
	attachment        session.Attachment
	group             *Group
	contactUser       string
	keepAliveInterval func(time.Duration) time.Duration

	mu                  sync.Mutex
	state               State
	flow                Flow
	authCK              []byte
	authIK              []byte
	authNonce           string
	authRealm           string
	authAlgorithm       string
	authQOP             string
	authOpaque          string
	authHeader          string
	authNonceCount      uint32
	authDigestNonce     string
	authDigestAlgorithm string
	authDigestPassword  string
	callID              string
	sessionID           string
	tag                 string
	cseq                int64
	lastRegisterCallID  string
	lastRegisterCSeq    int64
	requestedExpires    time.Duration
	registerRefreshAt   time.Time
	bindingExpiresAt    time.Time
	bindingExpiryCancel chan struct{}

	subscribeExpires     time.Duration
	subscribeMinExpires  time.Duration
	subscribeRetryAt     time.Time
	subscribeUnsupported bool
	subscribeStarted     bool
	subscription         subscriptionDialog
	pendingSubscription  *pendingSubscription
	regInfoVersion       int
	regInfoVersionSet    bool
	regInfoRegistrations map[string]regInfoRegistrationEntry

	registrationEvents          chan error
	registerRefreshChanged      chan struct{}
	subscribeRefreshChanged     chan struct{}
	subscribeRefreshRequests    chan struct{}
	registrationMaintenanceStop chan struct{}
	registrationReplacementDone chan struct{}
	done                        chan struct{}
	secureServerAttachments     []session.Attachment
	secureResponseAttachments   []session.Attachment
	unprotectedPrimary          session.Transport
	drainTimers                 []*attachmentDrain
	activeSecureSAExpiresAt     time.Time
	activeSecureSAExpiry        *secureAssociationExpiry
	registrationKeepAlive       *registrationKeepAlive
	bgWG                        sync.WaitGroup
	secureCleanupWG             sync.WaitGroup
	maintenanceWG               sync.WaitGroup
	replacementWG               sync.WaitGroup
	// registrationCommitMu serializes maintenance response commits with
	// network-driven registration cleanup.
	registrationCommitMu            sync.Mutex
	maintenanceCancels              map[uint64]context.CancelCauseFunc
	nextMaintenanceOperation        uint64
	registrationMaintenanceStopped  bool
	registrationReplacementPending  bool
	registrationReplacementFinished bool
	closed                          bool
}

const defaultIMSExpires = 600000 * time.Second
const secureAssociationLifetimeGrace = 30 * time.Second
const maxSIPCSeq = 1<<31 - 1

func New(cfg Config, sess *session.Stack, card Card) (*Registrar, error) {
	cfg, err := normalizeConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating IMS registrar: %w", err)
	}

	identity, err := resolveIdentity(cfg, card)
	if err != nil {
		return nil, fmt.Errorf("creating IMS registrar: %w", err)
	}
	host, port, err := resolveLocalAddr(sess.LocalAddr())
	if err != nil {
		return nil, fmt.Errorf("creating IMS registrar: %w", err)
	}
	callID, sessionID, tag, _ := sip.NewTransaction()
	group := cfg.RegistrationGroup
	if group == nil {
		group = &Group{}
	}
	registrar := &Registrar{
		cfg:               cfg,
		sess:              sess,
		card:              card,
		logger:            cfg.Logger.With("component", "ims-registration"),
		group:             group,
		contactUser:       cryptorand.Text(),
		keepAliveInterval: randomizedRegistrationKeepAliveInterval,
		state: State{
			PublicIdentity:      identity.publicIdentity,
			DefaultPublicID:     identity.publicIdentity,
			PrivateIdentity:     identity.privateIdentity,
			HomeDomain:          identity.realm,
			RegisterURI:         "sip:" + identity.realm,
			RegisterExpires:     cfg.RegisterExpires,
			UserAgent:           cfg.UserAgent,
			AccessNetworkInfo:   accessNetworkInfo(cfg),
			IMEI:                cfg.IMEI,
			GeolocationCountry:  cfg.GeolocationCountry,
			UseTelURIForPIDFXML: cfg.UseTelURIForPIDFXML,
			registrationID:      cfg.RegistrationID,
		},
		flow:                        newFlow(host, port, ipsecAlgorithmsFromConfig(cfg)),
		callID:                      callID,
		sessionID:                   sessionID,
		tag:                         tag,
		requestedExpires:            cfg.RegisterExpires,
		regInfoRegistrations:        make(map[string]regInfoRegistrationEntry),
		registrationEvents:          make(chan error, 1),
		registerRefreshChanged:      make(chan struct{}, 1),
		subscribeRefreshChanged:     make(chan struct{}, 1),
		subscribeRefreshRequests:    make(chan struct{}, 1),
		registrationMaintenanceStop: make(chan struct{}),
		registrationReplacementDone: make(chan struct{}),
		maintenanceCancels:          make(map[uint64]context.CancelCauseFunc),
		done:                        make(chan struct{}),
	}
	attachment, err := sess.Attach(registrar)
	if err != nil {
		return nil, fmt.Errorf("creating IMS registrar: %w", err)
	}
	registrar.attachment = attachment
	return registrar, nil
}

func (s *Registrar) startBackgroundTaskLocked(task func()) bool {
	if s.closed {
		return false
	}
	s.bgWG.Go(task)
	return true
}

func (s *Registrar) closeDoneLocked() {
	if s.closed {
		return
	}
	s.closed = true
	close(s.done)
}

func (s *Registrar) beginMaintenanceOperation(ctx context.Context) (context.Context, func(), error) {
	operationCtx, cancel := context.WithCancelCause(ctx)
	s.mu.Lock()
	if s.closed || s.registrationMaintenanceStopped {
		s.mu.Unlock()
		cancel(errRegistrationStopped)
		return nil, nil, errRegistrationStopped
	}
	operationID := s.nextMaintenanceOperation
	s.nextMaintenanceOperation++
	s.maintenanceCancels[operationID] = cancel
	s.maintenanceWG.Add(1)
	s.mu.Unlock()

	return operationCtx, func() {
		s.mu.Lock()
		delete(s.maintenanceCancels, operationID)
		s.mu.Unlock()
		cancel(nil)
		s.maintenanceWG.Done()
	}, nil
}

func contextWithDoneTimeout(done <-chan struct{}, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
