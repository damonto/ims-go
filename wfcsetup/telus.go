package wfcsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const telusMaxAttempts = 5

var telusSIMs = []simMatch{
	{MCC: "302", MNC: "220", GID1: "5455"},
	{MCC: "302", MNC: "220", GID1: "4B4F"},
	{MCC: "302", MNC: "220", GID1: "4D4F"},
	{MCC: "302", MNC: "221", GID1: "4B4F"},
	{MCC: "302", MNC: "221", GID1: "4D4F"},
	{MCC: "302", MNC: "221", GID1: "5455"},
}

type telusFlow struct {
	req Request
}

func newTelusFlow(req Request) (flow, bool, error) {
	if !isTelusCarrier(req) {
		return nil, false, nil
	}
	return telusFlow{req: req}, true, nil
}

func (f telusFlow) Check(ctx context.Context) (Result, error) {
	client := telusClient{
		Card:            f.req.Card,
		AuthenticateAKA: f.req.AuthenticateAKA,
		HTTPClient:      f.req.HTTPClient,
		logger:          f.req.logger(),
	}
	result, err := client.Check(ctx)
	result.Carrier = telusCarrierName(f.req)
	return result, wrapResultError(result, err)
}

func (f telusFlow) E911UpdateSupport(context.Context) (E911UpdateSupport, error) {
	return E911UpdateSupport{
		Supported: true,
		BuiltIn:   true,
		Scheme:    SchemeTelus,
		Carrier:   telusCarrierName(f.req),
		Reason:    "telus ewg flow uses built-in sim eap-aka challenge handling",
	}, nil
}

type telusClient struct {
	Card            Card
	AuthenticateAKA AKAAuthenticator
	HTTPClient      *http.Client
	logger          *slog.Logger
}

func (c telusClient) Check(ctx context.Context) (Result, error) {
	var result Result
	var err error
	for range telusMaxAttempts {
		result, err = c.checkOnce(ctx)
		if err == nil || !telusRetryable(err) {
			return result, err
		}
	}
	return result, err
}

func (c telusClient) checkOnce(ctx context.Context) (Result, error) {
	result := Result{
		Scheme:  SchemeTelus,
		Carrier: "TELUS",
	}
	accessToken, err := c.accessToken(ctx)
	if err != nil {
		result.Action = ActionDenied
		return result, err
	}
	result.Token = &CarrierToken{Type: "telus-access-token", Value: accessToken}

	entitlement, err := c.queryEntitlement(ctx, accessToken)
	if err != nil {
		return result, err
	}
	if entitlement.Pending {
		result.Action = ActionWait
		result.Pending = true
		return result, nil
	}
	if !entitlement.VoWiFiEnabled {
		result.Action = ActionDenied
		return result, nil
	}

	sheet, err := c.queryWebsheet(ctx, accessToken)
	if err != nil {
		return result, err
	}
	result.Entitled = true
	result.Action = ActionAllowActivation
	if sheet != nil {
		result.Action = ActionOpenWebsheet
		result.Websheet = sheet
	}
	return result, nil
}

func telusRetryable(err error) bool {
	return err != nil &&
		!errors.Is(err, ErrExternalCredentialNeeded) &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded)
}

func (c telusClient) accessToken(ctx context.Context) (string, error) {
	challenge, err := c.queryChallenge(ctx)
	if err != nil {
		return "", err
	}
	response, err := c.challengeResponse(ctx, challenge)
	if err != nil {
		return "", err
	}
	return c.exchangeChallenge(ctx, response)
}

func (c telusClient) challengeResponse(ctx context.Context, challenge string) (string, error) {
	response, err := eapAKAChallengeResponse(ctx, eapAKAResponseInput{
		Authenticate: c.AuthenticateAKA,
		Identity:     imsiEAP(c.Card),
		Challenge:    challenge,
		Kind:         akaChallengeKindEAPAKA,
	})
	if err != nil {
		return "", fmt.Errorf("telus: %w", err)
	}
	return response, nil
}

func (c telusClient) queryChallenge(ctx context.Context) (string, error) {
	var body struct {
		EAPChallengeResponse string `json:"eapChallengeResponse"`
	}
	if err := c.request(ctx, "https://ent.telus.com/androidgw/entitlements/"+c.Card.IMSI(), &body); err != nil {
		return "", err
	}
	if strings.TrimSpace(body.EAPChallengeResponse) == "" {
		return "", errors.New("telus eap-aka challenge is missing")
	}
	return body.EAPChallengeResponse, nil
}

func (c telusClient) exchangeChallenge(ctx context.Context, response string) (string, error) {
	payload := struct {
		EAPChallengeResponse string `json:"eapChallengeResponse"`
	}{EAPChallengeResponse: response}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encoding telus eap-aka response: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://ent.telus.com/androidgw/eap-aka/dialog", bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("creating telus eap-aka request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := setupNoRedirectClient(c.HTTPClient).Do(req)
	if err != nil {
		return "", fmt.Errorf("posting telus eap-aka request: %w", redactRequestURL(err))
	}
	defer logCloseError(c.logger, "closing telus eap-aka response body failed", resp.Body)
	if resp.StatusCode != http.StatusFound {
		return "", fmt.Errorf("posting telus eap-aka request: http %d", resp.StatusCode)
	}
	token := telusAccessTokenFromLocation(resp.Header.Get("Location"))
	if token == "" {
		return "", errors.New("telus eap-aka access token is missing")
	}
	return token, nil
}

type telusEntitlementStatus string

const (
	telusStatusEnabled telusEntitlementStatus = "enabled"
	telusStatusPending telusEntitlementStatus = "pending"
)

type telusEntitlement struct {
	VoWiFiEnabled bool
	Pending       bool
}

func (c telusClient) queryEntitlement(ctx context.Context, token string) (telusEntitlement, error) {
	var entries []struct {
		Type   string `json:"type"`
		Status string `json:"status"`
	}
	endpoint := "https://ent.telus.com/androidgw/entitlements/" + c.Card.IMSI() + "?access_token=" + url.QueryEscape(token)
	if err := c.request(ctx, endpoint, &entries); err != nil {
		return telusEntitlement{}, err
	}
	var result telusEntitlement
	for _, entry := range entries {
		if entitlementService(strings.ToLower(entry.Type)) != serviceVoWiFi {
			continue
		}
		switch telusEntitlementStatus(strings.ToLower(entry.Status)) {
		case telusStatusEnabled:
			result.VoWiFiEnabled = true
		case telusStatusPending:
			result.Pending = true
		}
	}
	return result, nil
}

func (c telusClient) queryWebsheet(ctx context.Context, token string) (*Websheet, error) {
	var body struct {
		ManagementURL struct {
			URL         string `json:"url"`
			AccessToken string `json:"access_token"`
		} `json:"managementUrl"`
		ServicePolicies []string `json:"servicePolicies"`
	}
	endpoint := "https://ent.telus.com/androidgw/servicePolicies/" + c.Card.IMSI() + "?access_token=" + url.QueryEscape(token)
	if err := c.request(ctx, endpoint, &body); err != nil {
		return nil, err
	}
	const emergencyPage = "no-usr-def-n911-addr"
	const termsPage = "no-tnc-usr-acpt"
	var page string
	var kind WebsheetKind
	switch {
	case slices.Contains(body.ServicePolicies, emergencyPage):
		page, kind = emergencyPage, WebsheetKindEmergencyAddress
	case slices.Contains(body.ServicePolicies, termsPage):
		page, kind = termsPage, WebsheetKindTermsAndConditions
	default:
		return nil, nil
	}
	base := strings.TrimSpace(body.ManagementURL.URL)
	if base == "" || strings.TrimSpace(body.ManagementURL.AccessToken) == "" {
		return nil, errors.New("telus management url is missing")
	}
	portal, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("parsing telus management url: %w", redactRequestURL(err))
	}
	query, err := url.ParseQuery(portal.RawQuery)
	if err != nil {
		return nil, errors.New("invalid telus management url query")
	}
	query.Set("page", page)
	query.Set("access_token", body.ManagementURL.AccessToken)
	portal.RawQuery = query.Encode()
	return &Websheet{
		Kind:       kind,
		URL:        portal.String(),
		Title:      "Wi-Fi Calling",
		ClientName: canadaWebViewClientName,
	}, nil
}

func (c telusClient) request(ctx context.Context, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("creating telus request: %w", redactRequestURL(err))
	}
	resp, err := setupHTTPClient(c.HTTPClient).Do(req)
	if err != nil {
		return fmt.Errorf("querying telus endpoint: %w", redactRequestURL(err))
	}
	defer logCloseError(c.logger, "closing telus response body failed", resp.Body)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("querying telus endpoint: http %d", resp.StatusCode)
	}
	data, err := readSetupResponse(resp.Body)
	if err != nil {
		return fmt.Errorf("reading telus response: %w", err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("parsing telus response: %w", err)
	}
	return nil
}

func setupHTTPClient(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: defaultTimeout}
}

func setupNoRedirectClient(client *http.Client) *http.Client {
	base := setupHTTPClient(client)
	copy := *base
	copy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if copy.Timeout == 0 {
		copy.Timeout = defaultTimeout
	}
	return &copy
}

func telusAccessTokenFromLocation(location string) string {
	// Keep the fragment escaped until after splitting its parameters. In
	// particular, a token containing %26 must not be split at the decoded &.
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return ""
	}
	for _, raw := range []string{u.RawQuery, u.EscapedFragment()} {
		// Some gateways leave literal plus signs in base64 tokens.
		values, _ := url.ParseQuery(strings.ReplaceAll(raw, "+", "%2B"))
		if token := values.Get("access_token"); token != "" {
			return token
		}
	}
	return ""
}

func isTelusCarrier(req Request) bool {
	return matchAnySIM(req.Card, telusSIMs)
}

func telusCarrierName(req Request) string {
	gid1 := strings.TrimSpace(req.Card.GID1())
	switch {
	case matchAnySIM(req.Card, []simMatch{
		{MCC: "302", MNC: "220", GID1: "4B4F"},
		{MCC: "302", MNC: "221", GID1: "4B4F"},
	}):
		return "Koodo"
	case matchAnySIM(req.Card, []simMatch{
		{MCC: "302", MNC: "220", GID1: "4D4F"},
		{MCC: "302", MNC: "221", GID1: "4D4F"},
	}):
		return "Public Mobile"
	case strings.EqualFold(gid1, "5455"):
		return "TELUS"
	}
	return "TELUS"
}
