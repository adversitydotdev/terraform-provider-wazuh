package internal

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// APIClient wraps a wasabi OpenAPI client and an auto-refreshing JWT HTTP client
// shared across all Terraform resources and data sources.
type APIClient struct {
	Endpoint   string
	User       string
	Password   string
	AuthToken  string
	HTTPClient http.Client
	API        *wasabi.APIClient

	auth *authTransport
}

// authTransport is a thread-safe http.RoundTripper that injects Wazuh JWT bearer
// tokens, transparently re-authenticates once on HTTP 401 (e.g. after 15-min
// token expiration or after PUT /security/config revokes active tokens), and
// retries HTTP 429 rate-limit responses with bounded exponential backoff.
type authTransport struct {
	base           http.RoundTripper
	endpoint       string
	user           string
	password       string
	retryBaseDelay time.Duration

	mu    sync.Mutex
	token string
}

const maxTransientRetries = 5

func isDaemonRestarting500(status int, body []byte) bool {
	if status < 500 || status >= 600 || len(body) == 0 {
		return false
	}
	var errResp struct {
		Error  int    `json:"error"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(bytes.TrimSpace(body), &errResp) == nil {
		if errResp.Error == 1017 || strings.Contains(strings.ToLower(errResp.Detail), "not ready yet") {
			return true
		}
	}
	return false
}

func (t *authTransport) retryDelay(attempt int, resp *http.Response) time.Duration {
	if resp != nil {
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	base := t.retryBaseDelay
	if base <= 0 {
		base = 2 * time.Second
	}
	return base * time.Duration(attempt+1)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (t *authTransport) doWithTransientRetry(ctx context.Context, buildReq func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		resp, err := t.base.RoundTrip(req)
		if err != nil {
			return nil, err
		}

		if attempt >= maxTransientRetries {
			return resp, nil
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			delay := t.retryDelay(attempt, resp)
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err := sleepWithContext(ctx, delay); err != nil {
				return nil, err
			}
			continue
		}

		if resp.StatusCode >= 500 && resp.StatusCode < 600 {
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr == nil && isDaemonRestarting500(resp.StatusCode, body) {
				delay := t.retryDelay(attempt, resp)
				if err := sleepWithContext(ctx, delay); err != nil {
					return nil, err
				}
				continue
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
		}

		return resp, nil
	}
}

func (t *authTransport) authenticate(ctx context.Context) (string, error) {
	resp, err := t.doWithTransientRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint+"/security/user/authenticate", nil)
		if err != nil {
			return nil, fmt.Errorf("failed to build auth request: %w", err)
		}
		req.SetBasicAuth(t.user, t.password)
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return "", fmt.Errorf("failed to perform authentication request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read auth response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("authentication failed: status %d, body: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
		Error int `json:"error"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("failed to parse auth response: %w", err)
	}
	if result.Error != 0 || result.Data.Token == "" {
		return "", fmt.Errorf("authentication failed: %s", string(body))
	}

	return result.Data.Token, nil
}

func (t *authTransport) getToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" {
		return t.token, nil
	}
	tok, err := t.authenticate(ctx)
	if err != nil {
		return "", err
	}
	t.token = tok
	return tok, nil
}

func (t *authTransport) refreshToken(ctx context.Context, failedToken string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Another goroutine already refreshed the token while we waited for the lock.
	if t.token != "" && t.token != failedToken {
		return t.token, nil
	}
	tok, err := t.authenticate(ctx)
	if err != nil {
		return "", err
	}
	t.token = tok
	return tok, nil
}

func (t *authTransport) invalidate() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = ""
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Pass authentication requests straight through without bearer injection.
	if strings.HasSuffix(req.URL.Path, "/security/user/authenticate") {
		return t.base.RoundTrip(req)
	}

	// Buffer the request body so a 401 retry can replay it cleanly.
	var bodyBytes []byte
	if req.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to buffer request body: %w", err)
		}
	}

	cloneWithToken := func(tok string) *http.Request {
		r := req.Clone(req.Context())
		if bodyBytes != nil {
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			r.ContentLength = int64(len(bodyBytes))
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}

	tok, err := t.getToken(req.Context())
	if err != nil {
		return nil, err
	}

	resp, err := t.doWithTransientRetry(req.Context(), func() (*http.Request, error) {
		return cloneWithToken(tok), nil
	})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	// Drain and close the 401 response before retrying with a fresh JWT.
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	newTok, err := t.refreshToken(req.Context(), tok)
	if err != nil {
		return nil, err
	}

	return t.doWithTransientRetry(req.Context(), func() (*http.Request, error) {
		return cloneWithToken(newTok), nil
	})
}

// NewAPIClient creates an authenticated APIClient backed by wasabi and an
// auto-refreshing JWT transport.
func NewAPIClient(ctx context.Context, endpoint, user, password string, skipSSL bool) (*APIClient, error) {
	baseTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipSSL, //nolint:gosec // user-configured opt-in for self-signed certs
		},
	}
	return newAPIClientWithTransport(ctx, endpoint, user, password, baseTransport)
}

func newAPIClientWithTransport(ctx context.Context, endpoint, user, password string, base http.RoundTripper) (*APIClient, error) {
	cleanEndpoint := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	auth := &authTransport{
		base:     base,
		endpoint: cleanEndpoint,
		user:     user,
		password: password,
	}

	token, err := auth.getToken(ctx)
	if err != nil {
		return nil, err
	}

	httpClient := &http.Client{
		Transport: auth,
		Timeout:   30 * time.Second,
	}

	cfg := wasabi.NewConfiguration()
	cfg.Servers = wasabi.ServerConfigurations{
		{
			URL:         cleanEndpoint,
			Description: "Wazuh API Server",
		},
	}
	cfg.UserAgent = "terraform-provider-wazuh"
	cfg.HTTPClient = httpClient

	return &APIClient{
		Endpoint:   cleanEndpoint,
		User:       user,
		Password:   password,
		AuthToken:  token,
		HTTPClient: *httpClient,
		API:        wasabi.NewAPIClient(cfg),
		auth:       auth,
	}, nil
}

// InvalidateToken clears the cached JWT so the next request re-authenticates.
func (c *APIClient) InvalidateToken() {
	if c.auth != nil {
		c.auth.invalidate()
	}
}

// doRawRequest sends an authenticated request for non-JSON endpoints (raw XML,
// CDB list text, octet-stream uploads) while still benefiting from ctx
// cancellation and automatic JWT refresh.
func (c *APIClient) doRawRequest(ctx context.Context, method, path string, query url.Values, contentType string, body []byte) ([]byte, int, error) {
	urlStr := c.Endpoint + path
	if len(query) > 0 {
		urlStr += "?" + query.Encode()
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, urlStr, reader)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return respBody, resp.StatusCode, nil
}

// apiError formats a clear error from a wasabi Execute() call, preserving the
// response status and raw Wazuh body when available.
func apiError(op string, httpResp *http.Response, err error) error {
	if err == nil {
		return nil
	}
	var oe *wasabi.GenericOpenAPIError
	if errors.As(err, &oe) && len(oe.Body()) > 0 {
		if httpResp != nil {
			return fmt.Errorf("%s: status %d, body: %s", op, httpResp.StatusCode, strings.TrimSpace(string(oe.Body())))
		}
		return fmt.Errorf("%s: %s: %s", op, oe.Error(), strings.TrimSpace(string(oe.Body())))
	}
	if httpResp != nil {
		return fmt.Errorf("%s: status %d: %w", op, httpResp.StatusCode, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// wazuhActionEnvelope decodes standard Wazuh API action responses from raw
// JSON. Used as a fallback when a response contains non-empty failed_items
// (workaround for wasabi#4 SimpleApiError.error map/struct mismatch).
type wazuhActionEnvelope struct {
	Data struct {
		AffectedItems []json.RawMessage `json:"affected_items"`
		TotalAffected int               `json:"total_affected_items"`
		TotalFailed   int               `json:"total_failed_items"`
		Message       string            `json:"message"`
		Error         int               `json:"error"`
	} `json:"data"`
	Message string `json:"message"`
	Error   int    `json:"error"`
}

// decodeFallbackEnvelope extracts a raw JSON envelope from a wasabi
// GenericOpenAPIError when HTTP status was 2xx (meaning Wazuh responded OK,
// e.g. with partial failed_items, and only model decoding failed).
func decodeFallbackEnvelope(httpResp *http.Response, err error) (*wazuhActionEnvelope, bool) {
	if err == nil || httpResp == nil || httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, false
	}
	var oe *wasabi.GenericOpenAPIError
	if !errors.As(err, &oe) || len(oe.Body()) == 0 {
		return nil, false
	}
	var env wazuhActionEnvelope
	if json.Unmarshal(oe.Body(), &env) != nil {
		return nil, false
	}
	return &env, true
}

// readActionEnvelope extracts the standard Wazuh envelope (message, error,
// total_affected_items, total_failed_items) from any wasabi Execute() result.
// It succeeds on 2xx responses even if wasabi model decoding failed on
// non-empty failed_items (wasabi#4).
func readActionEnvelope(op string, httpResp *http.Response, err error) (*wazuhActionEnvelope, error) {
	if err != nil {
		if env, ok := decodeFallbackEnvelope(httpResp, err); ok {
			return env, nil
		}
		return nil, apiError(op, httpResp, err)
	}
	var env wazuhActionEnvelope
	if httpResp != nil && httpResp.Body != nil {
		body, readErr := io.ReadAll(httpResp.Body)
		if readErr == nil && len(body) > 0 {
			httpResp.Body = io.NopCloser(bytes.NewReader(body))
			_ = json.Unmarshal(body, &env)
		}
	}
	if env.Message == "" && env.Data.Message != "" {
		env.Message = env.Data.Message
	}
	if env.Error == 0 && env.Data.Error != 0 {
		env.Error = env.Data.Error
	}
	return &env, nil
}

// isNotFoundResponse returns true when Wazuh indicates a queried resource does
// not exist (HTTP 404, or HTTP 200 with total_affected_items == 0 / failed_items).
func isNotFoundResponse(httpResp *http.Response, err error) bool {
	if httpResp != nil && httpResp.StatusCode == http.StatusNotFound {
		return true
	}
	if env, ok := decodeFallbackEnvelope(httpResp, err); ok {
		return env.Data.TotalAffected == 0 && len(env.Data.AffectedItems) == 0
	}
	return false
}

// isRawNotFound returns true when a raw file/configuration GET indicates that
// the target file or group does not exist on Wazuh. Wazuh may signal missing
// files via HTTP 404, HTTP 400+, or even HTTP 200 with a JSON error envelope
// (e.g. error=1, total_affected_items=0, failed_items error codes 1415/1503/1802).
func isRawNotFound(status int, body []byte) bool {
	if status == http.StatusNotFound {
		return true
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}

	// Check Wazuh error envelope (both 4xx RequestError and 200 action envelope with failed_items).
	var errResp struct {
		Title   string `json:"title"`
		Detail  string `json:"detail"`
		Message string `json:"message"`
		Error   int    `json:"error"`
		Data    struct {
			TotalAffected int `json:"total_affected_items"`
			TotalFailed   int `json:"total_failed_items"`
			FailedItems   []struct {
				Error struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			} `json:"failed_items"`
		} `json:"data"`
	}
	if json.Unmarshal(trimmed, &errResp) != nil {
		return false
	}

	isNotFoundCode := func(code int) bool {
		switch code {
		case 1006, 1405, 1415, 1500, 1503, 1710, 1800, 1802:
			return true
		}
		return false
	}

	if status >= 400 {
		if isNotFoundCode(errResp.Error) {
			return true
		}
		combined := strings.ToLower(errResp.Title + " " + errResp.Detail + " " + errResp.Message)
		return strings.Contains(combined, "does not exist") || strings.Contains(combined, "not found")
	}

	// HTTP 2xx with JSON error envelope (e.g. GET /rules|decoders|lists/files/{name}?raw=true on missing file).
	if errResp.Error != 0 && errResp.Data.TotalAffected == 0 {
		for _, fi := range errResp.Data.FailedItems {
			if isNotFoundCode(fi.Error.Code) {
				return true
			}
			msg := strings.ToLower(fi.Error.Message)
			if strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist") {
				return true
			}
		}
		if errResp.Data.TotalFailed > 0 {
			return true
		}
	}
	return false
}

// checkRawEnvelopeError returns a descriptive error if a 2xx JSON response body
// from a raw PUT/POST endpoint contains a non-zero Wazuh "error" field.
func checkRawEnvelopeError(op string, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var env struct {
		Error   int    `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(trimmed, &env) != nil {
		return nil
	}
	if env.Error != 0 {
		return fmt.Errorf("%s: Wazuh API returned error %d: %s", op, env.Error, string(trimmed))
	}
	return nil
}

// suppressTrimmedLinesDiff suppresses whitespace/indentation-only XML diffs
// (e.g. Wazuh re-indenting agent.conf on PUT /groups/{group_id}/configuration).
func suppressTrimmedLinesDiff(_, oldVal, newVal string, _ *schema.ResourceData) bool {
	normalize := func(s string) string {
		lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
		out := make([]string, 0, len(lines))
		for _, l := range lines {
			if t := strings.TrimSpace(l); t != "" {
				out = append(out, t)
			}
		}
		return strings.Join(out, "\n")
	}
	return normalize(oldVal) == normalize(newVal)
}

// suppressEquivalentJSON is a schema.SchemaDiffSuppressFunc that treats two
// JSON strings as equal when they unmarshal to semantically identical values,
// ignoring key ordering and formatting whitespace.
func suppressEquivalentJSON(_, oldVal, newVal string, _ *schema.ResourceData) bool {
	if strings.TrimSpace(oldVal) == strings.TrimSpace(newVal) {
		return true
	}
	var o, n interface{}
	if err := json.Unmarshal([]byte(oldVal), &o); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(newVal), &n); err != nil {
		return false
	}
	return reflect.DeepEqual(o, n)
}

func expandInt32Slice(raw []interface{}) []int32 {
	out := make([]int32, 0, len(raw))
	for _, v := range raw {
		if n, ok := v.(int); ok {
			out = append(out, int32(n))
		}
	}
	return out
}

func expandIntListAsStrings(raw []interface{}) []string {
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if n, ok := v.(int); ok {
			out = append(out, fmt.Sprintf("%d", n))
		}
	}
	return out
}

func int32SliceToInterfaces(in []int32) []interface{} {
	out := make([]interface{}, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}

func extractAdditionalIntSlice(m map[string]interface{}, key string) []int {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]int, 0, len(items))
	for _, item := range items {
		switch v := item.(type) {
		case float64:
			out = append(out, int(v))
		case int:
			out = append(out, v)
		case int32:
			out = append(out, int(v))
		case int64:
			out = append(out, int(v))
		case json.Number:
			if n, err := v.Int64(); err == nil {
				out = append(out, int(n))
			}
		}
	}
	return out
}

func extractAdditionalStringSlice(m map[string]interface{}, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func intSliceToInterfaces(in []int) []interface{} {
	out := make([]interface{}, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}
