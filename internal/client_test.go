package internal

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type handlerRoundTripper struct {
	h http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newMockAPIClient(t *testing.T, h http.HandlerFunc) *APIClient {
	t.Helper()
	client, err := newAPIClientWithTransport(
		context.Background(),
		"https://wazuh.mock:55000",
		"wazuh-wui",
		"secret",
		handlerRoundTripper{h: h},
	)
	if err != nil {
		t.Fatalf("newMockAPIClient: %v", err)
	}
	return client
}

func TestAPIClientAutoRefreshOn401(t *testing.T) {
	var authCalls atomic.Int32
	var apiCalls atomic.Int32
	var mu sync.Mutex
	validToken := "token-1"

	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/security/user/authenticate" {
			u, p, ok := r.BasicAuth()
			if !ok || u != "wazuh-wui" || p != "secret" {
				http.Error(w, "bad creds", http.StatusUnauthorized)
				return
			}
			n := authCalls.Add(1)
			tok := "token-1"
			if n > 1 {
				tok = "token-2"
			}
			mu.Lock()
			validToken = tok
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data":  map[string]any{"token": tok},
				"error": 0,
			})
			return
		}

		if r.URL.Path == "/" {
			apiCalls.Add(1)
			mu.Lock()
			want := "Bearer " + validToken
			mu.Unlock()
			if r.Header.Get("Authorization") != want {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"title":"Unauthorized","detail":"Token expired"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"api_version": "4.14.1",
					"hostname":    "wazuh.manager",
				},
				"error": 0,
			})
			return
		}

		if r.URL.Path == "/rules/files/local_rules.xml" && r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			want := "Bearer " + validToken
			mu.Unlock()
			if r.Header.Get("Authorization") != want {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if string(body) != "<group/>" {
				t.Errorf("replayed body mismatch: got %q", string(body))
			}
			_, _ = w.Write([]byte(`{"message":"ok","error":0}`))
			return
		}

		http.NotFound(w, r)
	})

	if authCalls.Load() != 1 {
		t.Fatalf("expected 1 initial auth call, got %d", authCalls.Load())
	}

	// Simulate token expiration / revocation on the server side.
	mu.Lock()
	validToken = "token-2"
	mu.Unlock()

	ctx := context.Background()
	res, httpResp, err := client.API.APIInfoAPI.ApiControllersDefaultControllerDefaultInfo(ctx).Execute()
	if err != nil {
		t.Fatalf("DefaultInfo after 401 refresh failed: %v (resp=%v)", err, httpResp)
	}
	if got := res.Data.GetApiVersion(); got != "4.14.1" {
		t.Fatalf("api_version = %q, want 4.14.1", got)
	}
	if authCalls.Load() != 2 {
		t.Fatalf("expected 2 total auth calls after refresh, got %d", authCalls.Load())
	}
	if apiCalls.Load() != 2 {
		t.Fatalf("expected 2 API attempts (401 + retry), got %d", apiCalls.Load())
	}

	// Verify raw PUT request replays body cleanly after token invalidation.
	client.InvalidateToken()
	_, status, err := client.doRawRequest(ctx, http.MethodPut, "/rules/files/local_rules.xml", nil, "application/octet-stream", []byte("<group/>"))
	if err != nil || status != http.StatusOK {
		t.Fatalf("doRawRequest failed: status=%d err=%v", status, err)
	}
}

func TestIsNotFoundResponseHandlesSimpleApiErrorFallback(t *testing.T) {
	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
			return
		}
		// Wazuh returns HTTP 200 with failed_items containing numeric error.code.
		_, _ = w.Write([]byte(`{
			"data": {
				"affected_items": [],
				"total_affected_items": 0,
				"total_failed_items": 1,
				"failed_items": [{
					"error": {"code": 1701, "message": "Agent does not exist"},
					"id": ["999"]
				}]
			},
			"message": "No agent keys were obtained",
			"error": 1
		}`))
	})

	_, httpResp, err := client.API.AgentsAPI.ApiControllersAgentControllerGetAgentKey(context.Background(), "999").Execute()
	if err == nil {
		t.Fatalf("expected error from SimpleApiError mismatch, got nil")
	}
	if !isNotFoundResponse(httpResp, err) {
		t.Fatalf("expected isNotFoundResponse=true for failed_items with total_affected_items=0; err=%v", err)
	}
}

func TestAPIClientRetriesOn429(t *testing.T) {
	var attempts atomic.Int32
	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
			return
		}
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"title":"Too Many Requests","error":6001}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"title":"Wazuh API REST","api_version":"4.14.1"},"error":0}`))
	})
	client.auth.retryBaseDelay = 1 * time.Millisecond

	res, _, err := client.API.APIInfoAPI.ApiControllersDefaultControllerDefaultInfo(context.Background()).Execute()
	if err != nil {
		t.Fatalf("expected request to succeed after 429 retries, got: %v", err)
	}
	if got := res.Data.GetApiVersion(); got != "4.14.1" {
		t.Fatalf("api_version = %q, want 4.14.1", got)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (two 429s + success), got %d", attempts.Load())
	}
}

func TestIsRawNotFoundAndDiffSuppressors(t *testing.T) {
	notFound200 := []byte(`{"data":{"affected_items":[],"total_affected_items":0,"total_failed_items":1,"failed_items":[{"error":{"code":1415,"message":"Rules file not found: x.xml"},"id":["x.xml"]}]},"message":"No rule was returned","error":1}`)
	if !isRawNotFound(http.StatusOK, notFound200) {
		t.Fatalf("expected HTTP 200 Wazuh code 1415 envelope to be detected as not found")
	}
	if isRawNotFound(http.StatusOK, []byte(`<group name="local,"></group>`)) {
		t.Fatalf("expected valid XML not to be treated as not found")
	}
	if err := checkRawEnvelopeError("upload", notFound200); err == nil {
		t.Fatalf("expected checkRawEnvelopeError to report error for error=1 envelope")
	}
	if err := checkRawEnvelopeError("upload", []byte(`{"error":0,"message":"ok"}`)); err != nil {
		t.Fatalf("unexpected error for error=0 envelope: %v", err)
	}
	if !suppressEquivalentJSON("", `{"b":2,"a":[1,2]}`, "{\n  \"a\": [1, 2],\n  \"b\": 2\n}", nil) {
		t.Fatalf("expected semantically equal JSON to suppress diff")
	}
	if !suppressTrimmedLinesDiff("", "<agent_config>\n    <localfile/>\n  </agent_config>", "<agent_config>\n  <localfile/>\n</agent_config>\n", nil) {
		t.Fatalf("expected indentation-only XML difference to suppress diff")
	}
	if !isDaemonRestarting500(http.StatusInternalServerError, []byte(`{"error":1017,"detail":"Some Wazuh daemons are not ready yet"}`)) {
		t.Fatalf("expected HTTP 500 error 1017 to be treated as transient daemon restart")
	}
	if isDaemonRestarting500(http.StatusInternalServerError, []byte(`{"error":9999,"detail":"fatal error"}`)) {
		t.Fatalf("expected non-1017 HTTP 500 not to be treated as transient daemon restart")
	}
}
