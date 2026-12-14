package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestResourceUserAllowRunAsLifecycle(t *testing.T) {
	var mu sync.Mutex
	allowRunAs := false
	deleted := false

	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
		case r.URL.Path == "/security/users" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":101,"username":"tfuser","allow_run_as":false,"roles":[]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case r.URL.Path == "/security/users/101/run_as" && r.Method == http.MethodPut:
			mu.Lock()
			allowRunAs = r.URL.Query().Get("allow_run_as") == "true"
			mu.Unlock()
			_, _ = w.Write([]byte(`{"message":"ok","error":0}`))
		case r.URL.Path == "/security/users" && r.Method == http.MethodGet:
			mu.Lock()
			runAs := allowRunAs
			isDel := deleted
			mu.Unlock()
			if isDel {
				_, _ = w.Write([]byte(`{"data":{"affected_items":[],"total_affected_items":0,"total_failed_items":0,"failed_items":[]},"error":0}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"affected_items": []map[string]any{
						{"id": 101, "username": "tfuser", "allow_run_as": runAs, "roles": []int{}},
					},
					"total_affected_items": 1,
					"total_failed_items":   0,
					"failed_items":         []any{},
				},
				"error": 0,
			})
		case r.URL.Path == "/security/users" && r.Method == http.MethodDelete:
			mu.Lock()
			deleted = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"data":{"affected_items":[101],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	})

	ctx := context.Background()
	res := resourceUser()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"username":     "tfuser",
		"password":     "SecretPass123!",
		"allow_run_as": true,
	})

	if diags := res.CreateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("CreateContext failed: %+v", diags)
	}
	if d.Id() != "101" {
		t.Fatalf("ID = %q, want 101", d.Id())
	}
	if !d.Get("allow_run_as").(bool) {
		t.Fatalf("allow_run_as = false, want true")
	}

	if diags := res.DeleteContext(ctx, d, client); diags.HasError() {
		t.Fatalf("DeleteContext failed: %+v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("expected empty ID after delete, got %q", d.Id())
	}
}

func TestResourceAgentPopulatesKeyOnRead(t *testing.T) {
	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
		case "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"007","name":"imported-host","ip":"10.0.0.7","registerIP":"10.0.0.7","status":"active","manager":"mgr","version":"Wazuh v4.14.1","node_name":"node01"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/agents/007/key":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"007","key":"aW1wb3J0ZWQta2V5"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	})

	res := resourceAgent()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	d.SetId("007")

	if diags := res.ReadContext(context.Background(), d, client); diags.HasError() {
		t.Fatalf("ReadContext failed: %+v", diags)
	}
	if got := d.Get("key").(string); got != "aW1wb3J0ZWQta2V5" {
		t.Fatalf("key = %q, want aW1wb3J0ZWQta2V5", got)
	}
	if got := d.Get("name").(string); got != "imported-host" {
		t.Fatalf("name = %q, want imported-host", got)
	}
}

func TestBindingDriftDetection(t *testing.T) {
	ctx := context.Background()

	t.Run("wazuh_agent_group detects out-of-band removal", func(t *testing.T) {
		groups := []string{"default", "web"}
		client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/security/user/authenticate" {
				_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"affected_items":       []map[string]any{{"id": "001", "group": groups}},
					"total_affected_items": 1,
					"total_failed_items":   0,
					"failed_items":         []any{},
				},
				"error": 0,
			})
		})

		res := resourceAgentGroup()
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"agent_id": "001",
			"group_id": "web",
		})
		d.SetId("001-web")

		if diags := res.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("ReadContext failed: %+v", diags)
		}
		if d.Id() != "001-web" {
			t.Fatalf("expected ID kept while member, got %q", d.Id())
		}

		// Simulate external removal of "web" group from agent 001.
		groups = []string{"default"}
		if diags := res.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("ReadContext after removal failed: %+v", diags)
		}
		if d.Id() != "" {
			t.Fatalf("expected empty ID on drift, got %q", d.Id())
		}
	})

	t.Run("wazuh_role_user detects partial and full drift", func(t *testing.T) {
		roles := []int{10, 20}
		client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/security/user/authenticate" {
				_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"affected_items":       []map[string]any{{"id": 5, "username": "u", "roles": roles}},
					"total_affected_items": 1,
					"total_failed_items":   0,
					"failed_items":         []any{},
				},
				"error": 0,
			})
		})

		res := resourceRoleUser()
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"user_id":  "5",
			"role_ids": []interface{}{"10", "20"},
		})
		d.SetId("5|10,20")

		// Remove role 20 externally -> state should shrink to ["10"].
		roles = []int{10}
		if diags := res.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("ReadContext partial drift failed: %+v", diags)
		}
		if got := d.Get("role_ids.#").(int); got != 1 {
			t.Fatalf("role_ids.# = %d, want 1", got)
		}

		// Remove all managed roles -> resource ID cleared.
		roles = []int{}
		if diags := res.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("ReadContext full drift failed: %+v", diags)
		}
		if d.Id() != "" {
			t.Fatalf("expected empty ID on full drift, got %q", d.Id())
		}
	})

	t.Run("wazuh_policy_role and wazuh_security_rule_role detect drift", func(t *testing.T) {
		policies := []int{100}
		rules := []int{200}
		client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/security/user/authenticate" {
				_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"affected_items":       []map[string]any{{"id": 7, "name": "r", "policies": policies, "rules": rules}},
					"total_affected_items": 1,
					"total_failed_items":   0,
					"failed_items":         []any{},
				},
				"error": 0,
			})
		})

		pr := resourcePolicyRole()
		dp := schema.TestResourceDataRaw(t, pr.Schema, map[string]interface{}{
			"role_id":    "7",
			"policy_ids": []interface{}{100},
		})
		dp.SetId("7:100")

		policies = []int{}
		if diags := pr.ReadContext(ctx, dp, client); diags.HasError() {
			t.Fatalf("policy_role ReadContext failed: %+v", diags)
		}
		if dp.Id() != "" {
			t.Fatalf("expected empty policy_role ID on drift, got %q", dp.Id())
		}

		srr := resourceSecurityRuleRole()
		dr := schema.TestResourceDataRaw(t, srr.Schema, map[string]interface{}{
			"role_id":  "7",
			"rule_ids": []interface{}{200},
		})
		dr.SetId("7:200")

		rules = []int{}
		if diags := srr.ReadContext(ctx, dr, client); diags.HasError() {
			t.Fatalf("security_rule_role ReadContext failed: %+v", diags)
		}
		if dr.Id() != "" {
			t.Fatalf("expected empty security_rule_role ID on drift, got %q", dr.Id())
		}
	})
}

func TestResourceSecurityConfigRevokesAndReauths(t *testing.T) {
	var mu sync.Mutex
	authCount := 0
	currentToken := ""

	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/security/user/authenticate" {
			mu.Lock()
			authCount++
			currentToken = "tok-" + string(rune('0'+authCount))
			tok := currentToken
			mu.Unlock()
			_, _ = w.Write([]byte(`{"data":{"token":"` + tok + `"},"error":0}`))
			return
		}
		mu.Lock()
		want := "Bearer " + currentToken
		mu.Unlock()
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/security/config" && r.Method == http.MethodPut {
			mu.Lock()
			currentToken = "revoked"
			mu.Unlock()
			_, _ = w.Write([]byte(`{"message":"Configuration was successfully updated","error":0}`))
			return
		}
		if r.URL.Path == "/security/config" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"data":{"auth_token_exp_timeout":1800,"rbac_mode":"white"},"error":0}`))
			return
		}
		http.NotFound(w, r)
	})

	ctx := context.Background()
	res := resourceSecurityConfig()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"auth_token_exp_timeout": 1800,
		"rbac_mode":              "white",
	})

	if diags := res.CreateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("CreateContext failed: %+v", diags)
	}
	// Follow-up Read must succeed via fresh JWT after PUT revoked prior token.
	if diags := res.ReadContext(ctx, d, client); diags.HasError() {
		t.Fatalf("ReadContext after token revocation failed: %+v", diags)
	}
	if got := d.Get("auth_token_exp_timeout").(int); got != 1800 {
		t.Fatalf("auth_token_exp_timeout = %d, want 1800", got)
	}
}
