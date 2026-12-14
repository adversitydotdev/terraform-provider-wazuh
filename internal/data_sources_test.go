package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestDataSources(t *testing.T) {
	client := newMockAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
		case "/":
			_, _ = w.Write([]byte(`{"data":{"api_version":"4.14.1","hostname":"wazuh-mgr","title":"Wazuh API REST"},"error":0}`))
		case "/manager/info":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"version":"v4.14.1","type":"manager","path":"/var/ossec","max_agents":"unlimited","openssl_support":"yes","tz_name":"UTC","tz_offset":"+0000","uuid":"uuid-123"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/manager/configuration/validation":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"master-node","status":"OK"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/cluster/nodes":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"master-node","type":"master","version":"4.14.1","ip":"10.0.0.1"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"001","name":"web-01","ip":"10.0.1.10","registerIP":"10.0.1.10","status":"active","manager":"wazuh-mgr","version":"Wazuh v4.14.1","node_name":"master-node","group":["default","web"],"os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04"}}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/agents/001/key":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"001","key":"c2VjcmV0LWtleQ=="}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/groups":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"web","count":3,"configSum":"abc","mergedSum":"def"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/security/users":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":1,"username":"wazuh-wui","allow_run_as":true,"roles":[1,2]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/security/roles":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":1,"name":"administrator","policies":[1],"rules":[2],"users":[1]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/security/policies":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":1,"name":"admin_all","policy":{"actions":["*:*:*"],"resources":["*:*:*"],"effect":"allow"},"roles":[1]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/security/rules":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":2,"name":"admin_rule","rule":{"MATCH":{"definition":"admin"}},"roles":[1]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/rules":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":5710,"filename":"0095-sshd_rules.xml","relative_dirname":"ruleset/rules","description":"sshd attempt","level":5,"status":"enabled","groups":["syslog","sshd"]}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/decoders":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"sshd","filename":"0310-ssh_decoders.xml","relative_dirname":"ruleset/decoders","status":"enabled","position":0}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		case "/lists/files":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"filename":"audit-keys","relative_dirname":"etc/lists"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	})

	ctx := context.Background()

	runDS := func(t *testing.T, ds *schema.Resource, raw map[string]interface{}) *schema.ResourceData {
		t.Helper()
		d := schema.TestResourceDataRaw(t, ds.Schema, raw)
		if diags := ds.ReadContext(ctx, d, client); diags.HasError() {
			t.Fatalf("ReadContext failed: %+v", diags)
		}
		if d.Id() == "" {
			t.Fatalf("expected non-empty ID")
		}
		return d
	}

	t.Run("wazuh_agents", func(t *testing.T) {
		d := runDS(t, dataSourceAgents(), map[string]interface{}{"group": "web"})
		if got := d.Get("total_affected").(int); got != 1 {
			t.Fatalf("total_affected = %d, want 1", got)
		}
		if got := d.Get("agents.0.name").(string); got != "web-01" {
			t.Fatalf("agents.0.name = %q, want web-01", got)
		}
		if got := d.Get("agents.0.os_platform").(string); got != "ubuntu" {
			t.Fatalf("agents.0.os_platform = %q, want ubuntu", got)
		}
	})

	t.Run("wazuh_agent", func(t *testing.T) {
		d := runDS(t, dataSourceAgent(), map[string]interface{}{"name": "web-01"})
		if got := d.Get("agent_id").(string); got != "001" {
			t.Fatalf("agent_id = %q, want 001", got)
		}
		if got := d.Get("status").(string); got != "active" {
			t.Fatalf("status = %q, want active", got)
		}
	})

	t.Run("wazuh_agent_key", func(t *testing.T) {
		d := runDS(t, dataSourceAgentKey(), map[string]interface{}{"agent_id": "001"})
		if got := d.Get("key").(string); got != "c2VjcmV0LWtleQ==" {
			t.Fatalf("key = %q, want c2VjcmV0LWtleQ==", got)
		}
	})

	t.Run("wazuh_groups", func(t *testing.T) {
		d := runDS(t, dataSourceGroups(), map[string]interface{}{})
		if got := d.Get("groups.0.name").(string); got != "web" {
			t.Fatalf("groups.0.name = %q, want web", got)
		}
		if got := d.Get("groups.0.count").(int); got != 3 {
			t.Fatalf("groups.0.count = %d, want 3", got)
		}
	})

	t.Run("wazuh_users", func(t *testing.T) {
		d := runDS(t, dataSourceUsers(), map[string]interface{}{"username": "wazuh-wui"})
		if got := d.Get("users.0.allow_run_as").(bool); !got {
			t.Fatalf("users.0.allow_run_as = false, want true")
		}
		if got := d.Get("users.0.roles.#").(int); got != 2 {
			t.Fatalf("users.0.roles.# = %d, want 2", got)
		}
	})

	t.Run("wazuh_roles", func(t *testing.T) {
		d := runDS(t, dataSourceRoles(), map[string]interface{}{"name": "administrator"})
		if got := d.Get("roles.0.policies.0").(int); got != 1 {
			t.Fatalf("roles.0.policies.0 = %d, want 1", got)
		}
		if got := d.Get("roles.0.rules.0").(int); got != 2 {
			t.Fatalf("roles.0.rules.0 = %d, want 2", got)
		}
	})

	t.Run("wazuh_policies", func(t *testing.T) {
		d := runDS(t, dataSourcePolicies(), map[string]interface{}{"name": "admin_all"})
		var parsed map[string]any
		if err := json.Unmarshal([]byte(d.Get("policies.0.policy").(string)), &parsed); err != nil {
			t.Fatalf("invalid policy JSON: %v", err)
		}
		if got := d.Get("policies.0.roles.0").(int); got != 1 {
			t.Fatalf("policies.0.roles.0 = %d, want 1", got)
		}
	})

	t.Run("wazuh_security_rules", func(t *testing.T) {
		d := runDS(t, dataSourceSecurityRules(), map[string]interface{}{"name": "admin_rule"})
		if got := d.Get("security_rules.0.id").(int); got != 2 {
			t.Fatalf("security_rules.0.id = %d, want 2", got)
		}
	})

	t.Run("wazuh_manager_info", func(t *testing.T) {
		d := runDS(t, dataSourceManagerInfo(), map[string]interface{}{})
		if got := d.Get("api_version").(string); got != "4.14.1" {
			t.Fatalf("api_version = %q, want 4.14.1", got)
		}
		if got := d.Get("version").(string); got != "v4.14.1" {
			t.Fatalf("version = %q, want v4.14.1", got)
		}
		if got := d.Get("uuid").(string); got != "uuid-123" {
			t.Fatalf("uuid = %q, want uuid-123", got)
		}
	})

	t.Run("wazuh_cluster_nodes", func(t *testing.T) {
		d := runDS(t, dataSourceClusterNodes(), map[string]interface{}{})
		if got := d.Get("nodes.0.name").(string); got != "master-node" {
			t.Fatalf("nodes.0.name = %q, want master-node", got)
		}
	})

	t.Run("wazuh_config_validation", func(t *testing.T) {
		d := runDS(t, dataSourceConfigValidation(), map[string]interface{}{})
		if got := d.Get("status").(string); got != "OK" {
			t.Fatalf("status = %q, want OK", got)
		}
		if got := d.Get("items.0.name").(string); got != "master-node" {
			t.Fatalf("items.0.name = %q, want master-node", got)
		}
	})

	t.Run("wazuh_rules", func(t *testing.T) {
		d := runDS(t, dataSourceRules(), map[string]interface{}{"rule_ids": []interface{}{5710}})
		if got := d.Get("rules.0.id").(int); got != 5710 {
			t.Fatalf("rules.0.id = %d, want 5710", got)
		}
	})

	t.Run("wazuh_decoders", func(t *testing.T) {
		d := runDS(t, dataSourceDecoders(), map[string]interface{}{"decoder_names": []interface{}{"sshd"}})
		if got := d.Get("decoders.0.name").(string); got != "sshd" {
			t.Fatalf("decoders.0.name = %q, want sshd", got)
		}
	})

	t.Run("wazuh_cdb_lists", func(t *testing.T) {
		d := runDS(t, dataSourceCDBLists(), map[string]interface{}{})
		if got := d.Get("lists.0.filename").(string); got != "audit-keys" {
			t.Fatalf("lists.0.filename = %q, want audit-keys", got)
		}
	})
}
