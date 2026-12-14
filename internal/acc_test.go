package internal

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

var accNameCounter uint64

var testAccProviderFactories = map[string]func() (*schema.Provider, error){
	"wazuh": func() (*schema.Provider, error) {
		return Provider(), nil
	},
}

func testAccUniqueSuffix() string {
	n := atomic.AddUint64(&accNameCounter, 1)
	return fmt.Sprintf("%d_%d", time.Now().Unix()%100000, n)
}

func testAccPreCheck(t *testing.T) {
	t.Helper()
	for _, env := range []string{"WAZUH_ENDPOINT", "WAZUH_USER", "WAZUH_PASSWORD"} {
		if strings.TrimSpace(os.Getenv(env)) == "" {
			t.Fatalf("%s must be set for acceptance tests (TF_ACC=1)", env)
		}
	}
}

func testAccProviderConfig() string {
	// Provider reads WAZUH_ENDPOINT, WAZUH_USER, WAZUH_PASSWORD, WAZUH_SKIP_SSL_VERIFY from env.
	return `
provider "wazuh" {}
`
}

func testAccClient(t *testing.T) *APIClient {
	t.Helper()
	endpoint := os.Getenv("WAZUH_ENDPOINT")
	user := os.Getenv("WAZUH_USER")
	password := os.Getenv("WAZUH_PASSWORD")
	skipSSL := strings.EqualFold(os.Getenv("WAZUH_SKIP_SSL_VERIFY"), "true") || os.Getenv("WAZUH_SKIP_SSL_VERIFY") == "1"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := NewAPIClient(ctx, endpoint, user, password, skipSSL)
	if err != nil {
		t.Fatalf("failed to create live Wazuh API client: %v", err)
	}
	return client
}

// testAccWaitForAPI waits until the Wazuh API finishes an asynchronous restart
// and responds cleanly to two consecutive authenticated status checks.
func testAccWaitForAPI(t *testing.T, timeout time.Duration) {
	t.Helper()
	// PUT /manager/restart and PUT /cluster/restart are asynchronous; give
	// wazuh-apid a moment to begin shutting down before polling for recovery.
	time.Sleep(10 * time.Second)

	deadline := time.Now().Add(timeout)
	var lastErr error
	consecutiveOK := 0
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		client, err := NewAPIClient(
			ctx,
			os.Getenv("WAZUH_ENDPOINT"),
			os.Getenv("WAZUH_USER"),
			os.Getenv("WAZUH_PASSWORD"),
			strings.EqualFold(os.Getenv("WAZUH_SKIP_SSL_VERIFY"), "true") || os.Getenv("WAZUH_SKIP_SSL_VERIFY") == "1",
		)
		if err == nil {
			_, _, err = client.API.ManagerAPI.ApiControllersManagerControllerGetStatus(ctx).Execute()
		}
		cancel()
		if err == nil {
			consecutiveOK++
			if consecutiveOK >= 2 {
				return
			}
			time.Sleep(2 * time.Second)
			continue
		}
		consecutiveOK = 0
		lastErr = err
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("Wazuh API did not become healthy within %s: last error: %v", timeout, lastErr)
}

// testAccWaitForAgentActive polls GET /agents until the given agent ID is "active".
func testAccWaitForAgentActive(t *testing.T, agentID string, timeout time.Duration) {
	t.Helper()
	client := testAccClient(t)
	deadline := time.Now().Add(timeout)
	lastStatus := "unknown"
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		res, _, err := client.API.AgentsAPI.
			ApiControllersAgentControllerGetAgents(ctx).
			AgentsList([]string{agentID}).
			Execute()
		cancel()
		if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
			if st := res.Data.GetAffectedItems()[0].Status; st != nil {
				lastStatus = string(*st)
				if lastStatus == "active" {
					return
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("agent %s did not become active within %s (last status: %s)", agentID, timeout, lastStatus)
}

// testAccLiveAgentID returns the connected agent ID to target for live agent operations (default "001").
func testAccLiveAgentID() string {
	if v := strings.TrimSpace(os.Getenv("WAZUH_TEST_AGENT_ID")); v != "" {
		return v
	}
	return "001"
}

// testAccClusterNode returns the live master node name if cluster mode is enabled.
// If WAZUH_TEST_CLUSTER=1 is set, fails the test if cluster mode is unavailable.
func testAccClusterNode(t *testing.T) (string, bool) {
	t.Helper()
	requireCluster := os.Getenv("WAZUH_TEST_CLUSTER") == "1" || strings.EqualFold(os.Getenv("WAZUH_TEST_CLUSTER"), "true")

	client := testAccClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, _, err := client.API.ClusterAPI.ApiControllersClusterControllerGetClusterNodes(ctx).Execute()
	if err != nil || res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		if requireCluster {
			t.Fatalf("WAZUH_TEST_CLUSTER is set but GET /cluster/nodes failed: %v", err)
		}
		return "", false
	}
	nodeName := res.Data.GetAffectedItems()[0].GetName()
	if nodeName == "" {
		if requireCluster {
			t.Fatalf("WAZUH_TEST_CLUSTER is set but cluster node name was empty")
		}
		return "", false
	}
	return nodeName, true
}

// testAccReadRawEndpoint fetches a raw endpoint directly (e.g. live ossec.conf) for safe update/restore tests.
func testAccReadRawEndpoint(t *testing.T, path string) string {
	t.Helper()
	client := testAccClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	body, status, err := client.doRawRequest(ctx, http.MethodGet, path, map[string][]string{"raw": {"true"}}, "", nil)
	if err != nil {
		t.Fatalf("failed to GET %s: %v", path, err)
	}
	if status < 200 || status >= 300 {
		t.Fatalf("GET %s returned status %d: %s", path, status, string(body))
	}
	return string(body)
}
