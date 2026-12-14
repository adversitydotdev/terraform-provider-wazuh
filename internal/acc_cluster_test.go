package internal

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestAccWazuhCluster_DataSourceAndNodeResources(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}
	testAccPreCheck(t)

	nodeName, ok := testAccClusterNode(t)
	if !ok {
		t.Skip("Wazuh cluster mode is disabled; skipping cluster acceptance tests")
	}
	origXML := testAccReadRawEndpoint(t, "/cluster/"+nodeName+"/configuration")
	agentID := testAccLiveAgentID()
	testAccWaitForAgentActive(t, agentID, 90*time.Second)

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				// Exercises wazuh_cluster_nodes data source, wazuh_node_configuration,
				// wazuh_node_analysisd_reload, and wazuh_agent_node_restart.
				Config: testAccClusterConfigHCL(nodeName, origXML),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.wazuh_cluster_nodes.all", "nodes.0.name", nodeName),
					resource.TestCheckResourceAttr("data.wazuh_cluster_nodes.all", "nodes.0.type", "master"),
					resource.TestCheckResourceAttr("wazuh_node_configuration.this", "node_id", nodeName),
					resource.TestCheckResourceAttr("wazuh_node_analysisd_reload.this", "total_affected", "1"),
					resource.TestCheckResourceAttr("wazuh_node_analysisd_reload.this", "total_failed", "0"),
					resource.TestCheckResourceAttrSet("wazuh_agent_node_restart.this", "message"),
				),
			},
			{
				// In-place update on wazuh_node_configuration.
				Config: testAccClusterConfigHCL(nodeName, origXML+"\n<!-- tfacc-node-config-update -->\n"),
				Check:  resource.TestCheckResourceAttr("wazuh_node_configuration.this", "node_id", nodeName),
			},
			{
				ResourceName:      "wazuh_node_configuration.this",
				ImportState:       true,
				ImportStateIdFunc: func(_ *terraform.State) (string, error) { return nodeName, nil },
				ImportStateVerify: true,
			},
			{
				// Restore original node XML cleanly.
				Config: testAccClusterConfigHCL(nodeName, origXML),
				Check:  resource.TestCheckResourceAttr("wazuh_node_configuration.this", "node_id", nodeName),
			},
		},
	})

	testAccWaitForAgentActive(t, agentID, 90*time.Second)
}

func testAccClusterConfigHCL(nodeName, xml string) string {
	safe := strings.TrimSuffix(xml, "\n")
	return testAccProviderConfig() + fmt.Sprintf(`
data "wazuh_cluster_nodes" "all" {}

resource "wazuh_node_configuration" "this" {
  node_id           = %q
  configuration_xml = <<TFACC_NODE_OSSEC_EOF
%s
TFACC_NODE_OSSEC_EOF
}

resource "wazuh_node_analysisd_reload" "this" {
  nodes_list = [%q]
  depends_on = [wazuh_node_configuration.this]
}

resource "wazuh_agent_node_restart" "this" {
  node_id    = %q
  depends_on = [wazuh_node_analysisd_reload.this]
}
`, nodeName, safe, nodeName, nodeName)
}

// TestAccZZZWazuhNodeRestart exercises PUT /cluster/restart on the cluster node
// and waits for the API to become healthy again.
func TestAccZZZWazuhNodeRestart(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}
	testAccPreCheck(t)

	nodeName, ok := testAccClusterNode(t)
	if !ok {
		t.Skip("Wazuh cluster mode is disabled; skipping node restart acceptance test")
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_node_restart" "this" {
  nodes_list = [%q]
}
`, nodeName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_node_restart.this", "total_affected", "1"),
					resource.TestCheckResourceAttrSet("wazuh_node_restart.this", "message"),
					func(_ *terraform.State) error {
						// Wait for Wazuh daemons to finish restarting before post-apply refresh/destroy.
						testAccWaitForAPI(t, 90*time.Second)
						return nil
					},
				),
			},
		},
	})
	testAccWaitForAPI(t, 90*time.Second)
}
