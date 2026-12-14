package internal

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
)

// TestAccWazuhDataSources_AllStandalone creates known fixtures in Wazuh and
// cross-checks all 13 standalone data sources (wazuh_cluster_nodes is tested in
// TestAccWazuhCluster_DataSourceAndNodeResources) against live API responses.
func TestAccWazuhDataSources_AllStandalone(t *testing.T) {
	suffix := testAccUniqueSuffix()
	username := fmt.Sprintf("tfacc_dsu_%s", suffix)
	roleName := fmt.Sprintf("tfacc_dsr_%s", suffix)
	policyName := fmt.Sprintf("tfacc_dsp_%s", suffix)
	secRuleName := fmt.Sprintf("tfacc_dssr_%s", suffix)
	groupID := fmt.Sprintf("tfacc_dsg_%s", suffix)
	agentName := fmt.Sprintf("tfacc_dsa_%s", suffix)
	cdbName := fmt.Sprintf("tfacc_dscdb_%s", suffix)

	cfg := testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_user" "fixture" {
  username     = %q
  password     = "TfAccDs1!a"
  allow_run_as = true
}

resource "wazuh_role" "fixture" {
  name = %q
}

resource "wazuh_policy" "fixture" {
  name = %q
  policy = jsonencode({
    actions   = ["agent:read"]
    resources = ["agent:id:*"]
    effect    = "allow"
  })
}

resource "wazuh_security_rule" "fixture" {
  name = %q
  rule = jsonencode({
    MATCH = { definition = "tfacc_ds" }
  })
}

resource "wazuh_group" "fixture" {
  group_id = %q
}

resource "wazuh_agent" "fixture" {
  name             = %q
  ip               = "127.0.0.77"
  purge_on_destroy = true
}

resource "wazuh_cdb_list" "fixture" {
  filename  = %q
  overwrite = true
  content   = "192.0.2.99:ds_fixture\n"
}

data "wazuh_manager_info" "this" {}

data "wazuh_config_validation" "this" {}

data "wazuh_agents" "filtered" {
  search     = wazuh_agent.fixture.name
  depends_on = [wazuh_agent.fixture]
}

data "wazuh_agent" "fixture" {
  agent_id   = wazuh_agent.fixture.agent_id
  depends_on = [wazuh_agent.fixture]
}

data "wazuh_agent_key" "fixture" {
  agent_id   = wazuh_agent.fixture.agent_id
  depends_on = [wazuh_agent.fixture]
}

data "wazuh_groups" "filtered" {
  search     = wazuh_group.fixture.group_id
  depends_on = [wazuh_group.fixture]
}

data "wazuh_users" "filtered" {
  username   = wazuh_user.fixture.username
  depends_on = [wazuh_user.fixture]
}

data "wazuh_roles" "filtered" {
  name       = wazuh_role.fixture.name
  depends_on = [wazuh_role.fixture]
}

data "wazuh_policies" "filtered" {
  search     = wazuh_policy.fixture.name
  depends_on = [wazuh_policy.fixture]
}

data "wazuh_security_rules" "filtered" {
  search     = wazuh_security_rule.fixture.name
  depends_on = [wazuh_security_rule.fixture]
}

data "wazuh_rules" "sshd" {
  rule_ids = [5710]
}

data "wazuh_decoders" "sshd" {
  decoder_names = ["sshd"]
}

data "wazuh_cdb_lists" "filtered" {
  search     = wazuh_cdb_list.fixture.filename
  depends_on = [wazuh_cdb_list.fixture]
}
`, username, roleName, policyName, secRuleName, groupID, agentName, cdbName)

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					// 1. wazuh_manager_info
					resource.TestCheckResourceAttrSet("data.wazuh_manager_info.this", "api_version"),
					resource.TestCheckResourceAttrSet("data.wazuh_manager_info.this", "hostname"),
					// 2. wazuh_config_validation
					resource.TestCheckResourceAttr("data.wazuh_config_validation.this", "status", "OK"),
					// 3. wazuh_agents
					resource.TestCheckResourceAttr("data.wazuh_agents.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttrPair("data.wazuh_agents.filtered", "agents.0.id", "wazuh_agent.fixture", "agent_id"),
					resource.TestCheckResourceAttr("data.wazuh_agents.filtered", "agents.0.name", agentName),
					// 4. wazuh_agent
					resource.TestCheckResourceAttrPair("data.wazuh_agent.fixture", "agent_id", "wazuh_agent.fixture", "agent_id"),
					resource.TestCheckResourceAttr("data.wazuh_agent.fixture", "name", agentName),
					resource.TestCheckResourceAttr("data.wazuh_agent.fixture", "status", "never_connected"),
					// 5. wazuh_agent_key — exact match with wazuh_agent.fixture.key!
					resource.TestCheckResourceAttrPair("data.wazuh_agent_key.fixture", "key", "wazuh_agent.fixture", "key"),
					// 6. wazuh_groups
					resource.TestCheckResourceAttr("data.wazuh_groups.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_groups.filtered", "groups.0.name", groupID),
					// 7. wazuh_users
					resource.TestCheckResourceAttr("data.wazuh_users.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_users.filtered", "users.0.username", username),
					resource.TestCheckResourceAttr("data.wazuh_users.filtered", "users.0.allow_run_as", "true"),
					// 8. wazuh_roles
					resource.TestCheckResourceAttr("data.wazuh_roles.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_roles.filtered", "roles.0.name", roleName),
					// 9. wazuh_policies
					resource.TestCheckResourceAttr("data.wazuh_policies.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_policies.filtered", "policies.0.name", policyName),
					// 10. wazuh_security_rules
					resource.TestCheckResourceAttr("data.wazuh_security_rules.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_security_rules.filtered", "security_rules.0.name", secRuleName),
					// 11. wazuh_rules
					resource.TestCheckResourceAttr("data.wazuh_rules.sshd", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_rules.sshd", "rules.0.id", "5710"),
					resource.TestCheckResourceAttrSet("data.wazuh_rules.sshd", "rules.0.description"),
					// 12. wazuh_decoders
					resource.TestCheckResourceAttr("data.wazuh_decoders.sshd", "decoders.0.name", "sshd"),
					// 13. wazuh_cdb_lists
					resource.TestCheckResourceAttr("data.wazuh_cdb_lists.filtered", "total_affected", "1"),
					resource.TestCheckResourceAttr("data.wazuh_cdb_lists.filtered", "lists.0.filename", cdbName),
				),
			},
		},
	})
}
