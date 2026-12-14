package internal

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestAccWazuhGroup_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	groupID := fmt.Sprintf("tfacc_grp_%s", suffix)

	cfg := testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_group" "test" {
  group_id = %q
}
`, groupID)

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_group" {
					continue
				}
				res, httpResp, err := client.API.GroupsAPI.
					ApiControllersAgentControllerGetListGroup(ctx).
					GroupsList([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_group %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check:  resource.TestCheckResourceAttr("wazuh_group.test", "group_id", groupID),
			},
			{
				ResourceName:      "wazuh_group.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// Out-of-band delete drift detection.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.GroupsAPI.
						ApiControllersAgentControllerDeleteGroups(ctx).
						GroupsList([]string{groupID}).
						Execute()
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Re-apply heals drift.
				Config: cfg,
				Check:  resource.TestCheckResourceAttr("wazuh_group.test", "group_id", groupID),
			},
		},
	})
}

func TestAccWazuhGroupConfiguration_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	groupID := fmt.Sprintf("tfacc_gcfg_%s", suffix)

	xml1 := `<agent_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>
</agent_config>
`
	xml2 := `<agent_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/syslog</location>
  </localfile>
</agent_config>
`

	cfg := func(xml string) string {
		return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_group" "g" {
  group_id = %q
}

resource "wazuh_group_configuration" "cfg" {
  group_id          = wazuh_group.g.group_id
  configuration_xml = <<EOT
%sEOT
}
`, groupID, xml)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				// Create + automatic post-apply empty-plan idempotency check (proves GET raw agent.conf matches PUT XML).
				Config: cfg(xml1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_group_configuration.cfg", "group_id", groupID),
					resource.TestCheckResourceAttrSet("wazuh_group_configuration.cfg", "configuration_xml"),
				),
			},
			{
				// In-place update of group XML.
				Config: cfg(xml2),
				Check:  resource.TestCheckResourceAttr("wazuh_group_configuration.cfg", "group_id", groupID),
			},
			{
				ResourceName:      "wazuh_group_configuration.cfg",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccWazuhAgent_LifecycleAndImportKey(t *testing.T) {
	suffix := testAccUniqueSuffix()
	agentName := fmt.Sprintf("tfacc_agent_%s", suffix)
	var capturedID, capturedKey string

	cfg := testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_agent" "test" {
  name             = %q
  ip               = "127.0.0.42"
  purge_on_destroy = true
}
`, agentName)

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_agent" {
					continue
				}
				res, httpResp, err := client.API.AgentsAPI.
					ApiControllersAgentControllerGetAgents(ctx).
					AgentsList([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_agent %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_agent.test", "name", agentName),
					resource.TestCheckResourceAttr("wazuh_agent.test", "ip", "127.0.0.42"),
					resource.TestCheckResourceAttr("wazuh_agent.test", "status", "never_connected"),
					resource.TestCheckResourceAttrSet("wazuh_agent.test", "agent_id"),
					resource.TestCheckResourceAttrSet("wazuh_agent.test", "key"),
					func(s *terraform.State) error {
						rs := s.RootModule().Resources["wazuh_agent.test"]
						capturedID = rs.Primary.ID
						capturedKey = rs.Primary.Attributes["key"]
						if capturedKey == "" {
							return fmt.Errorf("expected non-empty agent key")
						}
						return nil
					},
				),
			},
			{
				// Import MUST populate key via GET /agents/{id}/key and match the created key!
				ResourceName:      "wazuh_agent.test",
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"purge_on_destroy",
					"force_enabled",
					"force_disconnected_time_enabled",
					"force_disconnected_time_value",
					"force_after_registration_time",
				},
			},
			{
				// Out-of-band delete drift detection.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.AgentsAPI.
						ApiControllersAgentControllerDeleteAgents(ctx).
						AgentsList([]string{capturedID}).
						Status([]string{"all"}).
						OlderThan("0s").
						Purge(true).
						Execute()
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Re-apply heals drift so Destroy removes it cleanly.
				Config: cfg,
				Check:  resource.TestCheckResourceAttr("wazuh_agent.test", "name", agentName),
			},
		},
	})
}

func TestAccWazuhAgentGroup_LifecycleAndDrift(t *testing.T) {
	suffix := testAccUniqueSuffix()
	groupID := fmt.Sprintf("tfacc_ag_%s", suffix)
	agent1Name := fmt.Sprintf("tfacc_aga_%s", suffix)
	agent2Name := fmt.Sprintf("tfacc_agb_%s", suffix)
	var agent1ID, agent2ID string

	cfg := testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_group" "g" {
  group_id = %q
}

resource "wazuh_agent" "a1" {
  name             = %q
  ip               = "127.0.0.51"
  purge_on_destroy = true
}

resource "wazuh_agent" "a2" {
  name             = %q
  ip               = "127.0.0.52"
  purge_on_destroy = true
}

resource "wazuh_agent_group" "single" {
  agent_id = wazuh_agent.a1.agent_id
  group_id = wazuh_group.g.group_id
}

resource "wazuh_agent_group" "bulk" {
  agents_list = [wazuh_agent.a2.agent_id]
  group_id    = wazuh_group.g.group_id
}
`, groupID, agent1Name, agent2Name)

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_agent_group.single", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_agent_group.bulk", "error_code", "0"),
					func(s *terraform.State) error {
						agent1ID = s.RootModule().Resources["wazuh_agent.a1"].Primary.ID
						agent2ID = s.RootModule().Resources["wazuh_agent.a2"].Primary.ID
						return nil
					},
				),
			},
			{
				// Import single-agent membership via "agent_id:group_id".
				ResourceName: "wazuh_agent_group.single",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return fmt.Sprintf("%s:%s", agent1ID, groupID), nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"force_single_group", "message", "total_affected", "total_failed", "error_code", "timestamp"},
			},
			{
				// Out-of-band drift: remove both agents from the group directly via API.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.AgentsAPI.
						ApiControllersAgentControllerDeleteSingleAgentSingleGroup(ctx, agent1ID, groupID).
						Execute()
					_, _, _ = client.API.AgentsAPI.
						ApiControllersAgentControllerDeleteSingleAgentSingleGroup(ctx, agent2ID, groupID).
						Execute()
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Re-apply heals both memberships cleanly.
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_agent_group.single", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_agent_group.bulk", "error_code", "0"),
				),
			},
		},
	})
}

func TestAccWazuhAgentOperations_LiveAgent(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}
	agentID := testAccLiveAgentID()
	suffix := testAccUniqueSuffix()
	groupID := fmt.Sprintf("tfacc_ops_%s", suffix)

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			testAccWaitForAgentActive(t, agentID, 90*time.Second)
		},
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				// Scans & active response while agent is guaranteed active.
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_syscheck" "test" {
  agent_id = %q
}

resource "wazuh_rootcheck" "test" {
  agent_id = %q
}

resource "wazuh_active_response" "test" {
  command     = "!restart.sh"
  agents_list = [%q]
  arguments   = ["now"]
}
`, agentID, agentID, agentID),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_syscheck.test", "scan_total_affected", "1"),
					resource.TestCheckResourceAttrSet("wazuh_syscheck.test", "results_message"),
					resource.TestCheckResourceAttr("wazuh_rootcheck.test", "scan_total_affected", "1"),
					resource.TestCheckResourceAttrSet("wazuh_rootcheck.test", "results_message"),
					resource.TestCheckResourceAttrSet("wazuh_active_response.test", "message"),
				),
			},
			{
				ResourceName:            "wazuh_syscheck.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"scan_message", "scan_total_affected", "scan_total_failed", "last_scan_timestamp"},
			},
			{
				ResourceName:            "wazuh_rootcheck.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"scan_message", "scan_total_affected", "scan_total_failed", "last_scan_timestamp"},
			},
			{
				// Restart, restart_group, upgrade, upgrade_custom, and reconnect.
				PreConfig: func() {
					testAccWaitForAgentActive(t, agentID, 90*time.Second)
				},
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_group" "ops" {
  group_id = %q
}

resource "wazuh_agent_group" "ops" {
  agent_id = %q
  group_id = wazuh_group.ops.group_id
}

resource "wazuh_agent_upgrade" "test" {
  agents_list = [%q]
  depends_on  = [wazuh_agent_group.ops]
}

resource "wazuh_agent_upgrade_custom" "test" {
  agents_list = [%q]
  file_path   = "/var/ossec/updates/custom-agent-4.14.0.wpk"
  depends_on  = [wazuh_agent_upgrade.test]
}

resource "wazuh_agent_restart_group" "test" {
  group_id   = wazuh_group.ops.group_id
  depends_on = [wazuh_agent_upgrade_custom.test]
}

resource "wazuh_agent_restart" "test" {
  agents_list = [%q]
  depends_on  = [wazuh_agent_restart_group.test]
}

resource "wazuh_agent_reconnect" "test" {
  agents_list = [%q]
  depends_on  = [wazuh_agent_restart.test]
}
`, groupID, agentID, agentID, agentID, agentID, agentID),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("wazuh_agent_upgrade.test", "message"),
					resource.TestCheckResourceAttrSet("wazuh_agent_upgrade_custom.test", "message"),
					resource.TestCheckResourceAttrSet("wazuh_agent_restart_group.test", "message"),
					resource.TestCheckResourceAttrSet("wazuh_agent_restart.test", "message"),
					resource.TestCheckResourceAttrSet("wazuh_agent_reconnect.test", "message"),
				),
			},
		},
	})

	// Wait for agent to reconnect cleanly before subsequent tests run.
	testAccWaitForAgentActive(t, agentID, 90*time.Second)
}
