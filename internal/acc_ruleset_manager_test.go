package internal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestAccWazuhRule_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	filename := fmt.Sprintf("tfacc_rule_%s.xml", suffix)

	rule1 := `<group name="local,">
  <rule id="100501" level="3">
    <match>tfacc-rule-v1</match>
    <description>TF acceptance test rule v1</description>
  </rule>
</group>
`
	rule2 := `<group name="local,">
  <rule id="100501" level="5">
    <match>tfacc-rule-v2</match>
    <description>TF acceptance test rule v2</description>
  </rule>
</group>
`

	cfg := func(xml string) string {
		return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_rule" "test" {
  filename  = %q
  overwrite = true
  content   = <<EOT
%sEOT
}
`, filename, xml)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			body, status, err := client.doRawRequest(ctx, http.MethodGet, "/rules/files/"+url.PathEscape(filename), url.Values{"raw": {"true"}}, "", nil)
			if err == nil && status >= 200 && status < 300 && !isRawNotFound(status, body) {
				return fmt.Errorf("wazuh_rule %s still exists after destroy: %s", filename, string(body))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg(rule1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_rule.test", "filename", filename),
					resource.TestCheckResourceAttrSet("wazuh_rule.test", "content"),
				),
			},
			{
				Config: cfg(rule2),
				Check:  resource.TestCheckResourceAttr("wazuh_rule.test", "filename", filename),
			},
			{
				ResourceName:            "wazuh_rule.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"overwrite"},
			},
			{
				// Out-of-band delete drift detection.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.RulesAPI.ApiControllersRuleControllerDeleteFile(ctx, filename).Execute()
				},
				Config:             cfg(rule2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg(rule2),
				Check:  resource.TestCheckResourceAttr("wazuh_rule.test", "filename", filename),
			},
		},
	})
}

func TestAccWazuhDecoder_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	filename := fmt.Sprintf("tfacc_decoder_%s.xml", suffix)

	dec1 := `<decoder name="tfacc-decoder-v1">
  <prematch>tfacc-app-v1</prematch>
</decoder>
`
	dec2 := `<decoder name="tfacc-decoder-v2">
  <prematch>tfacc-app-v2</prematch>
</decoder>
`

	cfg := func(xml string) string {
		return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_decoder" "test" {
  filename  = %q
  overwrite = true
  content   = <<EOT
%sEOT
}
`, filename, xml)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			body, status, err := client.doRawRequest(ctx, http.MethodGet, "/decoders/files/"+url.PathEscape(filename), url.Values{"raw": {"true"}}, "", nil)
			if err == nil && status >= 200 && status < 300 && !isRawNotFound(status, body) {
				return fmt.Errorf("wazuh_decoder %s still exists after destroy: %s", filename, string(body))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg(dec1),
				Check:  resource.TestCheckResourceAttr("wazuh_decoder.test", "filename", filename),
			},
			{
				Config: cfg(dec2),
				Check:  resource.TestCheckResourceAttr("wazuh_decoder.test", "filename", filename),
			},
			{
				ResourceName:            "wazuh_decoder.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"overwrite"},
			},
			{
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.DecodersAPI.ApiControllersDecoderControllerDeleteFile(ctx, filename).Execute()
				},
				Config:             cfg(dec2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg(dec2),
				Check:  resource.TestCheckResourceAttr("wazuh_decoder.test", "filename", filename),
			},
		},
	})
}

func TestAccWazuhCDBList_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	filename := fmt.Sprintf("tfacc_cdb_%s", suffix)

	cdb1 := "192.0.2.10:allowed\n192.0.2.11:denied\n"
	cdb2 := "192.0.2.10:allowed\n192.0.2.12:blocked\n"

	cfg := func(content string) string {
		return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_cdb_list" "test" {
  filename  = %q
  overwrite = true
  content   = <<EOT
%sEOT
}
`, filename, content)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			body, status, err := client.doRawRequest(ctx, http.MethodGet, "/lists/files/"+url.PathEscape(filename), url.Values{"raw": {"true"}}, "", nil)
			if err == nil && status >= 200 && status < 300 && !isRawNotFound(status, body) {
				return fmt.Errorf("wazuh_cdb_list %s still exists after destroy: %s", filename, string(body))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg(cdb1),
				Check:  resource.TestCheckResourceAttr("wazuh_cdb_list.test", "filename", filename),
			},
			{
				Config: cfg(cdb2),
				Check:  resource.TestCheckResourceAttr("wazuh_cdb_list.test", "filename", filename),
			},
			{
				ResourceName:            "wazuh_cdb_list.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"overwrite"},
			},
			{
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.ListsAPI.ApiControllersCdbListControllerDeleteFile(ctx, filename).Execute()
				},
				Config:             cfg(cdb2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg(cdb2),
				Check:  resource.TestCheckResourceAttr("wazuh_cdb_list.test", "filename", filename),
			},
		},
	})
}

func TestAccWazuhEvent_And_Logtest(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderConfig() + `
resource "wazuh_event" "test" {
  events = ["tfacc synthetic security event"]
}

resource "wazuh_logtest" "test" {
  log_format = "syslog"
  location   = "/var/log/auth.log"
  event      = "Dec 14 07:00:00 host sshd[1234]: Failed password for invalid user bob from 192.0.2.1 port 22 ssh2"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_event.test", "total_affected", "1"),
					resource.TestCheckResourceAttr("wazuh_event.test", "total_failed", "0"),
					resource.TestCheckResourceAttrSet("wazuh_logtest.test", "token"),
					resource.TestCheckResourceAttrSet("wazuh_logtest.test", "output"),
				),
			},
		},
	})
}

func TestAccWazuhManagerConfiguration_And_AnalysisdReload(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}
	testAccPreCheck(t)
	origXML := testAccReadRawEndpoint(t, "/manager/configuration")

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				// Apply the live ossec.conf verbatim — proves empty-plan idempotency!
				Config: testAccManagerConfigHCL(origXML),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_manager_configuration.this", "id", "manager"),
					resource.TestCheckResourceAttrSet("wazuh_manager_configuration.this", "message"),
					resource.TestCheckResourceAttrSet("wazuh_manager_analysisd_reload.this", "message"),
				),
			},
			{
				// In-place update: add a harmless XML comment, then verify clean plan.
				Config: testAccManagerConfigHCL(origXML + "\n<!-- tfacc-manager-config-update -->\n"),
				Check:  resource.TestCheckResourceAttr("wazuh_manager_configuration.this", "id", "manager"),
			},
			{
				ResourceName:            "wazuh_manager_configuration.this",
				ImportState:             true,
				ImportStateId:           "manager",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"last_updated_timestamp", "message"},
			},
			{
				// Restore original XML before finishing.
				Config: testAccManagerConfigHCL(origXML),
				Check:  resource.TestCheckResourceAttr("wazuh_manager_configuration.this", "id", "manager"),
			},
		},
	})
}

func testAccManagerConfigHCL(xml string) string {
	// Ensure no accidental heredoc delimiter collisions.
	safe := strings.TrimSuffix(xml, "\n")
	return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_manager_configuration" "this" {
  configuration_xml = <<TFACC_OSSEC_EOF
%s
TFACC_OSSEC_EOF
}

resource "wazuh_manager_analysisd_reload" "this" {
  depends_on = [wazuh_manager_configuration.this]
}
`, safe)
}

// TestAccZZZWazuhManagerRestart exercises PUT /manager/restart and waits for
// the manager API to recover. Prefixed with ZZZ so it runs after non-disruptive tests.
func TestAccZZZWazuhManagerRestart(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}
	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderConfig() + `
resource "wazuh_manager_restart" "this" {}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("wazuh_manager_restart.this", "message"),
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
