package internal

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestAccWazuhUser_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	username := fmt.Sprintf("tfacc_u_%s", suffix)
	pass1 := "TfAccPass1!a"
	pass2 := "TfAccPass2@b"
	var capturedUserID string

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_user" {
					continue
				}
				res, httpResp, err := client.API.SecurityAPI.
					ApiControllersSecurityControllerGetUsers(ctx).
					UserIds([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_user %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return fmt.Errorf("unexpected error verifying destroy of user %s: %v", rs.Primary.ID, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testAccUserConfig(username, pass1, false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_user.test", "username", username),
					resource.TestCheckResourceAttr("wazuh_user.test", "allow_run_as", "false"),
					resource.TestCheckResourceAttrSet("wazuh_user.test", "user_id"),
					func(s *terraform.State) error {
						capturedUserID = s.RootModule().Resources["wazuh_user.test"].Primary.ID
						return nil
					},
				),
			},
			{
				// In-place update: rotate password AND enable allow_run_as.
				Config: testAccUserConfig(username, pass2, true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_user.test", "username", username),
					resource.TestCheckResourceAttr("wazuh_user.test", "allow_run_as", "true"),
					func(s *terraform.State) error {
						// Verify login works with rotated password.
						ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
						defer cancel()
						_, err := NewAPIClient(ctx, testAccClient(t).Endpoint, username, pass2, true)
						if err != nil {
							return fmt.Errorf("expected login with rotated password to succeed: %w", err)
						}
						return nil
					},
				),
			},
			{
				// In-place update: disable allow_run_as again.
				Config: testAccUserConfig(username, pass2, false),
				Check:  resource.TestCheckResourceAttr("wazuh_user.test", "allow_run_as", "false"),
			},
			{
				ResourceName:            "wazuh_user.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password"},
			},
			{
				// Out-of-band delete drift detection.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerDeleteUsers(ctx).
						UserIds([]string{capturedUserID}).
						Execute()
				},
				Config:             testAccUserConfig(username, pass2, false),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Re-apply heals drift so Destroy can cleanly remove the recreated user.
				Config: testAccUserConfig(username, pass2, false),
				Check:  resource.TestCheckResourceAttr("wazuh_user.test", "username", username),
			},
		},
	})
}

func testAccUserConfig(username, password string, allowRunAs bool) string {
	return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_user" "test" {
  username     = %q
  password     = %q
  allow_run_as = %t
}
`, username, password, allowRunAs)
}

func TestAccWazuhRole_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	name1 := fmt.Sprintf("tfacc_role_%s", suffix)
	name2 := fmt.Sprintf("tfacc_role_upd_%s", suffix)
	var capturedID string

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_role" {
					continue
				}
				res, httpResp, err := client.API.SecurityAPI.
					ApiControllersSecurityControllerGetRoles(ctx).
					RoleIds([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_role %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_role" "test" {
  name = %q
}
`, name1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_role.test", "name", name1),
					resource.TestCheckResourceAttrSet("wazuh_role.test", "role_id"),
					func(s *terraform.State) error {
						capturedID = s.RootModule().Resources["wazuh_role.test"].Primary.ID
						return nil
					},
				),
			},
			{
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_role" "test" {
  name = %q
}
`, name2),
				Check: resource.TestCheckResourceAttr("wazuh_role.test", "name", name2),
			},
			{
				ResourceName:      "wazuh_role.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemoveRoles(ctx).
						RoleIds([]string{capturedID}).
						Execute()
				},
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_role" "test" {
  name = %q
}
`, name2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_role" "test" {
  name = %q
}
`, name2),
				Check: resource.TestCheckResourceAttr("wazuh_role.test", "name", name2),
			},
		},
	})
}

func TestAccWazuhPolicy_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	name1 := fmt.Sprintf("tfacc_pol_%s", suffix)
	name2 := fmt.Sprintf("tfacc_pol_upd_%s", suffix)
	var capturedID string

	// Intentionally pass pretty-formatted JSON with non-alphabetical keys to prove DiffSuppressFunc avoids phantom diffs.
	pol1 := `{
  "effect": "allow",
  "actions": ["agent:read"],
  "resources": ["agent:id:*"]
}`
	pol2 := `{
  "effect": "allow",
  "actions": ["agent:read", "group:read"],
  "resources": ["agent:id:*", "group:id:*"]
}`

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_policy" {
					continue
				}
				res, httpResp, err := client.API.SecurityAPI.
					ApiControllersSecurityControllerGetPolicies(ctx).
					PolicyIds([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_policy %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testAccPolicyConfig(name1, pol1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_policy.test", "name", name1),
					resource.TestCheckResourceAttrSet("wazuh_policy.test", "policy_id"),
					func(s *terraform.State) error {
						capturedID = s.RootModule().Resources["wazuh_policy.test"].Primary.ID
						return nil
					},
				),
			},
			{
				Config: testAccPolicyConfig(name2, pol2),
				Check:  resource.TestCheckResourceAttr("wazuh_policy.test", "name", name2),
			},
			{
				ResourceName:      "wazuh_policy.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemovePolicies(ctx).
						PolicyIds([]string{capturedID}).
						Execute()
				},
				Config:             testAccPolicyConfig(name2, pol2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: testAccPolicyConfig(name2, pol2),
				Check:  resource.TestCheckResourceAttr("wazuh_policy.test", "name", name2),
			},
		},
	})
}

func testAccPolicyConfig(name, policyJSON string) string {
	return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_policy" "test" {
  name   = %q
  policy = <<EOF
%s
EOF
}
`, name, policyJSON)
}

func TestAccWazuhSecurityRule_Lifecycle(t *testing.T) {
	suffix := testAccUniqueSuffix()
	name1 := fmt.Sprintf("tfacc_srule_%s", suffix)
	name2 := fmt.Sprintf("tfacc_srule_upd_%s", suffix)
	var capturedID string

	rule1 := `{"MATCH": {"definition": "tfacc_match_1"}}`
	rule2 := `{"MATCH": {"definition": "tfacc_match_2"}}`

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			client := testAccClient(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "wazuh_security_rule" {
					continue
				}
				res, httpResp, err := client.API.SecurityAPI.
					ApiControllersSecurityControllerGetRules(ctx).
					RuleIds([]string{rs.Primary.ID}).
					Execute()
				if err == nil && res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
					return fmt.Errorf("wazuh_security_rule %s still exists after destroy", rs.Primary.ID)
				}
				if err != nil && !isNotFoundResponse(httpResp, err) {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig(name1, rule1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_security_rule.test", "name", name1),
					resource.TestCheckResourceAttrSet("wazuh_security_rule.test", "rule_id"),
					func(s *terraform.State) error {
						capturedID = s.RootModule().Resources["wazuh_security_rule.test"].Primary.ID
						return nil
					},
				),
			},
			{
				Config: testAccSecurityRuleConfig(name2, rule2),
				Check:  resource.TestCheckResourceAttr("wazuh_security_rule.test", "name", name2),
			},
			{
				ResourceName:      "wazuh_security_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemoveRules(ctx).
						RuleIds([]string{capturedID}).
						Execute()
				},
				Config:             testAccSecurityRuleConfig(name2, rule2),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: testAccSecurityRuleConfig(name2, rule2),
				Check:  resource.TestCheckResourceAttr("wazuh_security_rule.test", "name", name2),
			},
		},
	})
}

func testAccSecurityRuleConfig(name, ruleJSON string) string {
	return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_security_rule" "test" {
  name = %q
  rule = %q
}
`, name, ruleJSON)
}

func TestAccWazuhRBACBindings_LifecycleAndDrift(t *testing.T) {
	suffix := testAccUniqueSuffix()
	var userID, role1ID, role2ID, policyID, secRuleID string

	baseConfig := func(roleUserRoles string) string {
		return testAccProviderConfig() + fmt.Sprintf(`
resource "wazuh_user" "u" {
  username = "tfacc_bu_%s"
  password = "TfAccBind1!a"
}

resource "wazuh_role" "r1" {
  name = "tfacc_br1_%s"
}

resource "wazuh_role" "r2" {
  name = "tfacc_br2_%s"
}

resource "wazuh_policy" "p1" {
  name = "tfacc_bp1_%s"
  policy = jsonencode({
    actions   = ["agent:read"]
    resources = ["agent:id:*"]
    effect    = "allow"
  })
}

resource "wazuh_security_rule" "sr1" {
  name = "tfacc_bsr1_%s"
  rule = jsonencode({
    MATCH = { definition = "tfacc_bind" }
  })
}

resource "wazuh_role_user" "bind" {
  user_id  = wazuh_user.u.user_id
  role_ids = %s
}

resource "wazuh_policy_role" "bind" {
  role_id    = wazuh_role.r1.role_id
  policy_ids = [tonumber(wazuh_policy.p1.policy_id)]
}

resource "wazuh_security_rule_role" "bind" {
  role_id  = wazuh_role.r1.role_id
  rule_ids = [tonumber(wazuh_security_rule.sr1.rule_id)]
}
`, suffix, suffix, suffix, suffix, suffix, roleUserRoles)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: baseConfig(`[wazuh_role.r1.role_id]`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_policy_role.bind", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_security_rule_role.bind", "error_code", "0"),
					func(s *terraform.State) error {
						userID = s.RootModule().Resources["wazuh_user.u"].Primary.ID
						role1ID = s.RootModule().Resources["wazuh_role.r1"].Primary.ID
						role2ID = s.RootModule().Resources["wazuh_role.r2"].Primary.ID
						policyID = s.RootModule().Resources["wazuh_policy.p1"].Primary.ID
						secRuleID = s.RootModule().Resources["wazuh_security_rule.sr1"].Primary.ID
						return nil
					},
				),
			},
			{
				// In-place update on wazuh_role_user: add role 2.
				Config: baseConfig(`[wazuh_role.r1.role_id, wazuh_role.r2.role_id]`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "role_ids.#", "2"),
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "error_code", "0"),
				),
			},
			{
				// In-place update on wazuh_role_user: remove role 1, keep role 2.
				Config: baseConfig(`[wazuh_role.r2.role_id]`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "role_ids.#", "1"),
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "error_code", "0"),
				),
			},
			{
				// Import wazuh_role_user via "user_id:role_id".
				ResourceName: "wazuh_role_user.bind",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return fmt.Sprintf("%s:%s", userID, role2ID), nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
			},
			{
				// Import wazuh_policy_role via "role_id:policy_id".
				ResourceName: "wazuh_policy_role.bind",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return fmt.Sprintf("%s:%s", role1ID, policyID), nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
			},
			{
				// Import wazuh_security_rule_role via "role_id:rule_id".
				ResourceName: "wazuh_security_rule_role.bind",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return fmt.Sprintf("%s:%s", role1ID, secRuleID), nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
			},
			{
				// Out-of-band drift: unlink ALL three bindings directly via API, verify Terraform detects drift.
				PreConfig: func() {
					client := testAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemoveUserRole(ctx, userID).
						RoleIds([]string{role2ID}).
						Execute()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemoveRolePolicy(ctx, role1ID).
						PolicyIds([]string{policyID}).
						Execute()
					_, _, _ = client.API.SecurityAPI.
						ApiControllersSecurityControllerRemoveRoleRule(ctx, role1ID).
						RuleIds([]string{secRuleID}).
						Execute()
				},
				Config:             baseConfig(`[wazuh_role.r2.role_id]`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Re-apply heals all 3 bindings cleanly.
				Config: baseConfig(`[wazuh_role.r2.role_id]`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_role_user.bind", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_policy_role.bind", "error_code", "0"),
					resource.TestCheckResourceAttr("wazuh_security_rule_role.bind", "error_code", "0"),
				),
			},
		},
	})
}

func TestAccWazuhSecurityConfig_LifecycleAndTokenRefresh(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:          func() { testAccPreCheck(t) },
		ProviderFactories: testAccProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderConfig() + `
resource "wazuh_security_config" "this" {
  auth_token_exp_timeout = 1200
  rbac_mode              = "white"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_security_config.this", "auth_token_exp_timeout", "1200"),
					resource.TestCheckResourceAttr("wazuh_security_config.this", "rbac_mode", "white"),
				),
			},
			{
				// Update revokes all active JWTs; post-update refresh proves authTransport transparently re-authenticates.
				Config: testAccProviderConfig() + `
resource "wazuh_security_config" "this" {
  auth_token_exp_timeout = 900
  rbac_mode              = "white"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("wazuh_security_config.this", "auth_token_exp_timeout", "900"),
					resource.TestCheckResourceAttr("wazuh_security_config.this", "rbac_mode", "white"),
				),
			},
			{
				ResourceName:      "wazuh_security_config.this",
				ImportState:       true,
				ImportStateId:     "security_config",
				ImportStateVerify: true,
			},
		},
	})
}
