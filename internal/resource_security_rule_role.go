package internal

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceSecurityRuleRole manages the relation between a role and security rules:
//   - POST   /security/roles/{role_id}/rules (Create)
//   - GET    /security/roles?role_ids={role_id} (Read / drift check)
//   - DELETE /security/roles/{role_id}/rules (Delete)
func resourceSecurityRuleRole() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceSecurityRuleRoleCreate,
		ReadContext:   resourceSecurityRuleRoleRead,
		DeleteContext: resourceSecurityRuleRoleDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceSecurityRuleRoleImport,
		},

		Schema: map[string]*schema.Schema{
			"role_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "ID of the Wazuh role to which security rules will be linked.",
			},
			"rule_ids": {
				Type:        schema.TypeList,
				Required:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "List of security rule IDs to link to this role.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of security rules for which the relation was processed.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of security rules where the relation failed.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw error code returned by the Wazuh API (0 = success).",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after linking/unlinking rules.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the relation was last applied.",
			},
		},
	}
}

func resourceSecurityRuleRoleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	roleID := strings.TrimSpace(d.Get("role_id").(string))
	if roleID == "" {
		return diag.Errorf("role_id must not be empty")
	}

	ruleIDs := expandIntListAsStrings(d.Get("rule_ids").([]interface{}))
	if len(ruleIDs) == 0 {
		return diag.Errorf("rule_ids must contain at least one security rule ID")
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerSetRoleRule(ctx, roleID).
		RuleIds(ruleIDs).
		Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("link security rules %v to role '%s'", ruleIDs, roleID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)
	_ = d.Set("message", env.Message)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("%s:%s", roleID, strings.Join(ruleIDs, ",")))
	return diags
}

// Read checks GET /security/roles?role_ids=<role_id> to detect drift when a
// role is deleted or linked security rules are removed out of band.
func resourceSecurityRuleRoleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	roleID := strings.TrimSpace(d.Get("role_id").(string))
	if roleID == "" {
		d.SetId("")
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetRoles(ctx).
		RoleIds([]string{roleID}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read role '%s' security rules", roleID), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	actual := extractAdditionalIntSlice(res.Data.GetAffectedItems()[0].AdditionalProperties, "rules")
	actualSet := make(map[int]bool, len(actual))
	for _, r := range actual {
		actualSet[r] = true
	}

	rawManaged := d.Get("rule_ids").([]interface{})
	remaining := make([]int, 0, len(rawManaged))
	for _, r := range rawManaged {
		if id, ok := r.(int); ok && actualSet[id] {
			remaining = append(remaining, id)
		}
	}

	if len(remaining) == 0 {
		d.SetId("")
		return diags
	}
	if len(remaining) < len(rawManaged) {
		_ = d.Set("rule_ids", remaining)
	}
	return diags
}

func resourceSecurityRuleRoleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	roleID := strings.TrimSpace(d.Get("role_id").(string))
	ruleIDs := expandIntListAsStrings(d.Get("rule_ids").([]interface{}))
	if roleID == "" || len(ruleIDs) == 0 {
		d.SetId("")
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemoveRoleRule(ctx, roleID).
		RuleIds(ruleIDs).
		Execute()
	if err == nil || !isNotFoundResponse(httpResp, err) {
		env, envErr := readActionEnvelope(fmt.Sprintf("unlink security rules %v from role '%s'", ruleIDs, roleID), httpResp, err)
		if envErr != nil {
			return diag.FromErr(envErr)
		}
		_ = d.Set("total_affected", env.Data.TotalAffected)
		_ = d.Set("total_failed", env.Data.TotalFailed)
		_ = d.Set("error_code", env.Error)
		_ = d.Set("message", env.Message)
	}
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId("")
	return diags
}

func resourceSecurityRuleRoleImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	parts := strings.SplitN(d.Id(), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("expected import ID in format 'role_id:rule_id1,rule_id2', got %q", d.Id())
	}
	roleID := strings.TrimSpace(parts[0])
	rawIDs := strings.Split(parts[1], ",")
	ruleIDs := make([]int, 0, len(rawIDs))
	strIDs := make([]string, 0, len(rawIDs))
	for _, s := range rawIDs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("invalid rule ID %q in import ID: %w", s, err)
		}
		ruleIDs = append(ruleIDs, n)
		strIDs = append(strIDs, s)
	}
	if len(ruleIDs) == 0 {
		return nil, fmt.Errorf("no valid rule IDs parsed from %q", d.Id())
	}
	_ = d.Set("role_id", roleID)
	_ = d.Set("rule_ids", ruleIDs)
	d.SetId(fmt.Sprintf("%s:%s", roleID, strings.Join(strIDs, ",")))
	return []*schema.ResourceData{d}, nil
}
