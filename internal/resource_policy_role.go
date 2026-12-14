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

// resourcePolicyRole manages the relation between a Wazuh role and one or more policies:
//   - POST   /security/roles/{role_id}/policies (Create)
//   - GET    /security/roles?role_ids={role_id} (Read / drift check)
//   - DELETE /security/roles/{role_id}/policies (Delete)
func resourcePolicyRole() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourcePolicyRoleCreate,
		ReadContext:   resourcePolicyRoleRead,
		DeleteContext: resourcePolicyRoleDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourcePolicyRoleImport,
		},

		Schema: map[string]*schema.Schema{
			"role_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh role ID to which the policies will be assigned.",
			},
			"policy_ids": {
				Type:        schema.TypeList,
				Required:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "List of Wazuh policy IDs to link to this role.",
			},
			"position": {
				Type:        schema.TypeInt,
				Optional:    true,
				ForceNew:    true,
				Description: "Optional security position for policies within the role.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after linking/unlinking policies.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of affected items reported by the Wazuh API.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of failed items reported by the Wazuh API.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw error code from the Wazuh API response (0 = success).",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp (RFC3339) when this mapping was last applied.",
			},
		},
	}
}

func resourcePolicyRoleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	roleID := strings.TrimSpace(d.Get("role_id").(string))
	if roleID == "" {
		return diag.Errorf("role_id must not be empty")
	}

	policyIDs := expandIntListAsStrings(d.Get("policy_ids").([]interface{}))
	if len(policyIDs) == 0 {
		return diag.Errorf("policy_ids must contain at least one policy ID")
	}

	req := client.API.SecurityAPI.
		ApiControllersSecurityControllerSetRolePolicy(ctx, roleID).
		PolicyIds(policyIDs)
	if v, ok := d.GetOk("position"); ok {
		req = req.Position(int32(v.(int)))
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("link policies %v to role '%s'", policyIDs, roleID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("%s:%s", roleID, strings.Join(policyIDs, ",")))
	return diags
}

// Read checks GET /security/roles?role_ids=<role_id> to detect drift when a
// role is deleted or linked policies are removed out of band.
func resourcePolicyRoleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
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
		return diag.FromErr(apiError(fmt.Sprintf("read role '%s' policies", roleID), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	actual := extractAdditionalIntSlice(res.Data.GetAffectedItems()[0].AdditionalProperties, "policies")
	actualSet := make(map[int]bool, len(actual))
	for _, p := range actual {
		actualSet[p] = true
	}

	rawManaged := d.Get("policy_ids").([]interface{})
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
		_ = d.Set("policy_ids", remaining)
	}
	return diags
}

func resourcePolicyRoleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	roleID := strings.TrimSpace(d.Get("role_id").(string))
	policyIDs := expandIntListAsStrings(d.Get("policy_ids").([]interface{}))
	if roleID == "" || len(policyIDs) == 0 {
		d.SetId("")
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemoveRolePolicy(ctx, roleID).
		PolicyIds(policyIDs).
		Execute()
	if err == nil || !isNotFoundResponse(httpResp, err) {
		env, envErr := readActionEnvelope(fmt.Sprintf("unlink policies %v from role '%s'", policyIDs, roleID), httpResp, err)
		if envErr != nil {
			return diag.FromErr(envErr)
		}
		_ = d.Set("message", env.Message)
		_ = d.Set("total_affected", env.Data.TotalAffected)
		_ = d.Set("total_failed", env.Data.TotalFailed)
		_ = d.Set("error_code", env.Error)
	}
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId("")
	return diags
}

func resourcePolicyRoleImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	parts := strings.SplitN(d.Id(), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("expected import ID in format 'role_id:policy_id1,policy_id2', got %q", d.Id())
	}
	roleID := strings.TrimSpace(parts[0])
	rawIDs := strings.Split(parts[1], ",")
	policyIDs := make([]int, 0, len(rawIDs))
	strIDs := make([]string, 0, len(rawIDs))
	for _, s := range rawIDs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("invalid policy ID %q in import ID: %w", s, err)
		}
		policyIDs = append(policyIDs, n)
		strIDs = append(strIDs, s)
	}
	if len(policyIDs) == 0 {
		return nil, fmt.Errorf("no valid policy IDs parsed from %q", d.Id())
	}
	_ = d.Set("role_id", roleID)
	_ = d.Set("policy_ids", policyIDs)
	d.SetId(fmt.Sprintf("%s:%s", roleID, strings.Join(strIDs, ",")))
	return []*schema.ResourceData{d}, nil
}
