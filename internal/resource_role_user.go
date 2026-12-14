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

// wazuh_role_user manages user <-> roles assignments via:
//   - POST   /security/users/{user_id}/roles
//   - GET    /security/users?user_ids={user_id} (drift check)
//   - DELETE /security/users/{user_id}/roles
func resourceRoleUser() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRoleUserCreate,
		ReadContext:   resourceRoleUserRead,
		UpdateContext: resourceRoleUserUpdate,
		DeleteContext: resourceRoleUserDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceRoleUserImport,
		},

		Schema: map[string]*schema.Schema{
			"user_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh user ID to which roles are assigned.",
			},
			"role_ids": {
				Type:        schema.TypeList,
				Required:    true,
				Description: "List of Wazuh role IDs assigned to the user.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"position": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "Security position for roles/policies (Wazuh 'position' parameter). Applies when assigning roles.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after assigning/removing roles.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of items affected by the last assign/remove operation.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of items that failed in the last assign/remove operation.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw Wazuh API 'error' code of the last operation.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp of the last assign/remove operation.",
			},
		},
	}
}

func expandStringToList(v interface{}) []string {
	raw, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if s, ok := r.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func callRoleUserAssign(ctx context.Context, client *APIClient, userID string, roleIDs []string, position int, d *schema.ResourceData) diag.Diagnostics {
	req := client.API.SecurityAPI.
		ApiControllersSecurityControllerSetUserRole(ctx, userID).
		RoleIds(roleIDs)
	if position >= 0 {
		req = req.Position(int32(position))
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("assign roles %v to user '%s'", roleIDs, userID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))
	return nil
}

func callRoleUserRemove(ctx context.Context, client *APIClient, userID string, roleIDs []string, d *schema.ResourceData) diag.Diagnostics {
	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemoveUserRole(ctx, userID).
		RoleIds(roleIDs).
		Execute()
	if err == nil || !isNotFoundResponse(httpResp, err) {
		env, envErr := readActionEnvelope(fmt.Sprintf("remove roles %v from user '%s'", roleIDs, userID), httpResp, err)
		if envErr != nil {
			return diag.FromErr(envErr)
		}
		_ = d.Set("message", env.Message)
		_ = d.Set("total_affected", env.Data.TotalAffected)
		_ = d.Set("total_failed", env.Data.TotalFailed)
		_ = d.Set("error_code", env.Error)
	}
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))
	return nil
}

func resourceRoleUserCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	userID := strings.TrimSpace(d.Get("user_id").(string))
	roleIDs := expandStringToList(d.Get("role_ids"))
	if userID == "" {
		return diag.Errorf("user_id must not be empty")
	}
	if len(roleIDs) == 0 {
		return diag.Errorf("role_ids must contain at least one role ID")
	}

	pos := -1
	if v, ok := d.GetOk("position"); ok {
		pos = v.(int)
	}

	if diags := callRoleUserAssign(ctx, client, userID, roleIDs, pos, d); diags.HasError() {
		return diags
	}

	d.SetId(fmt.Sprintf("%s|%s", userID, strings.Join(roleIDs, ",")))
	return nil
}

// Read queries GET /security/users?user_ids=<user_id> to detect drift when a
// user is deleted or roles are removed out of band.
func resourceRoleUserRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	userID := strings.TrimSpace(d.Get("user_id").(string))
	if userID == "" {
		d.SetId("")
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetUsers(ctx).
		UserIds([]string{userID}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read user '%s' roles", userID), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	actualSet := make(map[string]bool)
	for _, r := range res.Data.GetAffectedItems()[0].GetRoles() {
		actualSet[strconv.Itoa(int(r))] = true
	}

	managed := expandStringToList(d.Get("role_ids"))
	if len(managed) == 0 {
		return diags
	}

	remaining := make([]string, 0, len(managed))
	for _, rid := range managed {
		if actualSet[rid] {
			remaining = append(remaining, rid)
		}
	}

	if len(remaining) == 0 {
		d.SetId("")
		return diags
	}
	if len(remaining) < len(managed) {
		_ = d.Set("role_ids", remaining)
	}
	return diags
}

func resourceRoleUserUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	userID := strings.TrimSpace(d.Get("user_id").(string))
	if userID == "" {
		return diag.Errorf("user_id must not be empty")
	}

	if d.HasChange("role_ids") || d.HasChange("position") {
		oldRaw, newRaw := d.GetChange("role_ids")
		oldList := expandStringToList(oldRaw)
		newList := expandStringToList(newRaw)

		oldSet := make(map[string]bool, len(oldList))
		for _, id := range oldList {
			oldSet[id] = true
		}
		newSet := make(map[string]bool, len(newList))
		for _, id := range newList {
			newSet[id] = true
		}

		var toAdd, toRemove []string
		for _, id := range newList {
			if !oldSet[id] {
				toAdd = append(toAdd, id)
			}
		}
		for _, id := range oldList {
			if !newSet[id] {
				toRemove = append(toRemove, id)
			}
		}

		pos := -1
		if v, ok := d.GetOk("position"); ok {
			pos = v.(int)
		}

		if len(toAdd) > 0 {
			if diags := callRoleUserAssign(ctx, client, userID, toAdd, pos, d); diags.HasError() {
				return diags
			}
		} else if d.HasChange("position") && len(newList) > 0 {
			if diags := callRoleUserAssign(ctx, client, userID, newList, pos, d); diags.HasError() {
				return diags
			}
		}

		if len(toRemove) > 0 {
			if diags := callRoleUserRemove(ctx, client, userID, toRemove, d); diags.HasError() {
				return diags
			}
		}

		d.SetId(fmt.Sprintf("%s|%s", userID, strings.Join(newList, ",")))
	}

	return nil
}

func resourceRoleUserDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	userID := strings.TrimSpace(d.Get("user_id").(string))
	roleIDs := expandStringToList(d.Get("role_ids"))
	if userID == "" || len(roleIDs) == 0 {
		d.SetId("")
		return nil
	}

	if diags := callRoleUserRemove(ctx, client, userID, roleIDs, d); diags.HasError() {
		return diags
	}

	d.SetId("")
	return nil
}

func resourceRoleUserImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	raw := d.Id()
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("expected import ID in format 'user_id:role_id1,role_id2', got '%s'", raw)
	}

	userID := strings.TrimSpace(parts[0])
	rolesPart := strings.TrimSpace(parts[1])
	if userID == "" || rolesPart == "" {
		return nil, fmt.Errorf("invalid import ID '%s': user_id and role_ids must not be empty", raw)
	}

	roleIDs := strings.Split(rolesPart, ",")
	cleanRoles := make([]string, 0, len(roleIDs))
	for _, r := range roleIDs {
		if s := strings.TrimSpace(r); s != "" {
			cleanRoles = append(cleanRoles, s)
		}
	}
	if len(cleanRoles) == 0 {
		return nil, fmt.Errorf("invalid import ID '%s': no valid role_ids parsed", raw)
	}

	_ = d.Set("user_id", userID)
	_ = d.Set("role_ids", cleanRoles)
	d.SetId(fmt.Sprintf("%s|%s", userID, strings.Join(cleanRoles, ",")))

	return []*schema.ResourceData{d}, nil
}
