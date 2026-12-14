package internal

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceRole manages Wazuh roles via:
//   - POST   /security/roles       (Create)
//   - GET    /security/roles       (Read, filter by role_ids)
//   - PUT    /security/roles/{id}  (Update name)
//   - DELETE /security/roles       (Delete by role_ids)
func resourceRole() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRoleCreate,
		ReadContext:   resourceRoleRead,
		UpdateContext: resourceRoleUpdate,
		DeleteContext: resourceRoleDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceRoleImport,
		},

		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Role name (max 64 characters).",
			},
			"role_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Numeric Wazuh role ID. This matches the Terraform resource ID.",
			},
		},
	}
}

func resourceRoleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	name := strings.TrimSpace(d.Get("name").(string))
	if name == "" {
		return diag.Errorf("name must not be empty")
	}
	if len(name) > 64 {
		return diag.Errorf("role name must be <= 64 characters")
	}

	reqBody := *wasabi.NewRolesRequest(name)
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerAddRole(ctx).
		RolesRequest(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create Wazuh role '%s'", name), httpResp, err))
	}

	roleID := ""
	if res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
		if id := res.Data.GetAffectedItems()[0].GetId(); id > 0 {
			roleID = strconv.Itoa(int(id))
		}
	}
	if roleID == "" {
		var lookupErr error
		roleID, lookupErr = findRoleIDByName(ctx, client, name)
		if lookupErr != nil {
			return diag.FromErr(lookupErr)
		}
	}
	if roleID == "" {
		return diag.Errorf("role '%s' created but role_id could not be determined", name)
	}

	d.SetId(roleID)
	_ = d.Set("role_id", roleID)
	return resourceRoleRead(ctx, d, meta)
}

func resourceRoleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetRoles(ctx).
		RoleIds([]string{id}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read Wazuh role '%s'", id), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	item := res.Data.GetAffectedItems()[0]
	roleID := strconv.Itoa(int(item.GetId()))
	d.SetId(roleID)
	_ = d.Set("role_id", roleID)
	_ = d.Set("name", item.GetName())
	return diags
}

func resourceRoleUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	id := d.Id()
	if id == "" {
		return diag.Errorf("cannot update Wazuh role: missing ID")
	}

	if d.HasChange("name") {
		newName := strings.TrimSpace(d.Get("name").(string))
		if newName == "" {
			return diag.Errorf("role name cannot be empty")
		}
		if len(newName) > 64 {
			return diag.Errorf("role name must be <= 64 characters")
		}

		reqBody := *wasabi.NewRolesRequestNoRequired()
		reqBody.SetName(newName)
		_, httpResp, err := client.API.SecurityAPI.
			ApiControllersSecurityControllerUpdateRole(ctx, id).
			RolesRequestNoRequired(reqBody).
			Execute()
		if err != nil {
			return diag.FromErr(apiError(fmt.Sprintf("update Wazuh role '%s'", id), httpResp, err))
		}
	}

	return resourceRoleRead(ctx, d, meta)
}

func resourceRoleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemoveRoles(ctx).
		RoleIds([]string{id}).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete Wazuh role '%s'", id), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}

func resourceRoleImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	_ = d.Set("role_id", d.Id())
	return []*schema.ResourceData{d}, nil
}

func findRoleIDByName(ctx context.Context, client *APIClient, name string) (string, error) {
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetRoles(ctx).
		Search(name).
		Limit(100).
		Execute()
	if err != nil {
		return "", apiError(fmt.Sprintf("lookup Wazuh role '%s'", name), httpResp, err)
	}
	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		return "", fmt.Errorf("no roles found matching name '%s'", name)
	}

	var matchIDs []string
	for _, item := range res.Data.GetAffectedItems() {
		if item.GetName() == name {
			matchIDs = append(matchIDs, strconv.Itoa(int(item.GetId())))
		}
	}
	if len(matchIDs) == 0 {
		return "", fmt.Errorf("no exact role match for name '%s'", name)
	}
	if len(matchIDs) > 1 {
		return "", fmt.Errorf("multiple roles found with name '%s'; cannot determine unique role_id", name)
	}
	return matchIDs[0], nil
}
