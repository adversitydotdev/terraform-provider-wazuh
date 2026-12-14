package internal

import (
	"context"
	"fmt"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceGroup manages Wazuh agent groups via POST/GET/DELETE /groups.
func resourceGroup() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceGroupCreate,
		ReadContext:   resourceGroupRead,
		DeleteContext: resourceGroupDelete,

		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},

		Schema: map[string]*schema.Schema{
			"group_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Name/ID of the Wazuh agent group.",
			},
		},
	}
}

func resourceGroupCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	groupID := d.Get("group_id").(string)

	reqBody := *wasabi.NewCreateGroupBody(groupID)
	_, httpResp, err := client.API.GroupsAPI.
		ApiControllersAgentControllerPostGroup(ctx).
		CreateGroupBody(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create group '%s'", groupID), httpResp, err))
	}

	d.SetId(groupID)
	return resourceGroupRead(ctx, d, meta)
}

func resourceGroupRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics
	groupID := d.Id()

	res, httpResp, err := client.API.GroupsAPI.
		ApiControllersAgentControllerGetListGroup(ctx).
		GroupsList([]string{groupID}).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read group '%s'", groupID), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	_ = d.Set("group_id", res.Data.GetAffectedItems()[0].GetName())
	return diags
}

func resourceGroupDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics
	groupID := d.Id()

	_, httpResp, err := client.API.GroupsAPI.
		ApiControllersAgentControllerDeleteGroups(ctx).
		GroupsList([]string{groupID}).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete group '%s'", groupID), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}
