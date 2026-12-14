package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentRestartGroup restarts all agents in a group via
// PUT /agents/group/{group_id}/restart.
func resourceAgentRestartGroup() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentRestartGroupCreate,
		ReadContext:   resourceAgentRestartGroupRead,
		DeleteContext: resourceAgentRestartGroupDelete,

		Schema: map[string]*schema.Schema{
			"group_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh group ID (group name) whose agents will be restarted.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after sending the restart command.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents for which the restart command was processed.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents where the restart command failed.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw error code returned by Wazuh API (0 = success, >0 indicates partial/failed states).",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the restart request was sent.",
			},
		},
	}
}

func resourceAgentRestartGroupCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	groupID := d.Get("group_id").(string)
	if groupID == "" {
		return diag.Errorf("group_id must not be empty")
	}

	_, httpResp, err := client.API.AgentsAPI.
		ApiControllersAgentControllerRestartAgentsByGroup(ctx, groupID).
		Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("restart agents in group '%s'", groupID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)

	now := time.Now().UTC()
	_ = d.Set("timestamp", now.Format(time.RFC3339))
	d.SetId(fmt.Sprintf("%s-%s", groupID, now.Format("20060102T150405Z")))
	return diags
}

func resourceAgentRestartGroupRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceAgentRestartGroupDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
