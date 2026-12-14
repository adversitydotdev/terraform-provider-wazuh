package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceRootcheck manages Wazuh rootcheck for a specific agent via:
//   - PUT    /rootcheck            (run scan with agents_list)
//   - GET    /rootcheck/{agent_id} (get results)
//   - DELETE /rootcheck/{agent_id} (clear results)
func resourceRootcheck() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRootcheckCreate,
		ReadContext:   resourceRootcheckRead,
		DeleteContext: resourceRootcheckDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceRootcheckImport,
		},

		Schema: map[string]*schema.Schema{
			"agent_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh agent ID (e.g. '001') for which rootcheck is managed.",
			},
			"scan_message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh when starting rootcheck scan.",
			},
			"scan_total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents for which rootcheck scan was restarted (should include this agent).",
			},
			"scan_total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents where starting rootcheck scan failed.",
			},
			"results_message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned when fetching rootcheck results.",
			},
			"results_total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of rootcheck items returned for this agent.",
			},
			"results_total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of failed items when retrieving rootcheck results.",
			},
			"last_scan_timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the last rootcheck scan was triggered via Terraform.",
			},
		},
	}
}

func resourceRootcheckCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	agentID := d.Get("agent_id").(string)

	_, httpResp, err := client.API.RootcheckAPI.
		ApiControllersRootcheckControllerPutRootcheck(ctx).
		AgentsList([]string{agentID}).
		Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("start rootcheck scan for agent '%s'", agentID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d when starting rootcheck scan: %s", env.Error, env.Message)
	}

	_ = d.Set("scan_message", env.Message)
	_ = d.Set("scan_total_affected", env.Data.TotalAffected)
	_ = d.Set("scan_total_failed", env.Data.TotalFailed)
	_ = d.Set("last_scan_timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(agentID)
	return resourceRootcheckRead(ctx, d, meta)
}

func resourceRootcheckRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := d.Id()
	if agentID == "" {
		return diags
	}

	_, httpResp, err := client.API.RootcheckAPI.
		ApiControllersRootcheckControllerGetRootcheckAgent(ctx, agentID).
		Execute()
	if err != nil && isNotFoundResponse(httpResp, err) {
		d.SetId("")
		return diags
	}
	env, envErr := readActionEnvelope(fmt.Sprintf("read rootcheck results for agent '%s'", agentID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("agent_id", agentID)
	_ = d.Set("results_message", env.Message)
	_ = d.Set("results_total_affected", env.Data.TotalAffected)
	_ = d.Set("results_total_failed", env.Data.TotalFailed)
	return diags
}

func resourceRootcheckDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := d.Id()
	if agentID == "" {
		d.SetId("")
		return diags
	}

	_, httpResp, err := client.API.RootcheckAPI.
		ApiControllersRootcheckControllerDeleteRootcheck(ctx, agentID).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		return diag.FromErr(apiError(fmt.Sprintf("clear rootcheck results for agent '%s'", agentID), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceRootcheckImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	if err := d.Set("agent_id", d.Id()); err != nil {
		return nil, fmt.Errorf("failed to set agent_id during import: %w", err)
	}
	return []*schema.ResourceData{d}, nil
}
