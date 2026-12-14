package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceSyscheck manages Wazuh file integrity monitoring (FIM/Syscheck)
// for a specific agent via:
//   - PUT    /syscheck            (run scan with agents_list)
//   - GET    /syscheck/{agent_id} (get findings summary)
//   - DELETE /syscheck/{agent_id} (clear results, only for older agents)
func resourceSyscheck() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceSyscheckCreate,
		ReadContext:   resourceSyscheckRead,
		DeleteContext: resourceSyscheckDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceSyscheckImport,
		},

		Schema: map[string]*schema.Schema{
			"agent_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh agent ID (e.g. '001') for which syscheck (FIM) is managed.",
			},
			"scan_message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh when the syscheck scan is started.",
			},
			"scan_total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents for which the syscheck scan was restarted.",
			},
			"scan_total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents where starting the syscheck scan failed.",
			},
			"results_message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned when fetching FIM findings for the agent.",
			},
			"results_total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of FIM findings (items) returned for this agent.",
			},
			"results_total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of failed items when retrieving FIM findings.",
			},
			"last_scan_timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the last syscheck scan was triggered via Terraform.",
			},
		},
	}
}

func resourceSyscheckCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	agentID := d.Get("agent_id").(string)

	_, httpResp, err := client.API.SyscheckAPI.
		ApiControllersSyscheckControllerPutSyscheck(ctx).
		AgentsList([]string{agentID}).
		Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("start syscheck scan for agent '%s'", agentID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d when starting syscheck scan: %s", env.Error, env.Message)
	}

	_ = d.Set("scan_message", env.Message)
	_ = d.Set("scan_total_affected", env.Data.TotalAffected)
	_ = d.Set("scan_total_failed", env.Data.TotalFailed)
	_ = d.Set("last_scan_timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(agentID)
	return resourceSyscheckRead(ctx, d, meta)
}

func resourceSyscheckRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := d.Id()
	if agentID == "" {
		return diags
	}

	_, httpResp, err := client.API.SyscheckAPI.
		ApiControllersSyscheckControllerGetSyscheckAgent(ctx, agentID).
		Execute()
	if err != nil && isNotFoundResponse(httpResp, err) {
		d.SetId("")
		return diags
	}
	env, envErr := readActionEnvelope(fmt.Sprintf("read syscheck results for agent '%s'", agentID), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("agent_id", agentID)
	_ = d.Set("results_message", env.Message)
	_ = d.Set("results_total_affected", env.Data.TotalAffected)
	_ = d.Set("results_total_failed", env.Data.TotalFailed)
	return diags
}

func resourceSyscheckDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := d.Id()
	if agentID == "" {
		d.SetId("")
		return diags
	}

	_, httpResp, err := client.API.SyscheckAPI.
		ApiControllersSyscheckControllerDeleteSyscheckAgent(ctx, agentID).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		// On modern Wazuh agents (>= 3.12), DELETE /syscheck/{agent_id} may be unsupported
		// or return non-fatal errors; preserve existing behavior if 404, else return error.
		return diag.FromErr(apiError(fmt.Sprintf("clear syscheck results for agent '%s'", agentID), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceSyscheckImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	if err := d.Set("agent_id", d.Id()); err != nil {
		return nil, fmt.Errorf("failed to set agent_id during import: %w", err)
	}
	return []*schema.ResourceData{d}, nil
}
