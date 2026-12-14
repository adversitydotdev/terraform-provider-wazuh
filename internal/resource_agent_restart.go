package internal

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentRestart restarts all agents or a list of agents via
// PUT /agents/restart or PUT /agents/{agent_id}/restart.
func resourceAgentRestart() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentRestartCreate,
		ReadContext:   resourceAgentRestartRead,
		DeleteContext: resourceAgentRestartDelete,

		Schema: map[string]*schema.Schema{
			"agents_list": {
				Type:        schema.TypeList,
				Optional:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Optional list of agent IDs to restart (e.g. [\"001\", \"002\"]). If omitted, all agents are restarted.",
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
				Description: "Raw error code returned by Wazuh API (0 = success, 2 = partial failure, etc.).",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the restart request was sent.",
			},
		},
	}
}

func resourceAgentRestartCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	var agents []string
	if v, ok := d.GetOk("agents_list"); ok {
		for _, r := range v.([]interface{}) {
			if s, ok := r.(string); ok && strings.TrimSpace(s) != "" {
				agents = append(agents, strings.TrimSpace(s))
			}
		}
	}

	var httpResp *http.Response
	var err error
	if len(agents) == 1 {
		_, httpResp, err = client.API.AgentsAPI.ApiControllersAgentControllerRestartAgent(ctx, agents[0]).Execute()
	} else {
		req := client.API.AgentsAPI.ApiControllersAgentControllerRestartAgents(ctx)
		if len(agents) > 1 {
			req = req.AgentsList(agents)
		}
		_, httpResp, err = req.Execute()
	}

	env, envErr := readActionEnvelope("restart agents", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)

	now := time.Now().UTC()
	_ = d.Set("timestamp", now.Format(time.RFC3339))
	d.SetId(fmt.Sprintf("agent-restart-%s", now.Format("20060102T150405Z")))
	return diags
}

func resourceAgentRestartRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceAgentRestartDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
