package internal

import (
	"context"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentReconnect forces agents to reconnect via PUT /agents/reconnect.
func resourceAgentReconnect() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentReconnectCreate,
		ReadContext:   resourceAgentReconnectRead,
		DeleteContext: resourceAgentReconnectDelete,

		Schema: map[string]*schema.Schema{
			"agents_list": {
				Type:        schema.TypeList,
				Optional:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Optional list of agent IDs to force reconnect (e.g. [\"001\", \"002\"]). If omitted, all agents are targeted.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after sending the force reconnect command.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents for which the force reconnect command was processed.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents where the force reconnect command failed.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw error code returned by Wazuh API (0 = success).",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the force reconnect request was sent.",
			},
		},
	}
}

func resourceAgentReconnectCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	req := client.API.AgentsAPI.ApiControllersAgentControllerReconnectAgents(ctx)
	if v, ok := d.GetOk("agents_list"); ok {
		var agents []string
		for _, r := range v.([]interface{}) {
			if s, ok := r.(string); ok && strings.TrimSpace(s) != "" {
				agents = append(agents, strings.TrimSpace(s))
			}
		}
		if len(agents) > 0 {
			req = req.AgentsList(agents)
		}
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope("reconnect agents", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)

	now := time.Now().UTC()
	_ = d.Set("timestamp", now.Format(time.RFC3339))
	d.SetId("agent-reconnect-" + now.Format("20060102T150405Z"))
	return diags
}

func resourceAgentReconnectRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceAgentReconnectDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
