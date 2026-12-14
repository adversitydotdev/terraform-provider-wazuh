package internal

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentUpgrade upgrades agents using a WPK file from the online
// repository via PUT /agents/upgrade.
func resourceAgentUpgrade() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentUpgradeCreate,
		ReadContext:   resourceAgentUpgradeRead,
		DeleteContext: resourceAgentUpgradeDelete,

		Schema: map[string]*schema.Schema{
			"agents_list": {
				Type:        schema.TypeList,
				Required:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "List of agent IDs to upgrade (e.g. [\"001\", \"002\"]) or the keyword \"all\" to select all agents.",
			},
			"wpk_repo": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "WPK repository URL/path.",
			},
			"upgrade_version": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "Wazuh version to upgrade agents to (e.g. \"4.14.0\").",
			},
			"use_http": {
				Type:        schema.TypeBool,
				Optional:    true,
				ForceNew:    true,
				Description: "Use HTTP instead of HTTPS when downloading the WPK. Default is false (HTTPS).",
			},
			"force": {
				Type:        schema.TypeBool,
				Optional:    true,
				ForceNew:    true,
				Description: "Force upgrade, even if the agent appears to be already on the requested version.",
			},
			"package_type": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "Package type to use for the upgrade (e.g. \"rpm\" or \"deb\"). By default, the manager infers this.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after creating the upgrade tasks.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents for which upgrade tasks were created.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents where upgrade tasks could not be created.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Raw error code returned by Wazuh API (0 = success).",
			},
			"affected_items": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "List of affected agents and their corresponding upgrade task IDs.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"agent":   {Type: schema.TypeString, Computed: true, Description: "Agent ID."},
						"task_id": {Type: schema.TypeInt, Computed: true, Description: "Task ID of the created upgrade task."},
					},
				},
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the upgrade request was sent.",
			},
		},
	}
}

func flattenUpgradeTasks(rawItems []json.RawMessage) []map[string]interface{} {
	ai := make([]map[string]interface{}, 0, len(rawItems))
	for _, raw := range rawItems {
		var item struct {
			Agent  string `json:"agent"`
			TaskID int    `json:"task_id"`
		}
		if json.Unmarshal(raw, &item) == nil {
			ai = append(ai, map[string]interface{}{
				"agent":   item.Agent,
				"task_id": item.TaskID,
			})
		}
	}
	return ai
}

func resourceAgentUpgradeCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	rawAgents := d.Get("agents_list").([]interface{})
	agents := make([]string, 0, len(rawAgents))
	for _, r := range rawAgents {
		if s, ok := r.(string); ok && strings.TrimSpace(s) != "" {
			agents = append(agents, strings.TrimSpace(s))
		}
	}
	if len(agents) == 0 {
		return diag.Errorf("agents_list must contain at least one non-empty value")
	}

	req := client.API.AgentsAPI.
		ApiControllersAgentControllerPutUpgradeAgents(ctx).
		AgentsList(agents)
	if v, ok := d.GetOk("wpk_repo"); ok {
		req = req.WpkRepo(v.(string))
	}
	if v, ok := d.GetOk("upgrade_version"); ok {
		req = req.UpgradeVersion(v.(string))
	}
	if v, ok := d.GetOk("package_type"); ok {
		req = req.PackageType(v.(string))
	}
	if d.Get("use_http").(bool) {
		req = req.UseHttp(true)
	}
	if d.Get("force").(bool) {
		req = req.Force(true)
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope("upgrade agents", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("error_code", env.Error)
	_ = d.Set("affected_items", flattenUpgradeTasks(env.Data.AffectedItems))

	now := time.Now().UTC()
	_ = d.Set("timestamp", now.Format(time.RFC3339))
	d.SetId(now.Format("20060102T150405Z"))
	return diags
}

func resourceAgentUpgradeRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceAgentUpgradeDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
