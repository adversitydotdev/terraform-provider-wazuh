package internal

import (
	"context"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentUpgradeCustom upgrades agents using a local WPK file via
// PUT /agents/upgrade_custom.
func resourceAgentUpgradeCustom() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentUpgradeCustomCreate,
		ReadContext:   resourceAgentUpgradeCustomRead,
		DeleteContext: resourceAgentUpgradeCustomDelete,

		Schema: map[string]*schema.Schema{
			"agents_list": {
				Type:        schema.TypeList,
				Required:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "List of agent IDs to upgrade (e.g. [\"001\", \"002\"]) or the keyword \"all\" to select all agents.",
			},
			"file_path": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Full path to the WPK file on the Wazuh manager (must be under Wazuh installation directory, e.g. /var/ossec).",
			},
			"installer": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "Installation script to use (e.g. upgrade.sh or upgrade.bat). If omitted, Wazuh defaults apply.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after creating the custom upgrade tasks.",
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
				Description: "UTC timestamp when the custom upgrade request was sent.",
			},
		},
	}
}

func resourceAgentUpgradeCustomCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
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

	filePath := strings.TrimSpace(d.Get("file_path").(string))
	if filePath == "" {
		return diag.Errorf("file_path must be a non-empty string")
	}

	req := client.API.AgentsAPI.
		ApiControllersAgentControllerPutUpgradeCustomAgents(ctx).
		AgentsList(agents).
		FilePath(filePath)
	if v, ok := d.GetOk("installer"); ok {
		req = req.Installer(v.(string))
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope("perform custom agent upgrade", httpResp, err)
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

func resourceAgentUpgradeCustomRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceAgentUpgradeCustomDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
