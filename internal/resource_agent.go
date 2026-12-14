package internal

import (
	"context"
	"fmt"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgent manages Wazuh agents via:
//   - POST   /agents/insert      (Create)
//   - GET    /agents             (Read)
//   - GET    /agents/{id}/key    (Read key when empty, e.g. on import)
//   - DELETE /agents             (Delete)
func resourceAgent() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentCreate,
		ReadContext:   resourceAgentRead,
		DeleteContext: resourceAgentDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceAgentImport,
		},

		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Agent name in Wazuh.",
			},
			"agent_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				ForceNew:    true,
				Description: "Wazuh agent ID. If not set, the manager may assign one and it will be populated from the API response.",
			},
			"ip": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "IP or IP/NET or ANY. If omitted, Wazuh will try to detect it automatically.",
			},
			"key": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Sensitive:   true,
				ForceNew:    true,
				Description: "Shared key used for communication with the manager. If omitted, Wazuh generates one and it is populated from the API.",
			},
			"purge_on_destroy": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				ForceNew:    true,
				Description: "If true, permanently delete the agent from the key store on destroy (DELETE /agents with purge=true).",
			},
			"status": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Agent status (e.g. active, pending, never_connected, disconnected).",
			},
			"register_ip": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "IP used when registering the agent.",
			},
			"manager": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Manager hostname where the agent is connected.",
			},
			"version": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Agent version.",
			},
			"node_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Cluster node name the agent is connected to (if any).",
			},
			"force_enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				ForceNew:    true,
				Description: "If true, enable force insertion. Allows replacing existing agents matching name/ID/IP according to additional force conditions.",
			},
			"force_disconnected_time_enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				ForceNew:    true,
				Description: "Whether to enforce the disconnected_time condition when using force.",
			},
			"force_disconnected_time_value": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "1h",
				ForceNew:    true,
				Description: "Time the agent must have been disconnected to allow forced insertion (e.g. \"30m\", \"2h\", \"7d\").",
			},
			"force_after_registration_time": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "1h",
				ForceNew:    true,
				Description: "Time the agent must have been registered to allow forced insertion (e.g. \"1h\", \"2h\", \"7d\").",
			},
		},
	}
}

func resourceAgentCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	name := strings.TrimSpace(d.Get("name").(string))
	if name == "" {
		return diag.Errorf("name must not be empty")
	}

	body := wasabi.NewAgentInsertBody(name)
	agentID := strings.TrimSpace(d.Get("agent_id").(string))
	if agentID != "" {
		body.SetId(agentID)
	}
	if ip := strings.TrimSpace(d.Get("ip").(string)); ip != "" {
		body.SetIp(ip)
	}
	if key := strings.TrimSpace(d.Get("key").(string)); key != "" {
		body.SetKey(key)
	}
	if d.Get("force_enabled").(bool) {
		force := wasabi.NewAgentInsertForce()
		force.SetEnabled(true)
		disc := wasabi.NewAgentInsertForceDisconnectedTime()
		disc.SetEnabled(d.Get("force_disconnected_time_enabled").(bool))
		disc.SetValue(d.Get("force_disconnected_time_value").(string))
		force.SetDisconnectedTime(*disc)
		force.SetAfterRegistrationTime(d.Get("force_after_registration_time").(string))
		body.SetForce(*force)
	}

	res, httpResp, err := client.API.AgentsAPI.
		ApiControllersAgentControllerInsertAgent(ctx).
		AgentInsertBody(*body).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create agent '%s'", name), httpResp, err))
	}

	finalID := agentID
	returnedKey := ""
	if res != nil && res.Data != nil {
		if finalID == "" {
			finalID = res.Data.GetId()
		}
		returnedKey = res.Data.GetKey()
	}
	if finalID == "" {
		return diag.Errorf("agent created but no ID returned by Wazuh")
	}

	d.SetId(finalID)
	_ = d.Set("agent_id", finalID)
	if returnedKey != "" {
		_ = d.Set("key", returnedKey)
	}

	return resourceAgentRead(ctx, d, meta)
}

func resourceAgentRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	res, httpResp, err := client.API.AgentsAPI.
		ApiControllersAgentControllerGetAgents(ctx).
		AgentsList([]string{id}).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read agent '%s'", id), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	item := res.Data.GetAffectedItems()[0]
	status := ""
	if item.Status != nil {
		status = string(*item.Status)
	}

	_ = d.Set("agent_id", item.GetId())
	_ = d.Set("name", item.GetName())
	_ = d.Set("ip", item.GetIp())
	_ = d.Set("register_ip", item.GetRegisterIP())
	_ = d.Set("status", status)
	_ = d.Set("manager", item.GetManager())
	_ = d.Set("version", item.GetVersion())
	_ = d.Set("node_name", item.GetNodeName())

	// Populate agent key on read/import if not already in state.
	if strings.TrimSpace(d.Get("key").(string)) == "" {
		keyRes, _, keyErr := client.API.AgentsAPI.ApiControllersAgentControllerGetAgentKey(ctx, id).Execute()
		if keyErr == nil && keyRes != nil && keyRes.Data != nil && len(keyRes.Data.GetAffectedItems()) > 0 {
			if k := keyRes.Data.GetAffectedItems()[0].GetKey(); k != "" {
				_ = d.Set("key", k)
			}
		}
	}

	return diags
}

func resourceAgentDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	purge := d.Get("purge_on_destroy").(bool)
	_, httpResp, err := client.API.AgentsAPI.
		ApiControllersAgentControllerDeleteAgents(ctx).
		AgentsList([]string{id}).
		Status([]string{"all"}).
		OlderThan("0s").
		Purge(purge).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete agent '%s'", id), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}

func resourceAgentImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	_ = d.Set("agent_id", d.Id())
	return []*schema.ResourceData{d}, nil
}
