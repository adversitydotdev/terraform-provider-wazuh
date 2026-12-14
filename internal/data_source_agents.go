package internal

import (
	"context"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func agentItemSchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"id":          {Type: schema.TypeString, Computed: true, Description: "Wazuh agent ID."},
		"name":        {Type: schema.TypeString, Computed: true, Description: "Agent name."},
		"ip":          {Type: schema.TypeString, Computed: true, Description: "Agent IP address."},
		"register_ip": {Type: schema.TypeString, Computed: true, Description: "IP used when registering the agent."},
		"status":      {Type: schema.TypeString, Computed: true, Description: "Agent status (active, disconnected, never_connected, pending)."},
		"manager":     {Type: schema.TypeString, Computed: true, Description: "Manager hostname the agent reports to."},
		"version":     {Type: schema.TypeString, Computed: true, Description: "Installed Wazuh agent version."},
		"node_name":   {Type: schema.TypeString, Computed: true, Description: "Cluster node name the agent is connected to."},
		"groups": {
			Type:        schema.TypeList,
			Computed:    true,
			Elem:        &schema.Schema{Type: schema.TypeString},
			Description: "Groups the agent belongs to.",
		},
		"os_name":     {Type: schema.TypeString, Computed: true, Description: "Agent operating system name."},
		"os_platform": {Type: schema.TypeString, Computed: true, Description: "Agent operating system platform."},
		"os_version":  {Type: schema.TypeString, Computed: true, Description: "Agent operating system version."},
	}
}

func flattenAgent(a wasabi.Agent) map[string]interface{} {
	status := ""
	if a.Status != nil {
		status = string(*a.Status)
	}
	osName, osPlatform, osVersion := "", "", ""
	if a.Os != nil {
		osName = a.Os.GetName()
		osPlatform = a.Os.GetPlatform()
		osVersion = a.Os.GetVersion()
	}
	groups := make([]interface{}, len(a.Group))
	for i, g := range a.Group {
		groups[i] = g
	}
	return map[string]interface{}{
		"id":          a.GetId(),
		"name":        a.GetName(),
		"ip":          a.GetIp(),
		"register_ip": a.GetRegisterIP(),
		"status":      status,
		"manager":     a.GetManager(),
		"version":     a.GetVersion(),
		"node_name":   a.GetNodeName(),
		"groups":      groups,
		"os_name":     osName,
		"os_platform": osPlatform,
		"os_version":  osVersion,
	}
}

// dataSourceAgents queries Wazuh agents via GET /agents.
func dataSourceAgents() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceAgentsRead,
		Schema: map[string]*schema.Schema{
			"agents_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by specific agent IDs.",
			},
			"status": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by agent status (e.g. active, disconnected, never_connected, pending).",
			},
			"group": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter by agent group name.",
			},
			"os_platform": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter by OS platform (e.g. ubuntu, windows, darwin).",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across agent fields.",
			},
			"q": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Wazuh query expression (e.g. status=active;os.platform=ubuntu).",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of agents to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching agents.",
			},
			"agents": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh agents.",
				Elem:        &schema.Resource{Schema: agentItemSchema()},
			},
		},
	}
}

func dataSourceAgentsRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.AgentsAPI.ApiControllersAgentControllerGetAgents(ctx)
	if v, ok := d.GetOk("agents_list"); ok {
		if ids := expandStringList(v.([]interface{})); len(ids) > 0 {
			req = req.AgentsList(ids)
		}
	}
	if v, ok := d.GetOk("status"); ok {
		if statuses := expandStringList(v.([]interface{})); len(statuses) > 0 {
			req = req.Status(statuses)
		}
	}
	if v, ok := d.GetOk("group"); ok {
		req = req.Group(v.(string))
	}
	if v, ok := d.GetOk("os_platform"); ok {
		req = req.OsPlatform(v.(string))
	}
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	}
	if v, ok := d.GetOk("q"); ok {
		req = req.Q(v.(string))
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("agents")
			_ = d.Set("total_affected", 0)
			_ = d.Set("agents", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list agents", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, a := range res.Data.GetAffectedItems() {
			items = append(items, flattenAgent(a))
		}
	}

	d.SetId("agents")
	_ = d.Set("total_affected", total)
	_ = d.Set("agents", items)
	return nil
}

// dataSourceAgent looks up a single Wazuh agent by agent_id or exact name.
func dataSourceAgent() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceAgentRead,
		Schema: map[string]*schema.Schema{
			"agent_id": {
				Type:         schema.TypeString,
				Optional:     true,
				Computed:     true,
				AtLeastOneOf: []string{"agent_id", "name"},
				Description:  "Wazuh agent ID (e.g. '001').",
			},
			"name": {
				Type:         schema.TypeString,
				Optional:     true,
				Computed:     true,
				AtLeastOneOf: []string{"agent_id", "name"},
				Description:  "Exact Wazuh agent name.",
			},
			"ip":          {Type: schema.TypeString, Computed: true, Description: "Agent IP address."},
			"register_ip": {Type: schema.TypeString, Computed: true, Description: "IP used when registering the agent."},
			"status":      {Type: schema.TypeString, Computed: true, Description: "Agent status."},
			"manager":     {Type: schema.TypeString, Computed: true, Description: "Manager hostname."},
			"version":     {Type: schema.TypeString, Computed: true, Description: "Agent version."},
			"node_name":   {Type: schema.TypeString, Computed: true, Description: "Cluster node name."},
			"groups": {
				Type:        schema.TypeList,
				Computed:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Groups the agent belongs to.",
			},
			"os_name":     {Type: schema.TypeString, Computed: true, Description: "Agent OS name."},
			"os_platform": {Type: schema.TypeString, Computed: true, Description: "Agent OS platform."},
			"os_version":  {Type: schema.TypeString, Computed: true, Description: "Agent OS version."},
		},
	}
}

func dataSourceAgentRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.AgentsAPI.ApiControllersAgentControllerGetAgents(ctx)
	agentID := strings.TrimSpace(d.Get("agent_id").(string))
	name := strings.TrimSpace(d.Get("name").(string))
	if agentID != "" {
		req = req.AgentsList([]string{agentID})
	}
	if name != "" {
		req = req.Name(name)
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			return diag.Errorf("wazuh agent not found (agent_id=%q, name=%q)", agentID, name)
		}
		return diag.FromErr(apiError("read agent", httpResp, err))
	}

	var matches []wasabi.Agent
	if res != nil && res.Data != nil {
		for _, a := range res.Data.GetAffectedItems() {
			if name != "" && a.GetName() != name {
				continue
			}
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return diag.Errorf("wazuh agent not found (agent_id=%q, name=%q)", agentID, name)
	}
	if len(matches) > 1 {
		return diag.Errorf("multiple wazuh agents matched (agent_id=%q, name=%q); refine filter", agentID, name)
	}

	flat := flattenAgent(matches[0])
	d.SetId(matches[0].GetId())
	_ = d.Set("agent_id", flat["id"])
	_ = d.Set("name", flat["name"])
	_ = d.Set("ip", flat["ip"])
	_ = d.Set("register_ip", flat["register_ip"])
	_ = d.Set("status", flat["status"])
	_ = d.Set("manager", flat["manager"])
	_ = d.Set("version", flat["version"])
	_ = d.Set("node_name", flat["node_name"])
	_ = d.Set("groups", flat["groups"])
	_ = d.Set("os_name", flat["os_name"])
	_ = d.Set("os_platform", flat["os_platform"])
	_ = d.Set("os_version", flat["os_version"])
	return nil
}

// dataSourceAgentKey retrieves an agent's registration key via GET /agents/{agent_id}/key.
func dataSourceAgentKey() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceAgentKeyRead,
		Schema: map[string]*schema.Schema{
			"agent_id": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Wazuh agent ID whose registration key will be retrieved.",
			},
			"key": {
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
				Description: "Base64-encoded Wazuh agent key.",
			},
		},
	}
}

func dataSourceAgentKeyRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	agentID := strings.TrimSpace(d.Get("agent_id").(string))

	res, httpResp, err := client.API.AgentsAPI.ApiControllersAgentControllerGetAgentKey(ctx, agentID).Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			return diag.Errorf("wazuh agent %q key not found", agentID)
		}
		return diag.FromErr(apiError("get agent key", httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		return diag.Errorf("wazuh agent %q key not found", agentID)
	}

	item := res.Data.GetAffectedItems()[0]
	d.SetId(item.GetId())
	_ = d.Set("key", item.GetKey())
	return nil
}
