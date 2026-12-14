package internal

import (
	"context"
	"encoding/json"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceManagerInfo queries GET / and GET /manager/info.
func dataSourceManagerInfo() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceManagerInfoRead,
		Schema: map[string]*schema.Schema{
			"api_version":     {Type: schema.TypeString, Computed: true, Description: "Wazuh API version reported by GET /."},
			"hostname":        {Type: schema.TypeString, Computed: true, Description: "Wazuh manager API hostname."},
			"title":           {Type: schema.TypeString, Computed: true, Description: "Wazuh API title."},
			"version":         {Type: schema.TypeString, Computed: true, Description: "Wazuh manager version (e.g. v4.14.1)."},
			"type":            {Type: schema.TypeString, Computed: true, Description: "Wazuh installation type (e.g. manager)."},
			"path":            {Type: schema.TypeString, Computed: true, Description: "Wazuh installation path."},
			"max_agents":      {Type: schema.TypeString, Computed: true, Description: "Maximum number of agents supported."},
			"openssl_support": {Type: schema.TypeString, Computed: true, Description: "Whether OpenSSL support is enabled."},
			"tz_name":         {Type: schema.TypeString, Computed: true, Description: "Manager timezone name."},
			"tz_offset":       {Type: schema.TypeString, Computed: true, Description: "Manager timezone offset."},
			"uuid":            {Type: schema.TypeString, Computed: true, Description: "Wazuh manager UUID (4.14+)."},
		},
	}
}

func dataSourceManagerInfoRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	apiRes, httpResp, err := client.API.APIInfoAPI.ApiControllersDefaultControllerDefaultInfo(ctx).Execute()
	if err != nil {
		return diag.FromErr(apiError("get API info", httpResp, err))
	}
	if apiRes != nil && apiRes.Data != nil {
		_ = d.Set("api_version", apiRes.Data.GetApiVersion())
		_ = d.Set("hostname", apiRes.Data.GetHostname())
		_ = d.Set("title", apiRes.Data.GetTitle())
	}

	mgrRes, httpResp, err := client.API.ManagerAPI.ApiControllersManagerControllerGetInfo(ctx).Execute()
	if err != nil {
		return diag.FromErr(apiError("get manager info", httpResp, err))
	}

	var info wasabi.WazuhInfo
	if mgrRes != nil && mgrRes.Data != nil {
		info = *mgrRes.Data
		// Real Wazuh wraps manager info inside data.affected_items[0].
		if rawItems, ok := mgrRes.Data.AdditionalProperties["affected_items"]; ok {
			if b, err := json.Marshal(rawItems); err == nil {
				var items []wasabi.WazuhInfo
				if json.Unmarshal(b, &items) == nil && len(items) > 0 {
					info = items[0]
				}
			}
		}
	}

	d.SetId("manager_info")
	_ = d.Set("version", info.GetVersion())
	_ = d.Set("type", info.GetType())
	_ = d.Set("path", info.GetPath())
	_ = d.Set("max_agents", info.GetMaxAgents())
	_ = d.Set("openssl_support", info.GetOpensslSupport())
	_ = d.Set("tz_name", info.GetTzName())
	_ = d.Set("tz_offset", info.GetTzOffset())
	_ = d.Set("uuid", info.GetUuid())
	return nil
}

// dataSourceClusterNodes queries GET /cluster/nodes.
func dataSourceClusterNodes() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceClusterNodesRead,
		Schema: map[string]*schema.Schema{
			"nodes_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by specific cluster node names.",
			},
			"type": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter by node type (master or worker).",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across node fields.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of nodes to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching cluster nodes.",
			},
			"nodes": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh cluster nodes.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"name":    {Type: schema.TypeString, Computed: true, Description: "Cluster node name."},
						"type":    {Type: schema.TypeString, Computed: true, Description: "Node type (master or worker)."},
						"version": {Type: schema.TypeString, Computed: true, Description: "Wazuh version installed on the node."},
						"ip":      {Type: schema.TypeString, Computed: true, Description: "Node cluster IP address."},
					},
				},
			},
		},
	}
}

func dataSourceClusterNodesRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.ClusterAPI.ApiControllersClusterControllerGetClusterNodes(ctx)
	if v, ok := d.GetOk("nodes_list"); ok {
		if names := expandStringList(v.([]interface{})); len(names) > 0 {
			req = req.NodesList(names)
		}
	}
	if v, ok := d.GetOk("type"); ok {
		req = req.Type_(v.(string))
	}
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("cluster_nodes")
			_ = d.Set("total_affected", 0)
			_ = d.Set("nodes", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list cluster nodes", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, n := range res.Data.GetAffectedItems() {
			items = append(items, map[string]interface{}{
				"name":    n.GetName(),
				"type":    n.GetType(),
				"version": n.GetVersion(),
				"ip":      n.GetIp(),
			})
		}
	}

	d.SetId("cluster_nodes")
	_ = d.Set("total_affected", total)
	_ = d.Set("nodes", items)
	return nil
}

// dataSourceConfigValidation validates Wazuh manager or cluster configuration via
// GET /manager/configuration/validation or GET /cluster/configuration/validation.
func dataSourceConfigValidation() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceConfigValidationRead,
		Schema: map[string]*schema.Schema{
			"nodes_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Optional list of cluster node IDs to validate via /cluster/configuration/validation. If omitted, validates the local manager via /manager/configuration/validation.",
			},
			"status": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Overall validation status (OK if all items passed, otherwise ERROR).",
			},
			"items": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Per-node configuration validation results.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"name":   {Type: schema.TypeString, Computed: true, Description: "Node name."},
						"status": {Type: schema.TypeString, Computed: true, Description: "Validation status (OK or ERROR)."},
						"details": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeString},
							Description: "Validation error details (if any).",
						},
					},
				},
			},
		},
	}
}

func dataSourceConfigValidationRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	var statuses []wasabi.ValidationStatus
	if v, ok := d.GetOk("nodes_list"); ok && len(v.([]interface{})) > 0 {
		nodes := expandStringList(v.([]interface{}))
		res, httpResp, err := client.API.ClusterAPI.ApiControllersClusterControllerGetConfValidation(ctx).NodesList(nodes).Execute()
		if err != nil {
			return diag.FromErr(apiError("validate cluster configuration", httpResp, err))
		}
		if res != nil && res.Data != nil {
			statuses = res.Data.GetAffectedItems()
		}
	} else {
		res, httpResp, err := client.API.ManagerAPI.ApiControllersManagerControllerGetConfValidation(ctx).Execute()
		if err != nil {
			return diag.FromErr(apiError("validate manager configuration", httpResp, err))
		}
		if res != nil {
			if rawData, ok := res.AdditionalProperties["data"]; ok {
				if b, err := json.Marshal(rawData); err == nil {
					var parsed wasabi.AllItemsResponseValidationStatus
					if json.Unmarshal(b, &parsed) == nil && len(parsed.GetAffectedItems()) > 0 {
						statuses = parsed.GetAffectedItems()
					}
				}
			}
			if len(statuses) == 0 && res.GetStatus() != "" {
				st := res.GetStatus()
				name := "manager"
				statuses = []wasabi.ValidationStatus{{Name: &name, Status: &st}}
			}
		}
	}

	overall := "OK"
	items := make([]interface{}, 0, len(statuses))
	for _, s := range statuses {
		st := s.GetStatus()
		if st != "" && st != "OK" {
			overall = st
		}
		details := extractAdditionalStringSlice(s.AdditionalProperties, "details")
		detailIfaces := make([]interface{}, len(details))
		for i, det := range details {
			detailIfaces[i] = det
		}
		items = append(items, map[string]interface{}{
			"name":    s.GetName(),
			"status":  st,
			"details": detailIfaces,
		})
	}

	d.SetId("config_validation")
	_ = d.Set("status", overall)
	_ = d.Set("items", items)
	return nil
}
