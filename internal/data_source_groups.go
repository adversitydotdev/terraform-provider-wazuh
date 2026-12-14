package internal

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceGroups lists Wazuh agent groups via GET /groups.
func dataSourceGroups() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceGroupsRead,
		Schema: map[string]*schema.Schema{
			"groups_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by specific group names.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across group fields.",
			},
			"q": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Wazuh query expression.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of groups to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching groups.",
			},
			"groups": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh agent groups.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"name":       {Type: schema.TypeString, Computed: true, Description: "Group name."},
						"count":      {Type: schema.TypeInt, Computed: true, Description: "Number of agents in the group."},
						"config_sum": {Type: schema.TypeString, Computed: true, Description: "MD5 checksum of agent.conf."},
						"merged_sum": {Type: schema.TypeString, Computed: true, Description: "MD5 checksum of merged.mg."},
					},
				},
			},
		},
	}
}

func dataSourceGroupsRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.GroupsAPI.ApiControllersAgentControllerGetListGroup(ctx)
	if v, ok := d.GetOk("groups_list"); ok {
		if names := expandStringList(v.([]interface{})); len(names) > 0 {
			req = req.GroupsList(names)
		}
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
			d.SetId("groups")
			_ = d.Set("total_affected", 0)
			_ = d.Set("groups", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list groups", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, g := range res.Data.GetAffectedItems() {
			items = append(items, map[string]interface{}{
				"name":       g.GetName(),
				"count":      int(g.GetCount()),
				"config_sum": g.GetConfigSum(),
				"merged_sum": g.GetMergedSum(),
			})
		}
	}

	d.SetId("groups")
	_ = d.Set("total_affected", total)
	_ = d.Set("groups", items)
	return nil
}
