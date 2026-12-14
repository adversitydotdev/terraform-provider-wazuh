package internal

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceRules queries Wazuh rules via GET /rules.
func dataSourceRules() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceRulesRead,
		Schema: map[string]*schema.Schema{
			"rule_ids": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "Filter by specific numeric rule IDs.",
			},
			"filename": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by rule filenames.",
			},
			"group":  {Type: schema.TypeString, Optional: true, Description: "Filter by rule group."},
			"level":  {Type: schema.TypeString, Optional: true, Description: "Filter by rule level or range (e.g. '10' or '7-12')."},
			"status": {Type: schema.TypeString, Optional: true, Description: "Filter by status (enabled, disabled, all)."},
			"search": {Type: schema.TypeString, Optional: true, Description: "Search substring across rule fields."},
			"q":      {Type: schema.TypeString, Optional: true, Description: "Wazuh query expression."},
			"limit":  {Type: schema.TypeInt, Optional: true, Default: 500, Description: "Maximum number of rules to return."},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching rules.",
			},
			"rules": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh rules.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id":               {Type: schema.TypeInt, Computed: true, Description: "Rule ID."},
						"filename":         {Type: schema.TypeString, Computed: true, Description: "Rule file name."},
						"relative_dirname": {Type: schema.TypeString, Computed: true, Description: "Relative directory containing the rule file."},
						"description":      {Type: schema.TypeString, Computed: true, Description: "Rule description."},
						"level":            {Type: schema.TypeInt, Computed: true, Description: "Rule alert level."},
						"status":           {Type: schema.TypeString, Computed: true, Description: "Rule status (enabled/disabled)."},
						"groups": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeString},
							Description: "Groups the rule belongs to.",
						},
					},
				},
			},
		},
	}
}

func dataSourceRulesRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.RulesAPI.ApiControllersRuleControllerGetRules(ctx)
	if v, ok := d.GetOk("rule_ids"); ok {
		if ids := expandInt32Slice(v.([]interface{})); len(ids) > 0 {
			req = req.RuleIds(ids)
		}
	}
	if v, ok := d.GetOk("filename"); ok {
		if files := expandStringList(v.([]interface{})); len(files) > 0 {
			req = req.Filename(files)
		}
	}
	if v, ok := d.GetOk("group"); ok {
		req = req.Group(v.(string))
	}
	if v, ok := d.GetOk("level"); ok {
		req = req.Level(v.(string))
	}
	if v, ok := d.GetOk("status"); ok {
		req = req.Status(v.(string))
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
			d.SetId("rules")
			_ = d.Set("total_affected", 0)
			_ = d.Set("rules", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list rules", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, r := range res.Data.GetAffectedItems() {
			groups := make([]interface{}, len(r.Groups))
			for i, g := range r.Groups {
				groups[i] = g
			}
			items = append(items, map[string]interface{}{
				"id":               int(r.GetId()),
				"filename":         r.GetFilename(),
				"relative_dirname": r.GetRelativeDirname(),
				"description":      r.GetDescription(),
				"level":            int(r.GetLevel()),
				"status":           r.GetStatus(),
				"groups":           groups,
			})
		}
	}

	d.SetId("rules")
	_ = d.Set("total_affected", total)
	_ = d.Set("rules", items)
	return nil
}

// dataSourceDecoders queries Wazuh decoders via GET /decoders.
func dataSourceDecoders() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceDecodersRead,
		Schema: map[string]*schema.Schema{
			"decoder_names": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by specific decoder names.",
			},
			"filename": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by decoder filenames.",
			},
			"status": {Type: schema.TypeString, Optional: true, Description: "Filter by status (enabled, disabled, all)."},
			"search": {Type: schema.TypeString, Optional: true, Description: "Search substring across decoder fields."},
			"q":      {Type: schema.TypeString, Optional: true, Description: "Wazuh query expression."},
			"limit":  {Type: schema.TypeInt, Optional: true, Default: 500, Description: "Maximum number of decoders to return."},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching decoders.",
			},
			"decoders": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh decoders.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"name":             {Type: schema.TypeString, Computed: true, Description: "Decoder name."},
						"filename":         {Type: schema.TypeString, Computed: true, Description: "Decoder file name."},
						"relative_dirname": {Type: schema.TypeString, Computed: true, Description: "Relative directory containing the decoder file."},
						"status":           {Type: schema.TypeString, Computed: true, Description: "Decoder status."},
						"position":         {Type: schema.TypeInt, Computed: true, Description: "Decoder position in the file."},
					},
				},
			},
		},
	}
}

func dataSourceDecodersRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.DecodersAPI.ApiControllersDecoderControllerGetDecoders(ctx)
	if v, ok := d.GetOk("decoder_names"); ok {
		if names := expandStringList(v.([]interface{})); len(names) > 0 {
			req = req.DecoderNames(names)
		}
	}
	if v, ok := d.GetOk("filename"); ok {
		if files := expandStringList(v.([]interface{})); len(files) > 0 {
			req = req.Filename(files)
		}
	}
	if v, ok := d.GetOk("status"); ok {
		req = req.Status(v.(string))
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
			d.SetId("decoders")
			_ = d.Set("total_affected", 0)
			_ = d.Set("decoders", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list decoders", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, dec := range res.Data.GetAffectedItems() {
			items = append(items, map[string]interface{}{
				"name":             dec.GetName(),
				"filename":         dec.GetFilename(),
				"relative_dirname": dec.GetRelativeDirname(),
				"status":           dec.GetStatus(),
				"position":         int(dec.GetPosition()),
			})
		}
	}

	d.SetId("decoders")
	_ = d.Set("total_affected", total)
	_ = d.Set("decoders", items)
	return nil
}

// dataSourceCDBLists queries CDB list files via GET /lists/files.
func dataSourceCDBLists() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceCDBListsRead,
		Schema: map[string]*schema.Schema{
			"filename": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "Filter by specific CDB list filenames.",
			},
			"relative_dirname": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter by relative directory name.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across CDB list files.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of CDB list files to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching CDB list files.",
			},
			"lists": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching CDB list files.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"filename":         {Type: schema.TypeString, Computed: true, Description: "CDB list filename."},
						"relative_dirname": {Type: schema.TypeString, Computed: true, Description: "Relative directory containing the CDB list file."},
					},
				},
			},
		},
	}
}

func dataSourceCDBListsRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.ListsAPI.ApiControllersCdbListControllerGetListsFiles(ctx)
	if v, ok := d.GetOk("filename"); ok {
		if files := expandStringList(v.([]interface{})); len(files) > 0 {
			req = req.Filename(files)
		}
	}
	if v, ok := d.GetOk("relative_dirname"); ok {
		req = req.RelativeDirname(v.(string))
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
			d.SetId("cdb_lists")
			_ = d.Set("total_affected", 0)
			_ = d.Set("lists", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list CDB lists", httpResp, err))
	}

	items := make([]interface{}, 0)
	total := 0
	if res != nil && res.Data != nil {
		total = int(res.Data.GetTotalAffectedItems())
		for _, f := range res.Data.GetAffectedItems() {
			items = append(items, map[string]interface{}{
				"filename":         f.GetFilename(),
				"relative_dirname": f.GetRelativeDirname(),
			})
		}
	}

	d.SetId("cdb_lists")
	_ = d.Set("total_affected", total)
	_ = d.Set("lists", items)
	return nil
}
