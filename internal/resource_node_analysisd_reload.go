package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceNodeAnalysisdReload reloads analysisd on Wazuh cluster nodes via
// PUT /cluster/analysisd/reload.
func resourceNodeAnalysisdReload() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceNodeAnalysisdReloadCreate,
		ReadContext:   resourceNodeAnalysisdReloadRead,
		UpdateContext: resourceNodeAnalysisdReloadNoop,
		DeleteContext: resourceNodeAnalysisdReloadNoop,

		Importer: &schema.ResourceImporter{
			StateContext: resourceNodeAnalysisdReloadImport,
		},

		Schema: map[string]*schema.Schema{
			"nodes_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "List of node IDs to reload analysisd on. If empty, all nodes in the cluster will be targeted.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Response message from Wazuh after sending the reload request.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of nodes where the reload request was sent successfully.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of nodes where the reload request failed.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the reload request was sent.",
			},
		},
	}
}

func resourceNodeAnalysisdReloadCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	nodes := expandStringList(d.Get("nodes_list").([]interface{}))
	req := client.API.ClusterAPI.ApiControllersClusterControllerPutReloadAnalysisd(ctx)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope("reload analysisd on nodes", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while reloading analysisd: %s", env.Error, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("analysisd-reload-%d", time.Now().Unix()))
	return diags
}

func resourceNodeAnalysisdReloadRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceNodeAnalysisdReloadNoop(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceNodeAnalysisdReloadImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	return []*schema.ResourceData{d}, nil
}
