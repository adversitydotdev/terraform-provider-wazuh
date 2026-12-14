package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceNodeRestart restarts Wazuh cluster nodes via PUT /cluster/restart.
func resourceNodeRestart() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceNodeRestartCreate,
		ReadContext:   resourceNodeRestartRead,
		UpdateContext: resourceNodeRestartNoop,
		DeleteContext: resourceNodeRestartNoop,

		Importer: &schema.ResourceImporter{
			StateContext: resourceNodeRestartImport,
		},

		Schema: map[string]*schema.Schema{
			"nodes_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "List of node IDs to restart. If empty, all nodes in the cluster will be restarted.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Response message from Wazuh after sending the restart request.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of nodes for which restart was requested.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of nodes where restart request failed.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the restart request was sent.",
			},
		},
	}
}

func resourceNodeRestartCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	nodes := expandStringList(d.Get("nodes_list").([]interface{}))
	req := client.API.ClusterAPI.ApiControllersClusterControllerPutRestart(ctx)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope("restart cluster nodes", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while restarting nodes: %s", env.Error, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("node-restart-%d", time.Now().Unix()))
	return diags
}

func resourceNodeRestartRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceNodeRestartNoop(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceNodeRestartImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	return []*schema.ResourceData{d}, nil
}
