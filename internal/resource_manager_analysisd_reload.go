package internal

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceManagerAnalysisdReload reloads analysisd on the local/master manager
// via PUT /manager/analysisd/reload (Wazuh 4.14+).
func resourceManagerAnalysisdReload() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceManagerAnalysisdReloadCreate,
		ReadContext:   resourceManagerAnalysisdReloadRead,
		DeleteContext: resourceManagerAnalysisdReloadDelete,

		Schema: map[string]*schema.Schema{
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Response message from Wazuh after reloading analysisd.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of managers where analysisd reload succeeded.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of managers where analysisd reload failed.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the reload request was sent.",
			},
		},
	}
}

func resourceManagerAnalysisdReloadCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	_, httpResp, err := client.API.ManagerAPI.ApiControllersManagerControllerPutReloadAnalysisd(ctx).Execute()
	env, envErr := readActionEnvelope("reload manager analysisd", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while reloading manager analysisd: %s", env.Error, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("manager-analysisd-reload-%d", time.Now().Unix()))
	return diags
}

func resourceManagerAnalysisdReloadRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceManagerAnalysisdReloadDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
