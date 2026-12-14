package internal

import (
	"context"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceManagerRestart restarts the Wazuh manager via PUT /manager/restart.
func resourceManagerRestart() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceManagerRestartCreate,
		ReadContext:   resourceManagerRestartRead,
		DeleteContext: resourceManagerRestartDelete,

		Schema: map[string]*schema.Schema{
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after sending the restart request.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of managers/nodes affected by the restart request.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of managers/nodes where the restart request failed.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the restart request was sent.",
			},
		},
	}
}

func resourceManagerRestartCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	_, httpResp, err := client.API.ManagerAPI.ApiControllersManagerControllerPutRestart(ctx).Execute()
	env, envErr := readActionEnvelope("restart Wazuh manager", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while restarting manager: %s", env.Error, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)

	now := time.Now().UTC()
	_ = d.Set("timestamp", now.Format(time.RFC3339))
	d.SetId("manager-restart-" + now.Format("20060102T150405Z"))
	return diags
}

func resourceManagerRestartRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceManagerRestartDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}
