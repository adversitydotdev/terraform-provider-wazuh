package internal

import (
	"context"
	"fmt"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceEvent ingests security events into Wazuh via POST /events.
func resourceEvent() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceEventCreate,
		ReadContext:   resourceEventRead,
		UpdateContext: resourceEventNoop,
		DeleteContext: resourceEventNoop,

		Importer: &schema.ResourceImporter{
			StateContext: resourceEventImport,
		},

		Schema: map[string]*schema.Schema{
			"events": {
				Type:        schema.TypeList,
				Required:    true,
				Description: "List of events to ingest. Each element is a string (plain text or JSON string). Max 100 events per request.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Human-readable description returned by Wazuh after ingesting events.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of events successfully forwarded to analysisd.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of events that failed to be forwarded.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the events were ingested.",
			},
		},
	}
}

func resourceEventCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	events := expandStringList(d.Get("events").([]interface{}))
	reqBody := *wasabi.NewApiControllersEventControllerForwardEventRequest(events)

	_, httpResp, err := client.API.EventsAPI.
		ApiControllersEventControllerForwardEvent(ctx).
		ApiControllersEventControllerForwardEventRequest(reqBody).
		Execute()
	env, envErr := readActionEnvelope("ingest events", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while ingesting events: %s", env.Error, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("total_failed", env.Data.TotalFailed)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("events-%d", time.Now().Unix()))
	return diags
}

func resourceEventRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceEventNoop(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceEventImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	return []*schema.ResourceData{d}, nil
}
