package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceLogtest runs Wazuh logtest via PUT /logtest and ends the session via
// DELETE /logtest/sessions/{token}.
func resourceLogtest() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceLogtestCreate,
		ReadContext:   resourceLogtestRead,
		UpdateContext: resourceLogtestNoop,
		DeleteContext: resourceLogtestDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceLogtestImport,
		},

		Schema: map[string]*schema.Schema{
			"log_format": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Log format for logtest (e.g. syslog, json, eventchannel, command, etc.).",
			},
			"location": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Location string (path) used by logtest.",
			},
			"event": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Event/log line to evaluate.",
			},
			"token": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Logtest session token. If omitted, a new session is created by Wazuh.",
			},
			"alert": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the event raised an alert.",
			},
			"codemsg": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Numeric code returned by logtest (e.g. 1 for no alert, 0 for success, etc.).",
			},
			"messages": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "List of diagnostic messages returned by logtest.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"output": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Raw JSON output object from logtest, serialized as a string.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when logtest was executed.",
			},
		},
	}
}

func resourceLogtestCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	reqBody := wasabi.NewLogtestRequest(
		d.Get("log_format").(string),
		d.Get("location").(string),
		d.Get("event").(string),
	)
	if v, ok := d.GetOk("token"); ok {
		if tokenStr := v.(string); tokenStr != "" {
			reqBody.SetToken(tokenStr)
		}
	}

	_, httpResp, err := client.API.LogtestAPI.
		ApiControllersLogtestControllerRunLogtestTool(ctx).
		LogtestRequest(*reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError("run logtest", httpResp, err))
	}

	var result struct {
		Error int `json:"error"`
		Data  struct {
			Messages []string               `json:"messages"`
			Token    string                 `json:"token"`
			Output   map[string]interface{} `json:"output"`
			Alert    bool                   `json:"alert"`
			Codemsg  int                    `json:"codemsg"`
		} `json:"data"`
	}
	if httpResp != nil && httpResp.Body != nil {
		body, readErr := io.ReadAll(httpResp.Body)
		if readErr != nil {
			return diag.FromErr(readErr)
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return diag.Errorf("failed to parse logtest response: %v (body: %s)", err, string(body))
		}
		if result.Error != 0 {
			return diag.Errorf("Wazuh logtest returned error: %s", string(body))
		}
	}

	var outputJSON string
	if result.Data.Output != nil {
		if b, err := json.Marshal(result.Data.Output); err == nil {
			outputJSON = string(b)
		}
	}

	_ = d.Set("token", result.Data.Token)
	_ = d.Set("messages", result.Data.Messages)
	_ = d.Set("alert", result.Data.Alert)
	_ = d.Set("codemsg", result.Data.Codemsg)
	_ = d.Set("output", outputJSON)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	if result.Data.Token != "" {
		d.SetId(result.Data.Token)
	} else {
		d.SetId(fmt.Sprintf("logtest-%d", time.Now().Unix()))
	}

	return diags
}

func resourceLogtestRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceLogtestNoop(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceLogtestDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	token := d.Id()
	if token == "" {
		d.SetId("")
		return diags
	}

	_, httpResp, err := client.API.LogtestAPI.
		ApiControllersLogtestControllerEndLogtestSession(ctx, token).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		return diag.FromErr(apiError(fmt.Sprintf("delete logtest session '%s'", token), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceLogtestImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	if err := d.Set("token", d.Id()); err != nil {
		return nil, fmt.Errorf("failed to set token during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
