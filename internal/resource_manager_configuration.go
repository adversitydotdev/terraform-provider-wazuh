package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceManagerConfiguration manages the Wazuh manager configuration (ossec.conf)
// via GET/PUT /manager/configuration.
func resourceManagerConfiguration() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceManagerConfigurationCreate,
		ReadContext:   resourceManagerConfigurationRead,
		UpdateContext: resourceManagerConfigurationUpdate,
		DeleteContext: resourceManagerConfigurationDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceManagerConfigurationImport,
		},

		Schema: map[string]*schema.Schema{
			"configuration_xml": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Full ossec.conf XML content for the Wazuh manager configuration.",
			},
			"last_updated_timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the manager configuration was last updated via Terraform.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh after updating the manager configuration.",
			},
		},
	}
}

func resourceManagerConfigurationCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return upsertManagerConfiguration(ctx, d, meta)
}

func resourceManagerConfigurationUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return upsertManagerConfiguration(ctx, d, meta)
}

func upsertManagerConfiguration(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	configXML := d.Get("configuration_xml").(string)
	respBody, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/manager/configuration",
		nil,
		"application/octet-stream",
		[]byte(configXML),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to update manager configuration: status %d, body: %s", status, string(respBody))
	}

	var result struct {
		Message string `json:"message"`
		Error   int    `json:"error"`
	}
	_ = json.Unmarshal(respBody, &result)
	if result.Error != 0 {
		return diag.Errorf("Wazuh API returned error while updating manager configuration: %s", string(respBody))
	}

	_ = d.Set("message", result.Message)
	_ = d.Set("last_updated_timestamp", time.Now().UTC().Format(time.RFC3339))
	d.SetId("manager")
	return diags
}

func resourceManagerConfigurationRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	query := url.Values{}
	query.Set("raw", "true")

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/manager/configuration",
		query,
		"",
		nil,
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status == http.StatusNotFound {
		d.SetId("")
		return diags
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to read manager configuration: status %d, body: %s", status, string(body))
	}

	_ = d.Set("configuration_xml", string(body))
	if d.Id() == "" {
		d.SetId("manager")
	}
	return diags
}

func resourceManagerConfigurationDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}

func resourceManagerConfigurationImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	d.SetId("manager")
	return []*schema.ResourceData{d}, nil
}
