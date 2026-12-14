package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceGroupConfiguration manages Wazuh group agent.conf XML via
// /groups/{group_id}/configuration.
func resourceGroupConfiguration() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceGroupConfigurationCreate,
		ReadContext:   resourceGroupConfigurationRead,
		UpdateContext: resourceGroupConfigurationUpdate,
		DeleteContext: resourceGroupConfigurationDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceGroupConfigurationImport,
		},

		Schema: map[string]*schema.Schema{
			"group_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh group ID (group name).",
			},
			"configuration_xml": {
				Type:             schema.TypeString,
				Required:         true,
				DiffSuppressFunc: suppressTrimmedLinesDiff,
				Description:      "Full XML configuration for the group (content of agent.conf).",
			},
		},
	}
}

func resourceGroupConfigurationCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceGroupConfigurationUpdate(ctx, d, meta)
}

func resourceGroupConfigurationUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	groupID := d.Get("group_id").(string)
	xmlData := d.Get("configuration_xml").(string)

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/groups/"+url.PathEscape(groupID)+"/configuration",
		nil,
		"application/xml",
		[]byte(xmlData),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to update configuration for group '%s': status %d, body: %s", groupID, status, string(body))
	}

	var result struct {
		Message string `json:"message"`
		Error   int    `json:"error"`
	}
	_ = json.Unmarshal(body, &result)
	if result.Error != 0 {
		return diag.Errorf("API error updating group configuration '%s': %s", groupID, string(body))
	}

	d.SetId(groupID)
	return diags
}

func resourceGroupConfigurationRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	groupID := d.Id()
	query := url.Values{}
	query.Set("raw", "true")

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/groups/"+url.PathEscape(groupID)+"/files/agent.conf",
		query,
		"",
		nil,
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if isRawNotFound(status, body) {
		d.SetId("")
		return diags
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to read group configuration '%s': status %d, body: %s", groupID, status, string(body))
	}

	_ = d.Set("configuration_xml", string(body))
	_ = d.Set("group_id", groupID)
	return diags
}

func resourceGroupConfigurationDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}

func resourceGroupConfigurationImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	groupID := d.Id()
	if err := d.Set("group_id", groupID); err != nil {
		return nil, fmt.Errorf("failed to set group_id during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
