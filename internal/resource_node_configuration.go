package internal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceNodeConfiguration manages Wazuh node configuration via
// /cluster/{node_id}/configuration.
func resourceNodeConfiguration() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceNodeConfigurationCreate,
		ReadContext:   resourceNodeConfigurationRead,
		UpdateContext: resourceNodeConfigurationUpdate,
		DeleteContext: resourceNodeConfigurationDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceNodeConfigurationImport,
		},

		Schema: map[string]*schema.Schema{
			"node_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Cluster node name (node_id) whose configuration is managed.",
			},
			"configuration_xml": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Full XML content of the node ossec.conf.",
			},
		},
	}
}

func resourceNodeConfigurationCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceNodeConfigurationPut(ctx, d, meta)
}

func resourceNodeConfigurationUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceNodeConfigurationPut(ctx, d, meta)
}

func resourceNodeConfigurationPut(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	nodeID := d.Get("node_id").(string)
	xmlData := d.Get("configuration_xml").(string)

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/cluster/"+url.PathEscape(nodeID)+"/configuration",
		nil,
		"application/octet-stream",
		[]byte(xmlData),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to update configuration for node '%s': status %d, body: %s", nodeID, status, string(body))
	}
	if err := checkRawEnvelopeError(fmt.Sprintf("update configuration for node '%s'", nodeID), body); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(nodeID)
	return diags
}

func resourceNodeConfigurationRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	nodeID := d.Id()
	query := url.Values{}
	query.Set("raw", "true")

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/cluster/"+url.PathEscape(nodeID)+"/configuration",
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
		return diag.Errorf("failed to read configuration for node '%s': status %d, body: %s", nodeID, status, string(body))
	}

	_ = d.Set("configuration_xml", string(body))
	_ = d.Set("node_id", nodeID)
	return diags
}

func resourceNodeConfigurationDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}

func resourceNodeConfigurationImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	nodeID := d.Id()
	if err := d.Set("node_id", nodeID); err != nil {
		return nil, fmt.Errorf("failed to set node_id during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
