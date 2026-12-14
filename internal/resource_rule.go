package internal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceRule manages a Wazuh ruleset file via:
//   - PUT    /rules/files/{filename}
//   - GET    /rules/files/{filename}?raw=true
//   - DELETE /rules/files/{filename}
func resourceRule() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRuleCreate,
		ReadContext:   resourceRuleRead,
		UpdateContext: resourceRuleUpdate,
		DeleteContext: resourceRuleDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceRuleImport,
		},

		Schema: map[string]*schema.Schema{
			"filename": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Name of the rules file (e.g. 'local_rules.xml').",
			},
			"content": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Full XML content of the Wazuh rules file.",
			},
			"relative_dirname": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Optional relative directory under the Wazuh rules path (e.g. 'rules').",
			},
			"overwrite": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Whether to overwrite an existing rules file with the same name.",
			},
		},
	}
}

func resourceRuleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return upsertRule(ctx, d, meta)
}

func resourceRuleUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return upsertRule(ctx, d, meta)
}

func upsertRule(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Get("filename").(string)
	content := d.Get("content").(string)
	overwrite := d.Get("overwrite").(bool)

	query := url.Values{}
	query.Set("overwrite", strconv.FormatBool(overwrite))
	if v, ok := d.GetOk("relative_dirname"); ok && v.(string) != "" {
		query.Set("relative_dirname", v.(string))
	}

	respBody, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/rules/files/"+url.PathEscape(filename),
		query,
		"application/octet-stream",
		[]byte(content),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to upload rules file '%s': status %d, body: %s", filename, status, string(respBody))
	}
	if err := checkRawEnvelopeError(fmt.Sprintf("upload rules file '%s'", filename), respBody); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(filename)
	return diags
}

func resourceRuleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	query := url.Values{}
	query.Set("raw", "true")
	if v, ok := d.GetOk("relative_dirname"); ok && v.(string) != "" {
		query.Set("relative_dirname", v.(string))
	}

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/rules/files/"+url.PathEscape(filename),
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
		return diag.Errorf("failed to read rules file '%s': status %d, body: %s", filename, status, string(body))
	}

	_ = d.Set("content", string(body))
	_ = d.Set("filename", filename)
	return diags
}

func resourceRuleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	req := client.API.RulesAPI.ApiControllersRuleControllerDeleteFile(ctx, filename)
	if v, ok := d.GetOk("relative_dirname"); ok && v.(string) != "" {
		req = req.RelativeDirname(v.(string))
	}

	_, httpResp, err := req.Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		return diag.FromErr(apiError(fmt.Sprintf("delete rules file '%s'", filename), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceRuleImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	filename := d.Id()
	if err := d.Set("filename", filename); err != nil {
		return nil, fmt.Errorf("failed to set filename during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
