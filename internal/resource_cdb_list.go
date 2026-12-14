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

// resourceCDBList manages Wazuh CDB list files via /lists/files/{filename}.
func resourceCDBList() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceCDBListCreate,
		ReadContext:   resourceCDBListRead,
		UpdateContext: resourceCDBListUpdate,
		DeleteContext: resourceCDBListDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceCDBListImport,
		},

		Schema: map[string]*schema.Schema{
			"filename": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "CDB list filename (e.g. 'lists/mylist.cdb'). The Wazuh API searches this recursively.",
			},
			"content": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "CDB list file content to upload (plain text).",
			},
			"overwrite": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Whether to overwrite the file if it already exists. Maps to the 'overwrite' query parameter.",
			},
		},
	}
}

func resourceCDBListCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceCDBListPut(ctx, d, meta)
}

func resourceCDBListUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceCDBListPut(ctx, d, meta)
}

func resourceCDBListPut(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Get("filename").(string)
	content := d.Get("content").(string)
	overwrite := d.Get("overwrite").(bool)

	query := url.Values{}
	query.Set("overwrite", strconv.FormatBool(overwrite))

	respBody, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/lists/files/"+url.PathEscape(filename),
		query,
		"application/octet-stream",
		[]byte(content),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to upload CDB list file '%s': status %d, body: %s", filename, status, string(respBody))
	}
	if err := checkRawEnvelopeError(fmt.Sprintf("upload CDB list file '%s'", filename), respBody); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(filename)
	return diags
}

func resourceCDBListRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	query := url.Values{}
	query.Set("raw", "true")

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/lists/files/"+url.PathEscape(filename),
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
		return diag.Errorf("failed to read CDB list file '%s': status %d, body: %s", filename, status, string(body))
	}

	_ = d.Set("content", string(body))
	_ = d.Set("filename", filename)
	return diags
}

func resourceCDBListDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	_, httpResp, err := client.API.ListsAPI.
		ApiControllersCdbListControllerDeleteFile(ctx, filename).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		return diag.FromErr(apiError(fmt.Sprintf("delete CDB list file '%s'", filename), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceCDBListImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	filename := d.Id()
	if err := d.Set("filename", filename); err != nil {
		return nil, fmt.Errorf("failed to set filename during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
