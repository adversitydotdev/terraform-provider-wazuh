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

// resourceDecoder manages Wazuh decoder files via /decoders/files/{filename}.
func resourceDecoder() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceDecoderCreate,
		ReadContext:   resourceDecoderRead,
		UpdateContext: resourceDecoderUpdate,
		DeleteContext: resourceDecoderDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceDecoderImport,
		},

		Schema: map[string]*schema.Schema{
			"filename": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Decoder XML filename (e.g. 'local_decoder.xml'). Only the filename, no absolute path.",
			},
			"relative_dirname": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "Optional relative directory name where the decoder resides (e.g. 'decoders/local'). Maps to 'relative_dirname' query parameter.",
			},
			"content": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Full XML content of the decoder file.",
			},
			"overwrite": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Whether to overwrite the file if it already exists. Maps to 'overwrite' query parameter.",
			},
		},
	}
}

func resourceDecoderCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceDecoderPut(ctx, d, meta)
}

func resourceDecoderUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceDecoderPut(ctx, d, meta)
}

func resourceDecoderPut(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Get("filename").(string)
	content := d.Get("content").(string)
	overwrite := d.Get("overwrite").(bool)
	relativeDir := d.Get("relative_dirname").(string)

	query := url.Values{}
	query.Set("overwrite", strconv.FormatBool(overwrite))
	if relativeDir != "" {
		query.Set("relative_dirname", relativeDir)
	}

	respBody, status, err := client.doRawRequest(
		ctx,
		http.MethodPut,
		"/decoders/files/"+url.PathEscape(filename),
		query,
		"application/octet-stream",
		[]byte(content),
	)
	if err != nil {
		return diag.FromErr(err)
	}
	if status < 200 || status >= 300 {
		return diag.Errorf("failed to upload decoder file '%s': status %d, body: %s", filename, status, string(respBody))
	}
	if err := checkRawEnvelopeError(fmt.Sprintf("upload decoder file '%s'", filename), respBody); err != nil {
		return diag.FromErr(err)
	}

	d.SetId(filename)
	return diags
}

func resourceDecoderRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	relativeDir := d.Get("relative_dirname").(string)

	query := url.Values{}
	query.Set("raw", "true")
	if relativeDir != "" {
		query.Set("relative_dirname", relativeDir)
	}

	body, status, err := client.doRawRequest(
		ctx,
		http.MethodGet,
		"/decoders/files/"+url.PathEscape(filename),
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
		return diag.Errorf("failed to read decoder file '%s': status %d, body: %s", filename, status, string(body))
	}

	_ = d.Set("content", string(body))
	_ = d.Set("filename", filename)
	return diags
}

func resourceDecoderDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	filename := d.Id()
	req := client.API.DecodersAPI.ApiControllersDecoderControllerDeleteFile(ctx, filename)
	if relativeDir := d.Get("relative_dirname").(string); relativeDir != "" {
		req = req.RelativeDirname(relativeDir)
	}

	_, httpResp, err := req.Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		return diag.FromErr(apiError(fmt.Sprintf("delete decoder file '%s'", filename), httpResp, err))
	}

	d.SetId("")
	return diags
}

func resourceDecoderImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	filename := d.Id()
	if err := d.Set("filename", filename); err != nil {
		return nil, fmt.Errorf("failed to set filename during import: %s", err)
	}
	return []*schema.ResourceData{d}, nil
}
