package internal

import (
	"context"
	"encoding/json"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceSecurityConfig manages Wazuh security configuration via:
//   - GET    /security/config
//   - PUT    /security/config
//   - DELETE /security/config
func resourceSecurityConfig() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceSecurityConfigCreate,
		ReadContext:   resourceSecurityConfigRead,
		UpdateContext: resourceSecurityConfigUpdate,
		DeleteContext: resourceSecurityConfigDelete,

		Importer: &schema.ResourceImporter{
			StateContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
				d.SetId("security_config")
				return []*schema.ResourceData{d}, nil
			},
		},

		Schema: map[string]*schema.Schema{
			"auth_token_exp_timeout": {
				Type:        schema.TypeInt,
				Optional:    true,
				Computed:    true,
				Description: "Time in seconds until the JWT token expires (>= 30).",
			},
			"rbac_mode": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "RBAC mode: 'white' or 'black'.",
			},
		},
	}
}

func buildSecurityConfigPayload(d *schema.ResourceData) (wasabi.SecurityConfiguration, bool) {
	cfg := *wasabi.NewSecurityConfiguration()
	hasFields := false

	if v, ok := d.GetOk("auth_token_exp_timeout"); ok {
		timeout := v.(int)
		if timeout > 0 {
			cfg.SetAuthTokenExpTimeout(int32(timeout))
			hasFields = true
		}
	}

	if v, ok := d.GetOk("rbac_mode"); ok {
		mode := v.(string)
		if mode != "" {
			cfg.SetRbacMode(mode)
			hasFields = true
		}
	}

	return cfg, hasFields
}

func resourceSecurityConfigCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	cfg, hasFields := buildSecurityConfigPayload(d)
	if !hasFields {
		d.SetId("security_config")
		return resourceSecurityConfigRead(ctx, d, meta)
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerPutSecurityConfig(ctx).
		SecurityConfiguration(cfg).
		Execute()
	env, envErr := readActionEnvelope("update security config", httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("security config returned error code %d (%s)", env.Error, env.Message)
	}

	// Wazuh revokes all previously issued JWT tokens when security config changes.
	client.InvalidateToken()

	d.SetId("security_config")
	if cfg.HasAuthTokenExpTimeout() {
		_ = d.Set("auth_token_exp_timeout", int(cfg.GetAuthTokenExpTimeout()))
	}
	if cfg.HasRbacMode() {
		_ = d.Set("rbac_mode", cfg.GetRbacMode())
	}

	return nil
}

func resourceSecurityConfigRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetSecurityConfig(ctx).
		Execute()
	if err != nil {
		return diag.FromErr(apiError("read security config", httpResp, err))
	}

	var cfg wasabi.SecurityConfiguration
	if res != nil {
		if rawData, ok := res.AdditionalProperties["data"]; ok {
			if b, err := json.Marshal(rawData); err == nil {
				_ = json.Unmarshal(b, &cfg)
			}
		}
	}

	_ = d.Set("auth_token_exp_timeout", int(cfg.GetAuthTokenExpTimeout()))
	_ = d.Set("rbac_mode", cfg.GetRbacMode())

	if d.Id() == "" {
		d.SetId("security_config")
	}

	return diags
}

func resourceSecurityConfigUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return resourceSecurityConfigCreate(ctx, d, meta)
}

func resourceSecurityConfigDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerDeleteSecurityConfig(ctx).
		Execute()
	if err != nil {
		return diag.FromErr(apiError("restore default security config", httpResp, err))
	}

	// Restoring default security config also revokes previously issued JWTs.
	client.InvalidateToken()

	d.SetId("")
	return diags
}
