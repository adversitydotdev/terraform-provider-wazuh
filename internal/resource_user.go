package internal

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceUser manages Wazuh API users via:
//   - POST   /security/users               (Create)
//   - GET    /security/users               (Read, list/filter by user_ids)
//   - PUT    /security/users/{id}          (Update password)
//   - PUT    /security/users/{id}/run_as   (Enable/disable allow_run_as)
//   - DELETE /security/users               (Delete by user_ids)
func resourceUser() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceUserCreate,
		ReadContext:   resourceUserRead,
		UpdateContext: resourceUserUpdate,
		DeleteContext: resourceUserDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceUserImport,
		},

		Schema: map[string]*schema.Schema{
			"username": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh API username (4–64 characters).",
			},
			"password": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Password for the Wazuh API user. On update, changing this will rotate the user's password.",
			},
			"allow_run_as": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether the user is allowed to log in using an authorization context (PUT /security/users/{user_id}/run_as).",
			},
			"user_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Numeric Wazuh user ID. This matches the Terraform resource ID.",
			},
		},
	}
}

func resourceUserCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	username := strings.TrimSpace(d.Get("username").(string))
	password := d.Get("password").(string)

	if username == "" {
		return diag.Errorf("username must not be empty")
	}
	if len(username) < 4 || len(username) > 64 {
		return diag.Errorf("username must be between 4 and 64 characters")
	}
	if password == "" {
		return diag.Errorf("password must be provided when creating a Wazuh user")
	}

	reqBody := *wasabi.NewApiControllersSecurityControllerCreateUserRequest(username, password)
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerCreateUser(ctx).
		ApiControllersSecurityControllerCreateUserRequest(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create Wazuh user '%s'", username), httpResp, err))
	}

	userID := ""
	if res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
		if id := res.Data.GetAffectedItems()[0].GetId(); id > 0 {
			userID = strconv.Itoa(int(id))
		}
	}
	if userID == "" {
		var lookupErr error
		userID, lookupErr = findUserIDByUsername(ctx, client, username)
		if lookupErr != nil {
			return diag.FromErr(lookupErr)
		}
	}
	if userID == "" {
		return diag.Errorf("user '%s' created but user_id could not be determined", username)
	}

	d.SetId(userID)
	_ = d.Set("user_id", userID)

	if d.Get("allow_run_as").(bool) {
		_, httpResp, err := client.API.SecurityAPI.
			ApiControllersSecurityControllerEditRunAs(ctx, userID).
			AllowRunAs(true).
			Execute()
		if err != nil {
			return diag.FromErr(apiError(fmt.Sprintf("enable allow_run_as for Wazuh user '%s'", userID), httpResp, err))
		}
	}

	return resourceUserRead(ctx, d, meta)
}

func resourceUserRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetUsers(ctx).
		UserIds([]string{id}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read Wazuh user '%s'", id), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	item := res.Data.GetAffectedItems()[0]
	userID := strconv.Itoa(int(item.GetId()))

	d.SetId(userID)
	_ = d.Set("user_id", userID)
	_ = d.Set("username", item.GetUsername())
	_ = d.Set("allow_run_as", item.GetAllowRunAs())

	return diags
}

func resourceUserUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	id := d.Id()
	if id == "" {
		return diag.Errorf("cannot update Wazuh user: missing ID")
	}

	if d.HasChange("password") {
		newPass := d.Get("password").(string)
		if newPass == "" {
			return diag.Errorf("password cannot be empty when updating Wazuh user")
		}
		reqBody := *wasabi.NewApiControllersSecurityControllerUpdateUserRequest()
		reqBody.SetPassword(newPass)

		_, httpResp, err := client.API.SecurityAPI.
			ApiControllersSecurityControllerUpdateUser(ctx, id).
			ApiControllersSecurityControllerUpdateUserRequest(reqBody).
			Execute()
		if err != nil {
			return diag.FromErr(apiError(fmt.Sprintf("update Wazuh user '%s' password", id), httpResp, err))
		}
	}

	if d.HasChange("allow_run_as") {
		allow := d.Get("allow_run_as").(bool)
		_, httpResp, err := client.API.SecurityAPI.
			ApiControllersSecurityControllerEditRunAs(ctx, id).
			AllowRunAs(allow).
			Execute()
		if err != nil {
			return diag.FromErr(apiError(fmt.Sprintf("update Wazuh user '%s' allow_run_as", id), httpResp, err))
		}
	}

	return resourceUserRead(ctx, d, meta)
}

func resourceUserDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := d.Id()
	if id == "" {
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerDeleteUsers(ctx).
		UserIds([]string{id}).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete Wazuh user '%s'", id), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}

func resourceUserImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	_ = d.Set("user_id", d.Id())
	return []*schema.ResourceData{d}, nil
}

func findUserIDByUsername(ctx context.Context, client *APIClient, username string) (string, error) {
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetUsers(ctx).
		Search(username).
		Limit(100).
		Execute()
	if err != nil {
		return "", apiError(fmt.Sprintf("lookup Wazuh user '%s'", username), httpResp, err)
	}
	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		return "", fmt.Errorf("no users found matching username '%s'", username)
	}

	var matchIDs []string
	for _, item := range res.Data.GetAffectedItems() {
		if item.GetUsername() == username {
			matchIDs = append(matchIDs, strconv.Itoa(int(item.GetId())))
		}
	}
	if len(matchIDs) == 0 {
		return "", fmt.Errorf("no exact user match for username '%s'", username)
	}
	if len(matchIDs) > 1 {
		return "", fmt.Errorf("multiple users found with username '%s'; cannot determine unique user_id", username)
	}
	return matchIDs[0], nil
}
