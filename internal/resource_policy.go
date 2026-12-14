package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourcePolicy manages Wazuh policies via:
//   - POST   /security/policies
//   - GET    /security/policies
//   - PUT    /security/policies/{policy_id}
//   - DELETE /security/policies
func resourcePolicy() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourcePolicyCreate,
		ReadContext:   resourcePolicyRead,
		UpdateContext: resourcePolicyUpdate,
		DeleteContext: resourcePolicyDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourcePolicyImport,
		},

		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Policy name (≤ 64 characters). Should be unique to allow reliable lookup on creation.",
			},
			"policy": {
				Type:             schema.TypeString,
				Required:         true,
				DiffSuppressFunc: suppressEquivalentJSON,
				Description:      "JSON-encoded policy definition as expected by Wazuh (e.g. via jsonencode()).",
			},
			"policy_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Numeric Wazuh policy ID as returned by the Wazuh API.",
			},
		},
	}
}

func resourcePolicyCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	name := strings.TrimSpace(d.Get("name").(string))
	if name == "" {
		return diag.Errorf("name must not be empty")
	}

	policyStr := strings.TrimSpace(d.Get("policy").(string))
	if policyStr == "" {
		return diag.Errorf("policy must not be empty (JSON string expected)")
	}

	var policyObj wasabi.PoliciesRequestPolicy
	if err := json.Unmarshal([]byte(policyStr), &policyObj); err != nil {
		return diag.Errorf("invalid policy JSON: %v", err)
	}

	reqBody := *wasabi.NewPoliciesRequest(name, policyObj)
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerAddPolicy(ctx).
		PoliciesRequest(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create Wazuh policy '%s'", name), httpResp, err))
	}

	policyID := ""
	if res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
		item := res.Data.GetAffectedItems()[0]
		if item.PoliciesResponse != nil && item.PoliciesResponse.GetId() > 0 {
			policyID = strconv.Itoa(int(item.PoliciesResponse.GetId()))
		} else if item.Int32 != nil && *item.Int32 > 0 {
			policyID = strconv.Itoa(int(*item.Int32))
		}
	}
	if policyID == "" {
		var diags diag.Diagnostics
		policyID, diags = lookupPolicyIDByName(ctx, client, name)
		if diags.HasError() {
			return diags
		}
	}

	d.SetId(policyID)
	_ = d.Set("policy_id", policyID)
	return resourcePolicyRead(ctx, d, meta)
}

func resourcePolicyRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetPolicies(ctx).
		PolicyIds([]string{id}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read Wazuh policy '%s'", id), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 || res.Data.GetAffectedItems()[0].PoliciesResponse == nil {
		d.SetId("")
		return diags
	}

	item := res.Data.GetAffectedItems()[0].PoliciesResponse
	policyIDStr := strconv.Itoa(int(item.GetId()))
	d.SetId(policyIDStr)
	_ = d.Set("policy_id", policyIDStr)
	_ = d.Set("name", item.GetName())

	if item.Policy != nil {
		if b, err := json.Marshal(item.Policy); err == nil {
			_ = d.Set("policy", string(b))
		}
	}

	return diags
}

func resourcePolicyUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diag.Errorf("cannot update Wazuh policy: missing ID")
	}

	reqBody := *wasabi.NewPoliciesRequestNoRequired()
	hasChanges := false

	if d.HasChange("name") {
		name := strings.TrimSpace(d.Get("name").(string))
		if name == "" {
			return diag.Errorf("name must not be empty")
		}
		reqBody.SetName(name)
		hasChanges = true
	}

	if d.HasChange("policy") {
		policyStr := strings.TrimSpace(d.Get("policy").(string))
		if policyStr == "" {
			return diag.Errorf("policy must not be empty (JSON string expected)")
		}
		var policyObj wasabi.PoliciesRequestPolicy
		if err := json.Unmarshal([]byte(policyStr), &policyObj); err != nil {
			return diag.Errorf("invalid policy JSON: %v", err)
		}
		reqBody.SetPolicy(policyObj)
		hasChanges = true
	}

	if !hasChanges {
		return resourcePolicyRead(ctx, d, meta)
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerUpdatePolicy(ctx, id).
		PoliciesRequestNoRequired(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("update Wazuh policy '%s'", id), httpResp, err))
	}

	return resourcePolicyRead(ctx, d, meta)
}

func resourcePolicyDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemovePolicies(ctx).
		PolicyIds([]string{id}).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete Wazuh policy '%s'", id), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}

func resourcePolicyImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	id := strings.TrimSpace(d.Id())
	if id == "" {
		return nil, fmt.Errorf("import ID (policy_id) must not be empty")
	}
	_ = d.Set("policy_id", id)
	return []*schema.ResourceData{d}, nil
}

func lookupPolicyIDByName(ctx context.Context, client *APIClient, name string) (string, diag.Diagnostics) {
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetPolicies(ctx).
		Search(name).
		Limit(100).
		Execute()
	if err != nil {
		return "", diag.FromErr(apiError(fmt.Sprintf("lookup Wazuh policy '%s'", name), httpResp, err))
	}
	if res == nil || res.Data == nil {
		return "", diag.Errorf("could not find Wazuh policy with name '%s'", name)
	}

	var matched []int32
	for _, item := range res.Data.GetAffectedItems() {
		if item.PoliciesResponse != nil && item.PoliciesResponse.GetName() == name {
			matched = append(matched, item.PoliciesResponse.GetId())
		}
	}
	if len(matched) == 0 {
		return "", diag.Errorf("could not find Wazuh policy with exact name '%s' after creation", name)
	}
	if len(matched) > 1 {
		return "", diag.Errorf("found multiple Wazuh policies with name '%s' (%v); please ensure policy names are unique", name, matched)
	}
	return strconv.Itoa(int(matched[0])), nil
}
