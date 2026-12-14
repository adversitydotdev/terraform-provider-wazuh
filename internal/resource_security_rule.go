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

// resourceSecurityRule manages Wazuh security rules via:
//   - POST   /security/rules
//   - GET    /security/rules
//   - PUT    /security/rules/{id}
//   - DELETE /security/rules
func resourceSecurityRule() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceSecurityRuleCreate,
		ReadContext:   resourceSecurityRuleRead,
		UpdateContext: resourceSecurityRuleUpdate,
		DeleteContext: resourceSecurityRuleDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceSecurityRuleImport,
		},

		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Security rule name (<= 64 characters).",
			},
			"rule": {
				Type:             schema.TypeString,
				Required:         true,
				DiffSuppressFunc: suppressEquivalentJSON,
				Description:      "JSON-encoded security rule body as expected by the Wazuh API.",
			},
			"rule_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Numeric Wazuh security rule ID.",
			},
		},
	}
}

func resourceSecurityRuleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	name := strings.TrimSpace(d.Get("name").(string))
	if name == "" {
		return diag.Errorf("name must not be empty")
	}

	ruleStr := strings.TrimSpace(d.Get("rule").(string))
	if ruleStr == "" {
		return diag.Errorf("rule must not be empty (JSON string expected)")
	}

	var ruleBody map[string]interface{}
	if err := json.Unmarshal([]byte(ruleStr), &ruleBody); err != nil {
		return diag.Errorf("invalid rule JSON: %v", err)
	}

	reqBody := *wasabi.NewSecurityRulesRequest(name, ruleBody)
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerAddRule(ctx).
		SecurityRulesRequest(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("create Wazuh security rule '%s'", name), httpResp, err))
	}

	ruleID := ""
	if res != nil && res.Data != nil && len(res.Data.GetAffectedItems()) > 0 {
		if id := res.Data.GetAffectedItems()[0].GetId(); id > 0 {
			ruleID = strconv.Itoa(int(id))
		}
	}
	if ruleID == "" {
		var lookupErr error
		ruleID, lookupErr = lookupSecurityRuleIDByName(ctx, client, name)
		if lookupErr != nil {
			return diag.FromErr(lookupErr)
		}
	}

	d.SetId(ruleID)
	_ = d.Set("rule_id", ruleID)
	return resourceSecurityRuleRead(ctx, d, meta)
}

func resourceSecurityRuleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diags
	}

	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetRules(ctx).
		RuleIds([]string{id}).
		Limit(1).
		Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("")
			return diags
		}
		return diag.FromErr(apiError(fmt.Sprintf("read Wazuh security rule '%s'", id), httpResp, err))
	}

	if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
		d.SetId("")
		return diags
	}

	item := res.Data.GetAffectedItems()[0]
	ruleID := strconv.Itoa(int(item.GetId()))
	d.SetId(ruleID)
	_ = d.Set("rule_id", ruleID)
	_ = d.Set("name", item.GetName())
	if item.Rule != nil {
		if b, err := json.Marshal(item.Rule); err == nil {
			_ = d.Set("rule", string(b))
		}
	}

	return diags
}

func resourceSecurityRuleUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diag.Errorf("cannot update Wazuh security rule: missing ID")
	}

	reqBody := *wasabi.NewSecurityRulesRequestNoRequired()
	hasChanges := false

	if d.HasChange("name") {
		name := strings.TrimSpace(d.Get("name").(string))
		if name == "" {
			return diag.Errorf("name must not be empty")
		}
		reqBody.SetName(name)
		hasChanges = true
	}

	if d.HasChange("rule") {
		ruleStr := strings.TrimSpace(d.Get("rule").(string))
		if ruleStr == "" {
			return diag.Errorf("rule must not be empty (JSON string expected)")
		}
		var ruleBody map[string]interface{}
		if err := json.Unmarshal([]byte(ruleStr), &ruleBody); err != nil {
			return diag.Errorf("invalid rule JSON: %v", err)
		}
		reqBody.SetRule(ruleBody)
		hasChanges = true
	}

	if !hasChanges {
		return resourceSecurityRuleRead(ctx, d, meta)
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerUpdateRule(ctx, id).
		SecurityRulesRequestNoRequired(reqBody).
		Execute()
	if err != nil {
		return diag.FromErr(apiError(fmt.Sprintf("update Wazuh security rule '%s'", id), httpResp, err))
	}

	return resourceSecurityRuleRead(ctx, d, meta)
}

func resourceSecurityRuleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	id := strings.TrimSpace(d.Id())
	if id == "" {
		return diags
	}

	_, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerRemoveRules(ctx).
		RuleIds([]string{id}).
		Execute()
	if err != nil && !isNotFoundResponse(httpResp, err) {
		if _, envErr := readActionEnvelope(fmt.Sprintf("delete Wazuh security rule '%s'", id), httpResp, err); envErr != nil {
			return diag.FromErr(envErr)
		}
	}

	d.SetId("")
	return diags
}

func resourceSecurityRuleImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	id := strings.TrimSpace(d.Id())
	if id == "" {
		return nil, fmt.Errorf("import ID (rule_id) must not be empty")
	}
	_ = d.Set("rule_id", id)
	return []*schema.ResourceData{d}, nil
}

func lookupSecurityRuleIDByName(ctx context.Context, client *APIClient, name string) (string, error) {
	res, httpResp, err := client.API.SecurityAPI.
		ApiControllersSecurityControllerGetRules(ctx).
		Search(name).
		Limit(100).
		Execute()
	if err != nil {
		return "", apiError(fmt.Sprintf("lookup Wazuh security rule '%s'", name), httpResp, err)
	}
	if res == nil || res.Data == nil {
		return "", fmt.Errorf("could not find security rule with name '%s'", name)
	}

	var matched []string
	for _, item := range res.Data.GetAffectedItems() {
		if item.GetName() == name {
			matched = append(matched, strconv.Itoa(int(item.GetId())))
		}
	}
	if len(matched) == 0 {
		return "", fmt.Errorf("no security rule found with exact name '%s'", name)
	}
	if len(matched) > 1 {
		return "", fmt.Errorf("multiple security rules found with name '%s'; cannot determine unique rule_id", name)
	}
	return matched[0], nil
}
