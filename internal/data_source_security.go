package internal

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceUsers queries Wazuh RBAC users via GET /security/users.
func dataSourceUsers() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceUsersRead,
		Schema: map[string]*schema.Schema{
			"user_ids": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "Filter by specific numeric user IDs.",
			},
			"username": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter for an exact username match.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across user fields.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of users to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching users.",
			},
			"users": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh users.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id":           {Type: schema.TypeInt, Computed: true, Description: "Numeric user ID."},
						"username":     {Type: schema.TypeString, Computed: true, Description: "Username."},
						"allow_run_as": {Type: schema.TypeBool, Computed: true, Description: "Whether the user is allowed to log in using authorization context (run_as)."},
						"roles": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "Role IDs assigned to the user.",
						},
					},
				},
			},
		},
	}
}

func dataSourceUsersRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.SecurityAPI.ApiControllersSecurityControllerGetUsers(ctx)
	if v, ok := d.GetOk("user_ids"); ok {
		if ids := expandIntListAsStrings(v.([]interface{})); len(ids) > 0 {
			req = req.UserIds(ids)
		}
	}
	exactUsername := strings.TrimSpace(d.Get("username").(string))
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	} else if exactUsername != "" {
		req = req.Search(exactUsername)
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("users")
			_ = d.Set("total_affected", 0)
			_ = d.Set("users", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list users", httpResp, err))
	}

	items := make([]interface{}, 0)
	if res != nil && res.Data != nil {
		for _, u := range res.Data.GetAffectedItems() {
			if exactUsername != "" && u.GetUsername() != exactUsername {
				continue
			}
			items = append(items, map[string]interface{}{
				"id":           int(u.GetId()),
				"username":     u.GetUsername(),
				"allow_run_as": u.GetAllowRunAs(),
				"roles":        int32SliceToInterfaces(u.GetRoles()),
			})
		}
	}

	d.SetId("users")
	_ = d.Set("total_affected", len(items))
	_ = d.Set("users", items)
	return nil
}

// dataSourceRoles queries Wazuh RBAC roles via GET /security/roles.
func dataSourceRoles() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceRolesRead,
		Schema: map[string]*schema.Schema{
			"role_ids": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "Filter by specific numeric role IDs.",
			},
			"name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter for an exact role name match.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across role fields.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of roles to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching roles.",
			},
			"roles": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh roles.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id":   {Type: schema.TypeInt, Computed: true, Description: "Numeric role ID."},
						"name": {Type: schema.TypeString, Computed: true, Description: "Role name."},
						"policies": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "Policy IDs attached to the role.",
						},
						"rules": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "Security rule IDs attached to the role.",
						},
						"users": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "User IDs assigned to the role.",
						},
					},
				},
			},
		},
	}
}

func dataSourceRolesRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.SecurityAPI.ApiControllersSecurityControllerGetRoles(ctx)
	if v, ok := d.GetOk("role_ids"); ok {
		if ids := expandIntListAsStrings(v.([]interface{})); len(ids) > 0 {
			req = req.RoleIds(ids)
		}
	}
	exactName := strings.TrimSpace(d.Get("name").(string))
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	} else if exactName != "" {
		req = req.Search(exactName)
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("roles")
			_ = d.Set("total_affected", 0)
			_ = d.Set("roles", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list roles", httpResp, err))
	}

	items := make([]interface{}, 0)
	if res != nil && res.Data != nil {
		for _, r := range res.Data.GetAffectedItems() {
			if exactName != "" && r.GetName() != exactName {
				continue
			}
			items = append(items, map[string]interface{}{
				"id":       int(r.GetId()),
				"name":     r.GetName(),
				"policies": intSliceToInterfaces(extractAdditionalIntSlice(r.AdditionalProperties, "policies")),
				"rules":    intSliceToInterfaces(extractAdditionalIntSlice(r.AdditionalProperties, "rules")),
				"users":    intSliceToInterfaces(extractAdditionalIntSlice(r.AdditionalProperties, "users")),
			})
		}
	}

	d.SetId("roles")
	_ = d.Set("total_affected", len(items))
	_ = d.Set("roles", items)
	return nil
}

// dataSourcePolicies queries Wazuh RBAC policies via GET /security/policies.
func dataSourcePolicies() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourcePoliciesRead,
		Schema: map[string]*schema.Schema{
			"policy_ids": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "Filter by specific numeric policy IDs.",
			},
			"name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter for an exact policy name match.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across policy fields.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of policies to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching policies.",
			},
			"policies": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh policies.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id":     {Type: schema.TypeInt, Computed: true, Description: "Numeric policy ID."},
						"name":   {Type: schema.TypeString, Computed: true, Description: "Policy name."},
						"policy": {Type: schema.TypeString, Computed: true, Description: "JSON-encoded policy definition."},
						"roles": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "Role IDs using this policy.",
						},
					},
				},
			},
		},
	}
}

func dataSourcePoliciesRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.SecurityAPI.ApiControllersSecurityControllerGetPolicies(ctx)
	if v, ok := d.GetOk("policy_ids"); ok {
		if ids := expandIntListAsStrings(v.([]interface{})); len(ids) > 0 {
			req = req.PolicyIds(ids)
		}
	}
	exactName := strings.TrimSpace(d.Get("name").(string))
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	} else if exactName != "" {
		req = req.Search(exactName)
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("policies")
			_ = d.Set("total_affected", 0)
			_ = d.Set("policies", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list policies", httpResp, err))
	}

	items := make([]interface{}, 0)
	if res != nil && res.Data != nil {
		for _, item := range res.Data.GetAffectedItems() {
			p := item.PoliciesResponse
			if p == nil {
				continue
			}
			if exactName != "" && p.GetName() != exactName {
				continue
			}
			policyJSON := ""
			if p.Policy != nil {
				if b, err := json.Marshal(p.Policy); err == nil {
					policyJSON = string(b)
				}
			}
			items = append(items, map[string]interface{}{
				"id":     int(p.GetId()),
				"name":   p.GetName(),
				"policy": policyJSON,
				"roles":  intSliceToInterfaces(extractAdditionalIntSlice(p.AdditionalProperties, "roles")),
			})
		}
	}

	d.SetId("policies")
	_ = d.Set("total_affected", len(items))
	_ = d.Set("policies", items)
	return nil
}

// dataSourceSecurityRules queries Wazuh RBAC security rules via GET /security/rules.
func dataSourceSecurityRules() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceSecurityRulesRead,
		Schema: map[string]*schema.Schema{
			"rule_ids": {
				Type:        schema.TypeList,
				Optional:    true,
				Elem:        &schema.Schema{Type: schema.TypeInt},
				Description: "Filter by specific numeric security rule IDs.",
			},
			"name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Filter for an exact security rule name match.",
			},
			"search": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Search substring across security rule fields.",
			},
			"limit": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     500,
				Description: "Maximum number of security rules to return.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Total number of matching security rules.",
			},
			"security_rules": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "Matching Wazuh security rules.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id":   {Type: schema.TypeInt, Computed: true, Description: "Numeric security rule ID."},
						"name": {Type: schema.TypeString, Computed: true, Description: "Security rule name."},
						"rule": {Type: schema.TypeString, Computed: true, Description: "JSON-encoded security rule body."},
						"roles": {
							Type:        schema.TypeList,
							Computed:    true,
							Elem:        &schema.Schema{Type: schema.TypeInt},
							Description: "Role IDs linked to this security rule.",
						},
					},
				},
			},
		},
	}
}

func dataSourceSecurityRulesRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)

	req := client.API.SecurityAPI.ApiControllersSecurityControllerGetRules(ctx)
	if v, ok := d.GetOk("rule_ids"); ok {
		if ids := expandIntListAsStrings(v.([]interface{})); len(ids) > 0 {
			req = req.RuleIds(ids)
		}
	}
	exactName := strings.TrimSpace(d.Get("name").(string))
	if v, ok := d.GetOk("search"); ok {
		req = req.Search(v.(string))
	} else if exactName != "" {
		req = req.Search(exactName)
	}
	if v, ok := d.GetOk("limit"); ok {
		req = req.Limit(int32(v.(int)))
	}

	res, httpResp, err := req.Execute()
	if err != nil {
		if isNotFoundResponse(httpResp, err) {
			d.SetId("security_rules")
			_ = d.Set("total_affected", 0)
			_ = d.Set("security_rules", []interface{}{})
			return nil
		}
		return diag.FromErr(apiError("list security rules", httpResp, err))
	}

	items := make([]interface{}, 0)
	if res != nil && res.Data != nil {
		for _, r := range res.Data.GetAffectedItems() {
			if exactName != "" && r.GetName() != exactName {
				continue
			}
			ruleJSON := ""
			if r.Rule != nil {
				if b, err := json.Marshal(r.Rule); err == nil {
					ruleJSON = string(b)
				}
			}
			items = append(items, map[string]interface{}{
				"id":    int(r.GetId()),
				"name":  r.GetName(),
				"rule":  ruleJSON,
				"roles": intSliceToInterfaces(extractAdditionalIntSlice(r.AdditionalProperties, "roles")),
			})
		}
	}

	d.SetId("security_rules")
	_ = d.Set("total_affected", len(items))
	_ = d.Set("security_rules", items)
	return nil
}
