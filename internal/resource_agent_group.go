package internal

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceAgentGroup manages assignment of Wazuh agents to groups:
//   - Per-agent mode: PUT/DELETE /agents/{agent_id}/group/{group_id}
//   - Bulk mode:      PUT/DELETE /agents/group
//   - Drift check:    GET /agents (verifies agent membership in group_id)
func resourceAgentGroup() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceAgentGroupCreate,
		ReadContext:   resourceAgentGroupRead,
		DeleteContext: resourceAgentGroupDelete,

		Importer: &schema.ResourceImporter{
			StateContext: resourceAgentGroupImport,
		},

		Schema: map[string]*schema.Schema{
			"agent_id": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "Wazuh agent ID (e.g. \"001\"). If set, per-agent endpoints are used. If omitted, bulk /agents/group endpoints are used.",
			},
			"agents_list": {
				Type:        schema.TypeList,
				Optional:    true,
				ForceNew:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Description: "List of agent IDs for bulk operations via /agents/group. If agent_id is set, this is ignored.",
			},
			"group_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Wazuh group ID (group name) used in the assignment/removal operation.",
			},
			"force_single_group": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				ForceNew:    true,
				Description: "If true, removes the agent(s) from all groups they belong to and assigns them only to the specified group.",
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Message returned by Wazuh about the assignment/removal operation.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of affected items according to the Wazuh API response.",
			},
			"total_failed": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of failed items according to the Wazuh API response.",
			},
			"error_code": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Error code returned by Wazuh (0 = success, >0 indicates partial/failed states).",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "UTC timestamp when the last operation (assign/remove) was performed.",
			},
		},
	}
}

func resourceAgentGroupCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := strings.TrimSpace(d.Get("agent_id").(string))
	groupID := strings.TrimSpace(d.Get("group_id").(string))
	forceSingle := d.Get("force_single_group").(bool)

	if groupID == "" {
		return diag.Errorf("group_id must not be empty")
	}

	var msg string
	var affected, failed, errCode int

	if agentID != "" {
		req := client.API.AgentsAPI.ApiControllersAgentControllerPutAgentSingleGroup(ctx, agentID, groupID)
		if forceSingle {
			req = req.ForceSingleGroup(true)
		}
		_, httpResp, err := req.Execute()
		env, envErr := readActionEnvelope(fmt.Sprintf("assign agent '%s' to group '%s'", agentID, groupID), httpResp, err)
		if envErr != nil {
			return diag.FromErr(envErr)
		}
		msg = env.Message
		affected = env.Data.TotalAffected
		failed = env.Data.TotalFailed
		errCode = env.Error
		if affected == 0 && errCode == 0 {
			affected = 1
		}
		d.SetId(fmt.Sprintf("%s-%s", agentID, groupID))
	} else {
		req := client.API.AgentsAPI.ApiControllersAgentControllerPutMultipleAgentSingleGroup(ctx).GroupId(groupID)
		if v, ok := d.GetOk("agents_list"); ok {
			if ids := expandStringList(v.([]interface{})); len(ids) > 0 {
				req = req.AgentsList(ids)
			}
		}
		if forceSingle {
			req = req.ForceSingleGroup(true)
		}
		_, httpResp, err := req.Execute()
		env, envErr := readActionEnvelope(fmt.Sprintf("assign agents to group '%s'", groupID), httpResp, err)
		if envErr != nil {
			return diag.FromErr(envErr)
		}
		msg = env.Message
		affected = env.Data.TotalAffected
		failed = env.Data.TotalFailed
		errCode = env.Error
		d.SetId(fmt.Sprintf("%s-%s", groupID, time.Now().UTC().Format("20060102T150405Z")))
	}

	_ = d.Set("message", msg)
	_ = d.Set("total_affected", affected)
	_ = d.Set("total_failed", failed)
	_ = d.Set("error_code", errCode)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	return diags
}

// Read checks Wazuh to detect out-of-band removal of the agent(s) from group_id.
func resourceAgentGroupRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	groupID := strings.TrimSpace(d.Get("group_id").(string))
	agentID := strings.TrimSpace(d.Get("agent_id").(string))
	if groupID == "" {
		d.SetId("")
		return diags
	}

	if agentID != "" {
		res, httpResp, err := client.API.AgentsAPI.
			ApiControllersAgentControllerGetAgents(ctx).
			AgentsList([]string{agentID}).
			Execute()
		if err != nil {
			if isNotFoundResponse(httpResp, err) {
				d.SetId("")
				return diags
			}
			return diag.FromErr(apiError(fmt.Sprintf("read agent '%s' group membership", agentID), httpResp, err))
		}
		if res == nil || res.Data == nil || len(res.Data.GetAffectedItems()) == 0 {
			d.SetId("")
			return diags
		}
		inGroup := false
		for _, g := range res.Data.GetAffectedItems()[0].Group {
			if g == groupID {
				inGroup = true
				break
			}
		}
		if !inGroup {
			d.SetId("")
		}
		return diags
	}

	// Bulk mode with explicit agents_list: verify all listed agents remain in group_id.
	if v, ok := d.GetOk("agents_list"); ok {
		ids := expandStringList(v.([]interface{}))
		if len(ids) > 0 {
			res, httpResp, err := client.API.AgentsAPI.
				ApiControllersAgentControllerGetAgents(ctx).
				AgentsList(ids).
				Execute()
			if err != nil {
				if isNotFoundResponse(httpResp, err) {
					d.SetId("")
					return diags
				}
				return diag.FromErr(apiError(fmt.Sprintf("read bulk agents membership in group '%s'", groupID), httpResp, err))
			}
			matched := make([]string, 0, len(ids))
			if res != nil && res.Data != nil {
				for _, a := range res.Data.GetAffectedItems() {
					for _, g := range a.Group {
						if g == groupID {
							matched = append(matched, a.GetId())
							break
						}
					}
				}
			}
			if len(matched) == 0 {
				d.SetId("")
			} else if len(matched) < len(ids) {
				_ = d.Set("agents_list", matched)
			}
		}
	}

	return diags
}

func resourceAgentGroupDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	agentID := strings.TrimSpace(d.Get("agent_id").(string))
	groupID := strings.TrimSpace(d.Get("group_id").(string))
	if groupID == "" {
		d.SetId("")
		return diags
	}

	var msg string
	var affected, failed, errCode int

	if agentID != "" {
		_, httpResp, err := client.API.AgentsAPI.
			ApiControllersAgentControllerDeleteSingleAgentSingleGroup(ctx, agentID, groupID).
			Execute()
		if err == nil || !isNotFoundResponse(httpResp, err) {
			env, envErr := readActionEnvelope(fmt.Sprintf("remove agent '%s' from group '%s'", agentID, groupID), httpResp, err)
			if envErr != nil {
				return diag.FromErr(envErr)
			}
			msg = env.Message
			affected = env.Data.TotalAffected
			failed = env.Data.TotalFailed
			errCode = env.Error
			if affected == 0 && errCode == 0 {
				affected = 1
			}
		}
	} else {
		v, ok := d.GetOk("agents_list")
		if !ok {
			return diag.Errorf("agents_list must be provided for bulk delete when agent_id is not set")
		}
		ids := expandStringList(v.([]interface{}))
		if len(ids) == 0 {
			return diag.Errorf("agents_list must contain at least one non-empty agent ID for bulk delete")
		}

		_, httpResp, err := client.API.AgentsAPI.
			ApiControllersAgentControllerDeleteMultipleAgentSingleGroup(ctx).
			GroupId(groupID).
			AgentsList(ids).
			Execute()
		if err == nil || !isNotFoundResponse(httpResp, err) {
			env, envErr := readActionEnvelope(fmt.Sprintf("remove agents from group '%s'", groupID), httpResp, err)
			if envErr != nil {
				return diag.FromErr(envErr)
			}
			msg = env.Message
			affected = env.Data.TotalAffected
			failed = env.Data.TotalFailed
			errCode = env.Error
		}
	}

	_ = d.Set("message", msg)
	_ = d.Set("total_affected", affected)
	_ = d.Set("total_failed", failed)
	_ = d.Set("error_code", errCode)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId("")
	return diags
}

// Import single-agent membership via "agent_id:group_id".
func resourceAgentGroupImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	parts := strings.SplitN(d.Id(), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("expected import ID in format 'agent_id:group_id', got %q", d.Id())
	}
	agentID := strings.TrimSpace(parts[0])
	groupID := strings.TrimSpace(parts[1])
	_ = d.Set("agent_id", agentID)
	_ = d.Set("group_id", groupID)
	d.SetId(fmt.Sprintf("%s-%s", agentID, groupID))
	return []*schema.ResourceData{d}, nil
}
