package internal

import (
	"context"
	"fmt"
	"strings"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// resourceActiveResponse runs an active response command via PUT /active-response.
func resourceActiveResponse() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceActiveResponseCreate,
		ReadContext:   resourceActiveResponseRead,
		UpdateContext: resourceActiveResponseNoop,
		DeleteContext: resourceActiveResponseNoop,

		Importer: &schema.ResourceImporter{
			StateContext: resourceActiveResponseImport,
		},

		Schema: map[string]*schema.Schema{
			"command": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Active Response command to run (as defined in Wazuh). If it starts with '!', it refers to a script name.",
			},
			"arguments": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "List of arguments for the Active Response command.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"agents_list": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "List of agent IDs on which to run the command. If empty, all agents are targeted.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"message": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Response message from Wazuh after the command execution.",
			},
			"total_affected": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of agents affected by the command.",
			},
			"timestamp": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Timestamp when the command was executed.",
			},
		},
	}
}

func resourceActiveResponseCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*APIClient)
	var diags diag.Diagnostics

	command := d.Get("command").(string)
	args := expandStringList(d.Get("arguments").([]interface{}))
	agents := expandStringList(d.Get("agents_list").([]interface{}))

	body := wasabi.NewActiveResponseBody(command)
	if len(args) > 0 {
		body.SetArguments(args)
	}

	req := client.API.ActiveResponseAPI.
		ApiControllersActiveResponseControllerRunCommand(ctx).
		ActiveResponseBody(*body)
	if len(agents) > 0 {
		req = req.AgentsList(agents)
	}

	_, httpResp, err := req.Execute()
	env, envErr := readActionEnvelope(fmt.Sprintf("execute active response '%s'", command), httpResp, err)
	if envErr != nil {
		return diag.FromErr(envErr)
	}
	if env.Error != 0 {
		return diag.Errorf("Wazuh API returned error %d while executing active response '%s': %s", env.Error, command, env.Message)
	}

	_ = d.Set("message", env.Message)
	_ = d.Set("total_affected", env.Data.TotalAffected)
	_ = d.Set("timestamp", time.Now().UTC().Format(time.RFC3339))

	d.SetId(fmt.Sprintf("%s-%d", command, time.Now().Unix()))
	return diags
}

func joinComma(items []string) string {
	return strings.Join(items, ",")
}

func resourceActiveResponseRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceActiveResponseNoop(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func resourceActiveResponseImport(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	return []*schema.ResourceData{d}, nil
}

func expandStringList(list []interface{}) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
