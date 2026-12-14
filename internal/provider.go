package internal

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// Provider returns the Terraform provider schema, resources, and data sources.
func Provider() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"endpoint": {
				Type:        schema.TypeString,
				Required:    true,
				DefaultFunc: schema.EnvDefaultFunc("WAZUH_ENDPOINT", nil),
				Description: "Full URL to Wazuh API endpoint (e.g. https://wazuh.example.com:55000).",
			},
			"user": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("WAZUH_USER", nil),
				Description: "Wazuh API username.",
			},
			"password": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("WAZUH_PASSWORD", nil),
				Description: "Wazuh API password.",
			},
			"skip_ssl_verify": {
				Type:        schema.TypeBool,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("WAZUH_SKIP_SSL_VERIFY", false),
				Description: "Skip SSL certificate verification.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"wazuh_group":                    resourceGroup(),
			"wazuh_group_configuration":      resourceGroupConfiguration(),
			"wazuh_active_response":          resourceActiveResponse(),
			"wazuh_event":                    resourceEvent(),
			"wazuh_cdb_list":                 resourceCDBList(),
			"wazuh_decoder":                  resourceDecoder(),
			"wazuh_node_configuration":       resourceNodeConfiguration(),
			"wazuh_node_restart":             resourceNodeRestart(),
			"wazuh_node_analysisd_reload":    resourceNodeAnalysisdReload(),
			"wazuh_logtest":                  resourceLogtest(),
			"wazuh_rootcheck":                resourceRootcheck(),
			"wazuh_syscheck":                 resourceSyscheck(),
			"wazuh_rule":                     resourceRule(),
			"wazuh_manager_configuration":    resourceManagerConfiguration(),
			"wazuh_manager_restart":          resourceManagerRestart(),
			"wazuh_manager_analysisd_reload": resourceManagerAnalysisdReload(),
			"wazuh_agent_restart":            resourceAgentRestart(),
			"wazuh_agent_restart_group":      resourceAgentRestartGroup(),
			"wazuh_agent_reconnect":          resourceAgentReconnect(),
			"wazuh_agent_node_restart":       resourceAgentNodeRestart(),
			"wazuh_agent_upgrade":            resourceAgentUpgrade(),
			"wazuh_agent_upgrade_custom":     resourceAgentUpgradeCustom(),
			"wazuh_agent":                    resourceAgent(),
			"wazuh_agent_group":              resourceAgentGroup(),
			"wazuh_user":                     resourceUser(),
			"wazuh_role":                     resourceRole(),
			"wazuh_security_rule":            resourceSecurityRule(),
			"wazuh_policy":                   resourcePolicy(),
			"wazuh_role_user":                resourceRoleUser(),
			"wazuh_policy_role":              resourcePolicyRole(),
			"wazuh_security_rule_role":       resourceSecurityRuleRole(),
			"wazuh_security_config":          resourceSecurityConfig(),
		},
		DataSourcesMap: map[string]*schema.Resource{
			"wazuh_agents":            dataSourceAgents(),
			"wazuh_agent":             dataSourceAgent(),
			"wazuh_agent_key":         dataSourceAgentKey(),
			"wazuh_groups":            dataSourceGroups(),
			"wazuh_users":             dataSourceUsers(),
			"wazuh_roles":             dataSourceRoles(),
			"wazuh_policies":          dataSourcePolicies(),
			"wazuh_security_rules":    dataSourceSecurityRules(),
			"wazuh_manager_info":      dataSourceManagerInfo(),
			"wazuh_cluster_nodes":     dataSourceClusterNodes(),
			"wazuh_config_validation": dataSourceConfigValidation(),
			"wazuh_rules":             dataSourceRules(),
			"wazuh_decoders":          dataSourceDecoders(),
			"wazuh_cdb_lists":         dataSourceCDBLists(),
		},
		ConfigureContextFunc: configureProvider,
	}
}

func configureProvider(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
	var diags diag.Diagnostics

	endpoint := d.Get("endpoint").(string)
	user := d.Get("user").(string)
	password := d.Get("password").(string)
	skipSSL := d.Get("skip_ssl_verify").(bool)

	client, err := NewAPIClient(ctx, endpoint, user, password, skipSSL)
	if err != nil {
		return nil, diag.FromErr(err)
	}

	return client, diags
}
