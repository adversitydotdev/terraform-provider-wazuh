data "wazuh_manager_info" "this" {}

data "wazuh_config_validation" "this" {}

data "wazuh_agents" "all" {
  limit = 10
}

data "wazuh_agent" "manager" {
  agent_id = "000"
}

data "wazuh_agent_key" "agent" {
  agent_id = "001"
}

data "wazuh_groups" "all" {
  limit = 10
}

data "wazuh_users" "wui" {
  username = "wazuh-wui"
}

data "wazuh_roles" "admin" {
  name = "administrator"
}

data "wazuh_policies" "all" {
  limit = 10
}

data "wazuh_security_rules" "all" {
  limit = 10
}

data "wazuh_rules" "sshd" {
  rule_ids = [5710]
}

data "wazuh_decoders" "sshd" {
  decoder_names = ["sshd"]
}

data "wazuh_cdb_lists" "all" {
  limit = 10
}

resource "wazuh_manager_analysisd_reload" "reload" {}
