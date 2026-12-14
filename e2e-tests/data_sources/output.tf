output "manager_api_version" {
  value = data.wazuh_manager_info.this.api_version
}

output "config_validation_status" {
  value = data.wazuh_config_validation.this.status
}

output "agent_count" {
  value = data.wazuh_agents.all.total_affected
}

output "manager_agent_name" {
  value = data.wazuh_agent.manager.name
}

output "agent_key_populated" {
  value = nonsensitive(length(data.wazuh_agent_key.agent.key) > 0)
}

output "wui_user_id" {
  value = data.wazuh_users.wui.users[0].id
}

output "admin_role_id" {
  value = data.wazuh_roles.admin.roles[0].id
}

output "sshd_rule_count" {
  value = data.wazuh_rules.sshd.total_affected
}
