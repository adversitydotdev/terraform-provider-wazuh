# Wazuh Provider Data Sources

All data sources are backed by [`wasabi`](https://github.com/adversitydotdev/wasabi) and support automatic JWT token refresh.

| Data Source | Wazuh Endpoint | Description |
| --- | --- | --- |
| `wazuh_agents` | `GET /agents` | List/filter agents by IDs, status, group, OS platform, search, or `q`. |
| `wazuh_agent` | `GET /agents` | Look up a single agent by `agent_id` or exact `name`. |
| `wazuh_agent_key` | `GET /agents/{agent_id}/key` | Retrieve a registered agent's sensitive registration key. |
| `wazuh_groups` | `GET /groups` | List/filter agent groups and their agent counts and checksums. |
| `wazuh_users` | `GET /security/users` | List/filter RBAC users (supports exact `username`, exposes `allow_run_as` and `roles`). |
| `wazuh_roles` | `GET /security/roles` | List/filter RBAC roles (supports exact `name`, exposes `policies`, `rules`, `users`). |
| `wazuh_policies` | `GET /security/policies` | List/filter RBAC policies (supports exact `name`, exposes `policy` JSON and `roles`). |
| `wazuh_security_rules` | `GET /security/rules` | List/filter RBAC security rules (supports exact `name`, exposes `rule` JSON and `roles`). |
| `wazuh_manager_info` | `GET /`, `GET /manager/info` | Fetch API version, hostname, manager version, path, timezone, and UUID. |
| `wazuh_cluster_nodes` | `GET /cluster/nodes` | List/filter cluster nodes by name or type (`master`/`worker`). |
| `wazuh_config_validation` | `GET /manager/configuration/validation` or `/cluster/configuration/validation` | Validate manager or cluster node XML configuration (`OK`/`ERROR`). |
| `wazuh_rules` | `GET /rules` | List/filter loaded rules by ID, filename, group, level, status, search, or `q`. |
| `wazuh_decoders` | `GET /decoders` | List/filter loaded decoders by name, filename, status, search, or `q`. |
| `wazuh_cdb_lists` | `GET /lists/files` | List/filter CDB list files. |

## Example Usage

```hcl
data "wazuh_manager_info" "this" {}

data "wazuh_roles" "admin" {
  name = "administrator"
}

data "wazuh_agents" "active_ubuntu" {
  status      = ["active"]
  os_platform = "ubuntu"
}

data "wazuh_agent_key" "web01" {
  agent_id = data.wazuh_agents.active_ubuntu.agents[0].id
}
```
