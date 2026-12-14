# 🖥️ Data Source Documentation: `wazuh_agents`

# wazuh_agents

The `wazuh_agents` data source lists Wazuh agents via `GET /agents` with optional filtering by IDs, status, group, OS platform, search substring, or Wazuh query expression (`q`).

---

## Example Usage

### List Active Ubuntu Agents in a Group

```hcl
data "wazuh_agents" "web" {
  status      = ["active"]
  group       = "web-servers"
  os_platform = "ubuntu"
}

output "active_web_agent_ids" {
  value = [for a in data.wazuh_agents.web.agents : a.id]
}
```

### Filter Using Wazuh Query Expression (`q`)

```hcl
data "wazuh_agents" "outdated" {
  q     = "status=active;version!=Wazuh v4.14.0"
  limit = 100
}
```

---

## Arguments Reference

| Name          | Type         | Required | Default | Description                                                                                 |
| ------------- | ------------ | -------- | ------- | ------------------------------------------------------------------------------------------- |
| `agents_list` | list(string) | No       | —       | Filter by specific agent IDs.                                                               |
| `status`      | list(string) | No       | —       | Filter by agent status (`active`, `disconnected`, `never_connected`, `pending`).            |
| `group`       | string       | No       | —       | Filter by agent group name.                                                                 |
| `os_platform` | string       | No       | —       | Filter by OS platform (e.g. `ubuntu`, `windows`, `darwin`).                                 |
| `search`      | string       | No       | —       | Search substring across agent fields.                                                       |
| `q`           | string       | No       | —       | Wazuh query expression (e.g. `status=active;os.platform=ubuntu`).                           |
| `limit`       | number       | No       | `500`   | Maximum number of agents to return.                                                         |

---

## Attributes Reference

| Name             | Type         | Description                      |
| ---------------- | ------------ | -------------------------------- |
| `id`             | string       | Static data source ID (`agents`).|
| `total_affected` | number       | Total number of matching agents. |
| `agents`         | list(object) | Matching Wazuh agents (see below). |

Each element in `agents` exposes:

| Name          | Type         | Description                                                                   |
| ------------- | ------------ | ----------------------------------------------------------------------------- |
| `id`          | string       | Wazuh agent ID (e.g. `"001"`).                                                |
| `name`        | string       | Agent name.                                                                   |
| `ip`          | string       | Agent IP address.                                                             |
| `register_ip` | string       | IP used when registering the agent.                                           |
| `status`      | string       | Agent status (`active`, `disconnected`, `never_connected`, `pending`).        |
| `manager`     | string       | Manager hostname the agent reports to.                                        |
| `version`     | string       | Installed Wazuh agent version.                                                |
| `node_name`   | string       | Cluster node name the agent is connected to.                                  |
| `groups`      | list(string) | Groups the agent belongs to.                                                  |
| `os_name`     | string       | Agent operating system name.                                                  |
| `os_platform` | string       | Agent operating system platform.                                              |
| `os_version`  | string       | Agent operating system version.                                               |
