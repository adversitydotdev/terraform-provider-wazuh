# 🖥️ Data Source Documentation: `wazuh_agent`

# wazuh_agent

The `wazuh_agent` data source looks up a single Wazuh agent by `agent_id` or exact `name` via `GET /agents`.

If zero or multiple agents match the filter, the data source returns an error.

---

## Example Usage

### Look Up by Agent ID

```hcl
data "wazuh_agent" "manager" {
  agent_id = "000"
}

output "manager_name" {
  value = data.wazuh_agent.manager.name
}
```

### Look Up by Exact Agent Name

```hcl
data "wazuh_agent" "app01" {
  name = "app-server-01"
}

output "app01_status" {
  value = data.wazuh_agent.app01.status
}
```

---

## Arguments Reference

At least one of `agent_id` or `name` must be specified.

| Name       | Type   | Required | Description                     |
| ---------- | ------ | -------- | ------------------------------- |
| `agent_id` | string | Optional | Wazuh agent ID (e.g. `"001"`).  |
| `name`     | string | Optional | Exact Wazuh agent name.         |

---

## Attributes Reference

| Name          | Type         | Description                                                                   |
| ------------- | ------------ | ----------------------------------------------------------------------------- |
| `id`          | string       | Wazuh agent ID.                                                               |
| `agent_id`    | string       | Wazuh agent ID.                                                               |
| `name`        | string       | Agent name.                                                                   |
| `ip`          | string       | Agent IP address.                                                             |
| `register_ip` | string       | IP used when registering the agent.                                           |
| `status`      | string       | Agent status (`active`, `disconnected`, `never_connected`, `pending`).        |
| `manager`     | string       | Manager hostname.                                                             |
| `version`     | string       | Installed Wazuh agent version.                                                |
| `node_name`   | string       | Cluster node name.                                                            |
| `groups`      | list(string) | Groups the agent belongs to.                                                  |
| `os_name`     | string       | Agent OS name.                                                                |
| `os_platform` | string       | Agent OS platform.                                                            |
| `os_version`  | string       | Agent OS version.                                                             |
