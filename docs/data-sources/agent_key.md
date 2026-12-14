# 🔑 Data Source Documentation: `wazuh_agent_key`

# wazuh_agent_key

The `wazuh_agent_key` data source retrieves the base64-encoded registration key for an existing Wazuh agent via `GET /agents/{agent_id}/key`.

> ⚠️ Note: The manager pseudo-agent (`"000"`) does not have a registration key. Only enrolled agents (`"001"` and above) return keys.

---

## Example Usage

```hcl
data "wazuh_agent_key" "web01" {
  agent_id = "001"
}

output "web01_key" {
  value     = data.wazuh_agent_key.web01.key
  sensitive = true
}
```

---

## Arguments Reference

| Name       | Type   | Required | Description                                                |
| ---------- | ------ | -------- | ---------------------------------------------------------- |
| `agent_id` | string | ✅ Yes   | Wazuh agent ID whose registration key will be retrieved.   |

---

## Attributes Reference

| Name       | Type   | Description                                       |
| ---------- | ------ | ------------------------------------------------- |
| `id`       | string | Wazuh agent ID.                                   |
| `agent_id` | string | Wazuh agent ID.                                   |
| `key`      | string | Base64-encoded Wazuh agent key (**sensitive**).   |
