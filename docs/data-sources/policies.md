# 📜 Data Source Documentation: `wazuh_policies`

# wazuh_policies

The `wazuh_policies` data source queries Wazuh RBAC policies via `GET /security/policies`.

---

## Example Usage

```hcl
data "wazuh_policies" "readonly" {
  search = "read"
}

output "matching_policy_names" {
  value = [for p in data.wazuh_policies.readonly.policies : p.name]
}
```

---

## Arguments Reference

| Name         | Type         | Required | Default | Description                                |
| ------------ | ------------ | -------- | ------- | ------------------------------------------ |
| `policy_ids` | list(number) | No       | —       | Filter by specific numeric policy IDs.     |
| `name`       | string       | No       | —       | Filter for an exact policy name match.     |
| `search`     | string       | No       | —       | Search substring across policy fields.     |
| `limit`      | number       | No       | `500`   | Maximum number of policies to return.      |

---

## Attributes Reference

| Name             | Type         | Description                         |
| ---------------- | ------------ | ----------------------------------- |
| `id`             | string       | Static data source ID (`policies`). |
| `total_affected` | number       | Total number of matching policies.  |
| `policies`       | list(object) | Matching Wazuh policies.            |

Each element in `policies` exposes:

| Name     | Type         | Description                       |
| -------- | ------------ | --------------------------------- |
| `id`     | number       | Numeric policy ID.                |
| `name`   | string       | Policy name.                      |
| `policy` | string       | JSON-encoded policy definition.   |
| `roles`  | list(number) | Role IDs using this policy.       |
