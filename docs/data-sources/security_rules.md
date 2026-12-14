# 🔐 Data Source Documentation: `wazuh_security_rules`

# wazuh_security_rules

The `wazuh_security_rules` data source queries Wazuh RBAC security rules via `GET /security/rules`.

---

## Example Usage

```hcl
data "wazuh_security_rules" "all" {}

output "security_rule_names" {
  value = [for r in data.wazuh_security_rules.all.security_rules : r.name]
}
```

---

## Arguments Reference

| Name       | Type         | Required | Default | Description                                       |
| ---------- | ------------ | -------- | ------- | ------------------------------------------------- |
| `rule_ids` | list(number) | No       | —       | Filter by specific numeric security rule IDs.     |
| `name`     | string       | No       | —       | Filter for an exact security rule name match.     |
| `search`   | string       | No       | —       | Search substring across security rule fields.     |
| `limit`    | number       | No       | `500`   | Maximum number of security rules to return.       |

---

## Attributes Reference

| Name             | Type         | Description                               |
| ---------------- | ------------ | ----------------------------------------- |
| `id`             | string       | Static data source ID (`security_rules`). |
| `total_affected` | number       | Total number of matching security rules.  |
| `security_rules` | list(object) | Matching Wazuh security rules.            |

Each element in `security_rules` exposes:

| Name    | Type         | Description                               |
| ------- | ------------ | ----------------------------------------- |
| `id`    | number       | Numeric security rule ID.                 |
| `name`  | string       | Security rule name.                       |
| `rule`  | string       | JSON-encoded security rule body.          |
| `roles` | list(number) | Role IDs linked to this security rule.    |
