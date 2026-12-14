# 📋 Data Source Documentation: `wazuh_rules`

# wazuh_rules

The `wazuh_rules` data source queries loaded Wazuh detection rules via `GET /rules`.

---

## Example Usage

### Look Up Specific Rule IDs

```hcl
data "wazuh_rules" "sshd" {
  rule_ids = [5710, 5712]
}

output "sshd_rule_descriptions" {
  value = { for r in data.wazuh_rules.sshd.rules : r.id => r.description }
}
```

### Filter High-Severity Rules in a Group

```hcl
data "wazuh_rules" "high_sev" {
  group = "authentication_failed"
  level = "10-15"
}
```

---

## Arguments Reference

| Name       | Type         | Required | Default | Description                                                |
| ---------- | ------------ | -------- | ------- | ---------------------------------------------------------- |
| `rule_ids` | list(number) | No       | —       | Filter by specific numeric rule IDs.                       |
| `filename` | list(string) | No       | —       | Filter by rule filenames.                                  |
| `group`    | string       | No       | —       | Filter by rule group.                                      |
| `level`    | string       | No       | —       | Filter by rule level or range (e.g. `"10"` or `"7-12"`).   |
| `status`   | string       | No       | —       | Filter by status (`enabled`, `disabled`, `all`).           |
| `search`   | string       | No       | —       | Search substring across rule fields.                       |
| `q`        | string       | No       | —       | Wazuh query expression.                                    |
| `limit`    | number       | No       | `500`   | Maximum number of rules to return.                         |

---

## Attributes Reference

| Name             | Type         | Description                      |
| ---------------- | ------------ | -------------------------------- |
| `id`             | string       | Static data source ID (`rules`). |
| `total_affected` | number       | Total number of matching rules.  |
| `rules`          | list(object) | Matching Wazuh rules.            |

Each element in `rules` exposes:

| Name               | Type         | Description                                     |
| ------------------ | ------------ | ----------------------------------------------- |
| `id`               | number       | Numeric rule ID.                                |
| `filename`         | string       | Rule file name.                                 |
| `relative_dirname` | string       | Relative directory containing the rule file.    |
| `description`      | string       | Rule description.                               |
| `level`            | number       | Rule alert level.                               |
| `status`           | string       | Rule status (`enabled` or `disabled`).          |
| `groups`           | list(string) | Groups the rule belongs to.                     |
