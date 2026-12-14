# 👥 Data Source Documentation: `wazuh_groups`

# wazuh_groups

The `wazuh_groups` data source lists Wazuh agent groups via `GET /groups`.

---

## Example Usage

```hcl
data "wazuh_groups" "all" {}

output "group_names" {
  value = [for g in data.wazuh_groups.all.groups : g.name]
}
```

### Filter by Specific Group Names

```hcl
data "wazuh_groups" "selected" {
  groups_list = ["default", "linux-servers"]
}
```

---

## Arguments Reference

| Name          | Type         | Required | Default | Description                              |
| ------------- | ------------ | -------- | ------- | ---------------------------------------- |
| `groups_list` | list(string) | No       | —       | Filter by specific group names.          |
| `search`      | string       | No       | —       | Search substring across group fields.    |
| `q`           | string       | No       | —       | Wazuh query expression.                  |
| `limit`       | number       | No       | `500`   | Maximum number of groups to return.      |

---

## Attributes Reference

| Name             | Type         | Description                        |
| ---------------- | ------------ | ---------------------------------- |
| `id`             | string       | Static data source ID (`groups`).  |
| `total_affected` | number       | Total number of matching groups.   |
| `groups`         | list(object) | Matching Wazuh agent groups.       |

Each element in `groups` exposes:

| Name         | Type   | Description                      |
| ------------ | ------ | -------------------------------- |
| `name`       | string | Group name.                      |
| `count`      | number | Number of agents in the group.   |
| `config_sum` | string | MD5 checksum of `agent.conf`.    |
| `merged_sum` | string | MD5 checksum of `merged.mg`.     |
