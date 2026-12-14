# ✅ Data Source Documentation: `wazuh_config_validation`

# wazuh_config_validation

The `wazuh_config_validation` data source validates the active Wazuh configuration via:

- `GET /manager/configuration/validation` when `nodes_list` is omitted (standalone or local manager), or
- `GET /cluster/configuration/validation` when `nodes_list` is specified (cluster mode).

---

## Example Usage

### Validate Local Manager Configuration

```hcl
data "wazuh_config_validation" "this" {}

output "config_status" {
  value = data.wazuh_config_validation.this.status
}
```

### Validate Specific Cluster Nodes

```hcl
data "wazuh_config_validation" "cluster" {
  nodes_list = ["node01", "node02"]
}
```

---

## Arguments Reference

| Name         | Type         | Required | Description                                                                                                                                      |
| ------------ | ------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `nodes_list` | list(string) | No       | Optional list of cluster node IDs to validate via `/cluster/configuration/validation`. If omitted, validates the local manager configuration.    |

---

## Attributes Reference

| Name     | Type         | Description                                                                   |
| -------- | ------------ | ----------------------------------------------------------------------------- |
| `id`     | string       | Static data source ID (`config_validation`).                                  |
| `status` | string       | Overall validation status (`OK` if all items passed, otherwise `ERROR`).      |
| `items`  | list(object) | Per-node configuration validation results.                                    |

Each element in `items` exposes:

| Name      | Type         | Description                              |
| --------- | ------------ | ---------------------------------------- |
| `name`    | string       | Node name.                               |
| `status`  | string       | Validation status (`OK` or `ERROR`).     |
| `details` | list(string) | Validation error details (if any).       |
