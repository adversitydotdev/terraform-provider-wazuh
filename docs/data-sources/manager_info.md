# ℹ️ Data Source Documentation: `wazuh_manager_info`

# wazuh_manager_info

The `wazuh_manager_info` data source retrieves Wazuh API and manager metadata via `GET /` and `GET /manager/info`.

---

## Example Usage

```hcl
data "wazuh_manager_info" "this" {}

output "wazuh_version" {
  value = data.wazuh_manager_info.this.api_version
}

output "wazuh_hostname" {
  value = data.wazuh_manager_info.this.hostname
}
```

---

## Arguments Reference

This data source takes no arguments.

---

## Attributes Reference

| Name              | Type   | Description                                       |
| ----------------- | ------ | ------------------------------------------------- |
| `id`              | string | Static data source ID (`manager_info`).           |
| `api_version`     | string | Wazuh API version reported by `GET /`.            |
| `hostname`        | string | Wazuh manager API hostname.                       |
| `title`           | string | Wazuh API title.                                  |
| `version`         | string | Wazuh manager version (e.g. `v4.14.0`).           |
| `type`            | string | Wazuh installation type (e.g. `manager`).         |
| `path`            | string | Wazuh installation path.                          |
| `max_agents`      | string | Maximum number of agents supported.               |
| `openssl_support` | string | Whether OpenSSL support is enabled.               |
| `tz_name`         | string | Manager timezone name.                            |
| `tz_offset`       | string | Manager timezone offset.                          |
| `uuid`            | string | Wazuh manager UUID (4.14+).                       |
