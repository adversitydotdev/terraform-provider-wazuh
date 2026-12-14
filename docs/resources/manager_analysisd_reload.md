# ♻️ **Resource Documentation: `wazuh_manager_analysisd_reload`**

# wazuh_manager_analysisd_reload

The `wazuh_manager_analysisd_reload` resource triggers a **reload of the `analysisd` process** on a standalone Wazuh manager via `PUT /manager/analysisd/reload`.

This is the standalone-manager counterpart to [`wazuh_node_analysisd_reload`](./node_analysisd_reload.md) (which requires cluster mode). It is useful right after updating custom rules (`wazuh_rule`), decoders (`wazuh_decoder`), or CDB lists (`wazuh_cdb_list`) so changes take effect without restarting the full manager.

---

## Example Usage

```hcl
resource "wazuh_rule" "custom" {
  filename  = "local_rules.xml"
  overwrite = true
  content   = <<EOT
<group name="local,">
  <rule id="100100" level="3">
    <match>my-custom-rule</match>
    <description>My custom local rule</description>
  </rule>
</group>
EOT
}

resource "wazuh_manager_analysisd_reload" "reload" {
  depends_on = [wazuh_rule.custom]
}

output "analysisd_reload_message" {
  value = wazuh_manager_analysisd_reload.reload.message
}
```

---

## Lifecycle & Behavior

* Creating a `wazuh_manager_analysisd_reload` resource sends:

  ```http
  PUT /manager/analysisd/reload
  ```

* `Read` is a no-op; `terraform destroy` removes the resource from Terraform state without rolling back the reload.

---

## Arguments Reference

This resource takes no arguments.

---

## Attributes Reference

| Name             | Type   | Description                                                 |
| ---------------- | ------ | ----------------------------------------------------------- |
| `id`             | string | Internal Terraform resource ID (generated from timestamp).  |
| `message`        | string | Human-readable message from Wazuh about the reload request. |
| `total_affected` | int    | Number of affected items reported by Wazuh.                 |
| `total_failed`   | int    | Number of failed items reported by Wazuh.                   |
| `timestamp`      | string | UTC timestamp (RFC3339) when the reload request was sent.   |
