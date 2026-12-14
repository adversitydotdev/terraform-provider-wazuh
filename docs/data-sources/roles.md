# 🎭 Data Source Documentation: `wazuh_roles`

# wazuh_roles

The `wazuh_roles` data source queries Wazuh RBAC roles via `GET /security/roles`.

---

## Example Usage

### Look Up the Built-In Administrator Role

```hcl
data "wazuh_roles" "admin" {
  name = "administrator"
}

output "admin_role_id" {
  value = data.wazuh_roles.admin.roles[0].id
}
```

---

## Arguments Reference

| Name       | Type         | Required | Default | Description                              |
| ---------- | ------------ | -------- | ------- | ---------------------------------------- |
| `role_ids` | list(number) | No       | —       | Filter by specific numeric role IDs.     |
| `name`     | string       | No       | —       | Filter for an exact role name match.     |
| `search`   | string       | No       | —       | Search substring across role fields.     |
| `limit`    | number       | No       | `500`   | Maximum number of roles to return.       |

---

## Attributes Reference

| Name             | Type         | Description                      |
| ---------------- | ------------ | -------------------------------- |
| `id`             | string       | Static data source ID (`roles`). |
| `total_affected` | number       | Total number of matching roles.  |
| `roles`          | list(object) | Matching Wazuh roles.            |

Each element in `roles` exposes:

| Name       | Type         | Description                               |
| ---------- | ------------ | ----------------------------------------- |
| `id`       | number       | Numeric role ID.                          |
| `name`     | string       | Role name.                                |
| `policies` | list(number) | Policy IDs attached to the role.          |
| `rules`    | list(number) | Security rule IDs attached to the role.   |
| `users`    | list(number) | User IDs assigned to the role.            |
