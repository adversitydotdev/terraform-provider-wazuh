# 👤 Data Source Documentation: `wazuh_users`

# wazuh_users

The `wazuh_users` data source queries Wazuh RBAC API users via `GET /security/users`.

---

## Example Usage

### Look Up a Specific User by Exact Username

```hcl
data "wazuh_users" "wui" {
  username = "wazuh-wui"
}

output "wui_user_id" {
  value = data.wazuh_users.wui.users[0].id
}
```

### List All Users

```hcl
data "wazuh_users" "all" {}
```

---

## Arguments Reference

| Name       | Type         | Required | Default | Description                              |
| ---------- | ------------ | -------- | ------- | ---------------------------------------- |
| `user_ids` | list(number) | No       | —       | Filter by specific numeric user IDs.     |
| `username` | string       | No       | —       | Filter for an exact username match.      |
| `search`   | string       | No       | —       | Search substring across user fields.     |
| `limit`    | number       | No       | `500`   | Maximum number of users to return.       |

---

## Attributes Reference

| Name             | Type         | Description                      |
| ---------------- | ------------ | -------------------------------- |
| `id`             | string       | Static data source ID (`users`). |
| `total_affected` | number       | Total number of matching users.  |
| `users`          | list(object) | Matching Wazuh users.            |

Each element in `users` exposes:

| Name           | Type         | Description                                                                |
| -------------- | ------------ | -------------------------------------------------------------------------- |
| `id`           | number       | Numeric user ID.                                                           |
| `username`     | string       | Username.                                                                  |
| `allow_run_as` | bool         | Whether the user is allowed to log in using an authorization context.      |
| `roles`        | list(number) | Role IDs assigned to the user.                                             |
