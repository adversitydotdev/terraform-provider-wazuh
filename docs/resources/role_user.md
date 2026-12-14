# 🔐 Resource Documentation: `wazuh_role_user`

# wazuh_role_user

The `wazuh_role_user` resource manages **role assignments for Wazuh API users** via:

- `POST /security/users/{user_id}/roles` – assign roles to a user  
- `DELETE /security/users/{user_id}/roles` – remove roles from a user  

It represents the *relationship* between:

- one **user** (`user_id`) and  
- one or more **roles** (`role_ids`).

On `apply`, the resource **links** the given roles to the user.  
On `destroy`, it **unlinks** those roles from the user.

---

## Example Usage

### 1) Assign roles to an existing user

```hcl
resource "wazuh_role_user" "user_roles" {
  user_id  = 5              # existing Wazuh user ID
  role_ids = [2, 3]         # existing Wazuh role IDs
  position = 0              # optional; security position
}
````

### 2) Create role, user & assign the role (typical pattern)

```hcl
resource "wazuh_role" "readonly" {
  name = var.wazuh_role_name
}

resource "wazuh_user" "user" {
  username = var.wazuh_user_username
  password = var.wazuh_user_password
}

resource "wazuh_role_user" "user_roles" {
  user_id  = wazuh_user.user.user_id
  role_ids = [wazuh_role.readonly.role_id]
  position = 0
}

output "wazuh_readonly_role_id" {
  value = wazuh_role.readonly.role_id
}

output "wazuh_user_id" {
  value = wazuh_user.user.user_id
}

output "wazuh_role_user_message" {
  value = wazuh_role_user.user_roles.message
}
```

---

## Lifecycle & Behavior

### Create

On `terraform apply`, the provider calls:

```http
POST /security/users/{user_id}/roles?role_ids=1,2,3&position=0
```

A typical response looks like:

```json
{
  "data": {
    "affected_items": [],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All roles were linked to TestWazuhUsername",
  "error": 0
}
```

The resource then stores:

* `message`
* `total_affected`
* `total_failed`
* `error_code`
* `timestamp` (UTC)
* and a synthetic `id` (e.g. `user-5-roles-1,2,3`)

### Read

`Read` queries `GET /security/users?user_ids=<user_id>` to detect drift:

* If the user no longer exists or none of the managed `role_ids` remain assigned, Terraform clears `id` so the binding is recreated on the next apply.
* If a subset of managed `role_ids` was removed out of band, `role_ids` is updated in state so Terraform plans an in-place update to restore them.

### Update

Changing `role_ids` or `position` updates the user's role assignments in place by calling `POST /security/users/{user_id}/roles` for newly added roles and `DELETE /security/users/{user_id}/roles` for removed roles.

### Delete

On `terraform destroy`, the provider calls:

```http
DELETE /security/users/{user_id}/roles?role_ids=1,2,3
```

which removes the **specified roles** from that user (or all roles if you used `"all"` internally).

After a successful delete, the resource is removed from Terraform state.

---

## Arguments Reference

| Name       | Type         | Required    | ForceNew | Description                                                                                                          |
| ---------- | ------------ | ----------- | -------- | -------------------------------------------------------------------------------------------------------------------- |
| `user_id`  | string       | ✅ **Yes**   | ✅ Yes    | Wazuh user ID to which the roles will be assigned. Changing this forces a new resource.                              |
| `role_ids` | list(string) | ✅ **Yes**   | ❌ No     | List of Wazuh role IDs to link to the user. Updated in place when roles are added or removed.                        |
| `position` | number       | 🚫 optional | ❌ No     | Optional *security position* for the roles/policies.                                                                 |

---

## Attributes Reference

| Name             | Type   | Description                                                                                         |
| ---------------- | ------ | --------------------------------------------------------------------------------------------------- |
| `id`             | string | Synthetic ID representing the mapping (e.g. `user-5-roles-2,3`).                                    |
| `user_id`        | string | The Wazuh user ID this resource is managing.                                                        |
| `role_ids`       | list   | The list of Wazuh role IDs assigned to the user via this resource.                                  |
| `position`       | number | The position value used when creating the link.                                                     |
| `message`        | string | Human-readable message from the Wazuh API (e.g. *"All roles were linked to TestWazuhUsername"*).    |
| `total_affected` | int    | Number of affected items reported by the API.                                                       |
| `total_failed`   | int    | Number of failed items reported by the API.                                                         |
| `error_code`     | int    | Raw error code from the Wazuh API response (`0` = success, `>0` indicates partial or full failure). |
| `timestamp`      | string | UTC timestamp (RFC3339) when the mapping was last applied via Terraform.                            |

---

## Import

Import an existing user-to-roles mapping using `user_id:role_id1,role_id2`:

```bash
terraform import wazuh_role_user.user_roles 101:100,102
```
