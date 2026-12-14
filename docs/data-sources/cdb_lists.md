# 📑 Data Source Documentation: `wazuh_cdb_lists`

# wazuh_cdb_lists

The `wazuh_cdb_lists` data source lists Wazuh CDB list files via `GET /lists/files`.

---

## Example Usage

```hcl
data "wazuh_cdb_lists" "all" {}

output "cdb_list_files" {
  value = [for l in data.wazuh_cdb_lists.all.lists : "${l.relative_dirname}/${l.filename}"]
}
```

---

## Arguments Reference

| Name               | Type         | Required | Default | Description                              |
| ------------------ | ------------ | -------- | ------- | ---------------------------------------- |
| `filename`         | list(string) | No       | —       | Filter by specific CDB list filenames.   |
| `relative_dirname` | string       | No       | —       | Filter by relative directory name.       |
| `search`           | string       | No       | —       | Search substring across CDB list files.  |
| `limit`            | number       | No       | `500`   | Maximum number of CDB list files.        |

---

## Attributes Reference

| Name             | Type         | Description                           |
| ---------------- | ------------ | ------------------------------------- |
| `id`             | string       | Static data source ID (`cdb_lists`).  |
| `total_affected` | number       | Total number of matching CDB files.   |
| `lists`          | list(object) | Matching CDB list files.              |

Each element in `lists` exposes:

| Name               | Type   | Description                                         |
| ------------------ | ------ | --------------------------------------------------- |
| `filename`         | string | CDB list filename.                                  |
| `relative_dirname` | string | Relative directory containing the CDB list file.    |
