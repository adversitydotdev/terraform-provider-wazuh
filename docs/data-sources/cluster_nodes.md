# 🌐 Data Source Documentation: `wazuh_cluster_nodes`

# wazuh_cluster_nodes

The `wazuh_cluster_nodes` data source lists nodes in a Wazuh cluster via `GET /cluster/nodes`.

> ⚠️ **Important:** This data source requires **Wazuh cluster mode** to be enabled. On standalone managers with `<cluster><disabled>yes</disabled></cluster>`, the Wazuh API returns an error.

---

## Example Usage

```hcl
data "wazuh_cluster_nodes" "workers" {
  type = "worker"
}

output "worker_node_names" {
  value = [for n in data.wazuh_cluster_nodes.workers.nodes : n.name]
}
```

---

## Arguments Reference

| Name         | Type         | Required | Default | Description                               |
| ------------ | ------------ | -------- | ------- | ----------------------------------------- |
| `nodes_list` | list(string) | No       | —       | Filter by specific cluster node names.    |
| `type`       | string       | No       | —       | Filter by node type (`master` or `worker`). |
| `search`     | string       | No       | —       | Search substring across node fields.      |
| `limit`      | number       | No       | `500`   | Maximum number of nodes to return.        |

---

## Attributes Reference

| Name             | Type         | Description                              |
| ---------------- | ------------ | ---------------------------------------- |
| `id`             | string       | Static data source ID (`cluster_nodes`). |
| `total_affected` | number       | Total number of matching cluster nodes.  |
| `nodes`          | list(object) | Matching Wazuh cluster nodes.            |

Each element in `nodes` exposes:

| Name      | Type   | Description                             |
| --------- | ------ | --------------------------------------- |
| `name`    | string | Cluster node name.                      |
| `type`    | string | Node type (`master` or `worker`).       |
| `version` | string | Wazuh version installed on the node.    |
| `ip`      | string | Node cluster IP address.                |
