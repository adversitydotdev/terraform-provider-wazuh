# 🧩 Data Source Documentation: `wazuh_decoders`

# wazuh_decoders

The `wazuh_decoders` data source queries loaded Wazuh log decoders via `GET /decoders`.

---

## Example Usage

```hcl
data "wazuh_decoders" "sshd" {
  decoder_names = ["sshd"]
}

output "sshd_decoder_file" {
  value = data.wazuh_decoders.sshd.decoders[0].filename
}
```

---

## Arguments Reference

| Name            | Type         | Required | Default | Description                                      |
| --------------- | ------------ | -------- | ------- | ------------------------------------------------ |
| `decoder_names` | list(string) | No       | —       | Filter by specific decoder names.                |
| `filename`      | list(string) | No       | —       | Filter by decoder filenames.                     |
| `status`        | string       | No       | —       | Filter by status (`enabled`, `disabled`, `all`). |
| `search`        | string       | No       | —       | Search substring across decoder fields.          |
| `q`             | string       | No       | —       | Wazuh query expression.                          |
| `limit`         | number       | No       | `500`   | Maximum number of decoders to return.            |

---

## Attributes Reference

| Name             | Type         | Description                         |
| ---------------- | ------------ | ----------------------------------- |
| `id`             | string       | Static data source ID (`decoders`). |
| `total_affected` | number       | Total number of matching decoders.  |
| `decoders`       | list(object) | Matching Wazuh decoders.            |

Each element in `decoders` exposes:

| Name               | Type   | Description                                        |
| ------------------ | ------ | -------------------------------------------------- |
| `name`             | string | Decoder name.                                      |
| `filename`         | string | Decoder file name.                                 |
| `relative_dirname` | string | Relative directory containing the decoder file.    |
| `status`           | string | Decoder status.                                    |
| `position`         | number | Decoder position in the file.                      |
