variable "wazuh_endpoint" {
  type        = string
  default     = "https://localhost:55000"
  description = "Wazuh API URL."
}

variable "wazuh_api_user" {
  type        = string
  default     = "wazuh-wui"
  description = "Wazuh API username."
  sensitive   = true
}

variable "wazuh_api_password" {
  type        = string
  default     = "MyS3cr37P450r.*-"
  description = "Wazuh API password."
  sensitive   = true
}

variable "wazuh_skip_ssl_verify" {
  type        = bool
  default     = true
  description = "Skip TLS certificate verification."
}
