variable "deployment_id" {
  type        = string
  description = "Name of this AttackBed deployment"
}

variable "network_ids" {
  type        = map(string)
  description = "Network UUIDs from this deployment's bootstrap"
}

variable "floating_pool" {
  type        = string
  description = "Pool for floating IP addresses"
}

variable "sshkey" {
  type        = string
  description = "ssh-key for administration"
}

variable "kali_image" {
  type        = string
  description = "OpenStack image of the Kali host"
}

variable "kali_flavor" {
  type        = string
  description = "Flavor of the Kali host"
  default     = "r3-16"
}

variable "contact" {
  description = "Username of the person responsible for this instance (required for resource tracking)"
  type        = string
  default = "unknown contact"
}

variable "kali_attacker_userdata" {
  type        = string
  description = "Userdata for the attacker virtual machine"
  default     = null
}