terraform {
  backend "http" {}

  required_providers {
    openstack = {
      source = "registry.opentofu.org/hashicorp/openstack"
    }
    template = {
      source = "registry.opentofu.org/hashicorp/template"
    }
  }
}
