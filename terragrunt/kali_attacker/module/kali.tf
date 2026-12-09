locals {
    ext_kali_attacker_userdata_file = var.kali_attacker_userdata == null ? "${path.module}/scripts/default.yml" : var.kali_attacker_userdata
}

####################################################################
#
# CREATE INSTANCE for "Kali_attacker"
#

data "openstack_compute_keypair_v2" "ssh" {
  name = var.sshkey
}

data "template_file" "userdata_kali_attacker" {
  template = "${file("${local.ext_kali_attacker_userdata_file}")}"
  vars = {
    ssh_public_key = data.openstack_compute_keypair_v2.ssh.public_key
  }
}

data "template_cloudinit_config" "cloudinitkali_attacker" {
  count         = local.ext_kali_attacker_userdata_file == null ? 0 : 1
  gzip          = false
  base64_encode = false

  part {
    filename     = "init.cfg"
    content_type = "text/cloud-config"
    content      = data.template_file.userdata_kali_attacker.rendered
  }
}

data "openstack_images_image_v2" "kali_attacker-image" {
  name        = var.kali_image
  most_recent = true
}

resource "openstack_compute_instance_v2" "kali_attacker" {
  name        = "${var.deployment_id}-attacker"
  flavor_name = var.kali_flavor
  config_drive = true
  key_pair    = var.sshkey
  image_id    = data.openstack_images_image_v2.kali_attacker-image.id
  user_data    = local.ext_kali_attacker_userdata_file == null ? null : data.template_cloudinit_config.cloudinitkali_attacker[0].rendered
  
  metadata = {
    contact = var.contact
  }
  
  network {
    uuid        = var.network_ids["internet"]
    fixed_ip_v4 = "192.42.1.174"
  }
}

data "openstack_networking_port_v2" "kali_attacker" {
  network_id = var.network_ids["internet"]
  device_id  = openstack_compute_instance_v2.kali_attacker.id
  fixed_ip   = "192.42.1.174"
}

resource "openstack_networking_floatingip_v2" "kali_attacker" {
  pool        = var.floating_pool
  description = "${var.deployment_id}-attacker"
}

resource "openstack_networking_floatingip_associate_v2" "kali_attacker" {
  floating_ip = openstack_networking_floatingip_v2.kali_attacker.address
  port_id     = data.openstack_networking_port_v2.kali_attacker.id
}

output "kali_floating_ip" {
  value = openstack_networking_floatingip_v2.kali_attacker.address
}
