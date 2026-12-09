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
  name        = "kali_attacker"
  flavor_name = var.kali_flavor
  config_drive = true
  key_pair    = var.sshkey
  image_id    = data.openstack_images_image_v2.kali_attacker-image.id
  user_data    = local.ext_kali_attacker_userdata_file == null ? null : data.template_cloudinit_config.cloudinitkali_attacker[0].rendered
  
  metadata = {
    contact = var.contact
  }
  
  network {
    name = "internet"
    fixed_ip_v4 = "192.42.1.174"
  }

}
