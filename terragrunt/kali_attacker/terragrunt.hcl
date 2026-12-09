terraform {
  source = ".//module"

  extra_arguments "parallelism" {
    commands  = ["apply"]
    arguments = ["-parallelism=${get_env("TF_VAR_parallelism", "10")}"]
  }
}

inputs = {
  sshkey      = "tu_honeypot"
  kali_image  = "KaliAttacker5"
  kali_flavor = "r3-16"
}

include {
  path = find_in_parent_folders("root.hcl")
}