disable_mlock = true
ui            = false

storage "raft" {
  path    = "/openbao/file"
  node_id = "iamlab-vault-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

cluster_addr = "http://127.0.0.1:8201"
api_addr     = "http://iamlab-boundary-vault:8200"


# Declarative audit device. This OpenBao release refuses to enable audit devices through
# the API, so the device is declared here: <type> then <mount path>, options in a block.
# Every request and response is written as one JSON line; secrets are HMAC'd by the server.
audit "file" "dyncred" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
