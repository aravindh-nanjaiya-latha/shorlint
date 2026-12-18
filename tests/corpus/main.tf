resource "tls_private_key" "ca" {
  algorithm = "RSA"     # expect: RSA-4096/config
  rsa_bits  = 4096
}

resource "tls_private_key" "leaf" {
  algorithm   = "ECDSA"    # expect: ECDSA-P-384/config
  ecdsa_curve = "P384"
}

resource "aws_kms_key" "signing" {
  customer_master_key_spec = "ECC_NIST_P256"   # expect: EC-P-256/config
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
