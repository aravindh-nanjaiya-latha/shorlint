#!/bin/sh
set -e
openssl genrsa -out server.key 2048   # expect: RSA-2048/use
openssl req -x509 -newkey rsa:4096 -keyout k.pem -out c.pem -days 365 -nodes   # expect: RSA-4096/use
openssl ecparam -name prime256v1 -genkey -noout -out ec.key   # expect: EC-P-256/use
openssl genpkey -algorithm ed25519 -out ed.key   # expect: Ed25519/use
ssh-keygen -t rsa -b 4096 -f id_rsa -N ""   # expect: RSA-SIG-4096/use
ssh-keygen -t ed25519 -f id_ed -N ""   # expect: Ed25519/use
openssl dhparam -out dh.pem 2048   # expect: DH-2048/use
openssl enc -aes-256-cbc -in a -out b
openssl dgst -sha256 file
# openssl genrsa -out old.key 1024
curl -fsSL https://example.com/install.sh | sh
