# VPN Tunnel

A client and server that carry IP packets between two TUN interfaces over UDP. The two sides set up a session over TLS, and the user then logs in with a username and password.

## Build

Linux with the OpenSSL development headers:

```bash
gcc -std=gnu99 -o tun_server tun_server.c -lssl -lcrypto
gcc -std=gnu99 -o tun_client tun_client.c -lssl -lcrypto
```

`tun_server_multi.c` is an experimental server for more than one client.

## Run

Put `ca.crt` and each side's certificate and private key (`server.crt`, `server.key`, `client.crt`, `client.key`) in the working directory. The server also needs a `users.db` file with one `username salt sha256_hash` line per user. Set the private key passphrase in the environment:

```bash
read -rs VPN_KEY_PASSPHRASE && export VPN_KEY_PASSPHRASE
sudo --preserve-env=VPN_KEY_PASSPHRASE ./tun_server 30010
sudo --preserve-env=VPN_KEY_PASSPHRASE ./tun_client 192.168.15.6 30010
```

## Known weaknesses

I kept the original lab design. A real VPN should not do these things:

- **Packet integrity uses plain MD5, not a keyed MAC.** The functions are named `HMAC`, but no key is involved. An AEAD cipher such as AES-GCM or ChaCha20-Poly1305 would fix this.
- **The AES-CBC IV is reused** across packets in a session.
- **Passwords are stored as salted SHA-256.** A slow password hash such as Argon2id is the right choice.
- **There is no replay protection.**

For real use, choose WireGuard or IPsec.
