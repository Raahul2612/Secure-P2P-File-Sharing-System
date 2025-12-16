# Secure P2P File Sharing System

Python-based peer-to-peer chat and file transfer tool with X25519 key exchange, AES-GCM encryption, chunked transfer, and SHA-256 integrity verification.

## Setup

```bash
pip install -r requirements.txt
```

## Usage

Open two terminals on the same network.

**On the receiving side (server):**
```bash
python p2p.py --mode server --host 0.0.0.0 --port 5000 --save-dir received
```

**On the sending side (client):**
```bash
# Send a file
python p2p.py --mode client --host <server-ip> --port 5000 --file path/to/file

# Send a chat message
python p2p.py --mode client --host <server-ip> --port 5000 --message "hello"
```

## How it works
- Socket-based client/server; manual IP entry (Option A).
- X25519 Diffie-Hellman handshake derives a shared AES-256-GCM key.
- File is read in 4KB chunks, each chunk is base64-wrapped, encrypted, sent, decrypted, and written to disk.
- SHA-256 hashes of original vs. received file are compared for integrity.

## Notes
- Default port is 5000; adjust `--port` as needed.
- To auto-discover peers (Option B), you can extend this by sending a UDP broadcast on your LAN to advertise the listening port, then connect over TCP using the discovered address.