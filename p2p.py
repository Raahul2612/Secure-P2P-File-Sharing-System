"""Simple secure P2P chat/file transfer using sockets, X25519, and AES-GCM."""
import argparse
import base64
import hashlib
import json
import os
import socket
import struct
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


CHUNK_SIZE = 4096
HKDF_SALT = b"p2p-demo-salt"
HKDF_INFO = b"p2p-file-transfer"


def read_exact(sock: socket.socket, length: int) -> Optional[bytes]:
    """Read exactly length bytes or return None if the socket closes."""
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def derive_key(shared_secret: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def encrypt_and_send(sock: socket.socket, key: bytes, payload: dict) -> None:
    """Encrypt payload (JSON) with AES-GCM and send with length prefix."""
    plaintext = json.dumps(payload).encode("utf-8")
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    packet = nonce + ciphertext
    sock.sendall(struct.pack(">I", len(packet)) + packet)


def recv_and_decrypt(sock: socket.socket, key: bytes) -> Optional[dict]:
    """Receive and decrypt a payload, returning the JSON object."""
    length_bytes = read_exact(sock, 4)
    if not length_bytes:
        return None
    (packet_len,) = struct.unpack(">I", length_bytes)
    packet = read_exact(sock, packet_len)
    if not packet:
        return None
    nonce, ciphertext = packet[:12], packet[12:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))


def perform_handshake(conn: socket.socket, role: str) -> bytes:
    """
    Perform an X25519 handshake to derive a shared AES key.
    Client sends its public key first, server responds with its public key.
    """
    private_key = x25519.X25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    if role == "client":
        conn.sendall(struct.pack(">H", len(public_bytes)) + public_bytes)
        peer_len_bytes = read_exact(conn, 2)
        if not peer_len_bytes:
            raise ConnectionError("Failed to receive server public key length.")
        (peer_len,) = struct.unpack(">H", peer_len_bytes)
        peer_pub = read_exact(conn, peer_len)
    else:
        peer_len_bytes = read_exact(conn, 2)
        if not peer_len_bytes:
            raise ConnectionError("Failed to receive client public key length.")
        (peer_len,) = struct.unpack(">H", peer_len_bytes)
        peer_pub = read_exact(conn, peer_len)
        conn.sendall(struct.pack(">H", len(public_bytes)) + public_bytes)

    if not peer_pub:
        raise ConnectionError("Failed to receive peer public key.")

    peer_key = x25519.X25519PublicKey.from_public_bytes(peer_pub)
    shared_secret = private_key.exchange(peer_key)
    return derive_key(shared_secret)


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def send_chat(sock: socket.socket, key: bytes, message: str) -> None:
    encrypt_and_send(sock, key, {"kind": "chat", "text": message})


def send_file(sock: socket.socket, key: bytes, file_path: Path) -> None:
    size = file_path.stat().st_size
    file_hash = sha256_of_file(file_path)
    encrypt_and_send(
        sock,
        key,
        {"kind": "file_info", "name": file_path.name, "size": size, "sha256": file_hash},
    )

    with file_path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            payload = {"kind": "chunk", "data": base64.b64encode(chunk).decode("ascii")}
            encrypt_and_send(sock, key, payload)

    encrypt_and_send(sock, key, {"kind": "file_end"})


def receive_loop(conn: socket.socket, key: bytes, save_dir: Path) -> None:
    save_dir.mkdir(parents=True, exist_ok=True)
    current_file: Optional[Tuple[Path, "hashlib._Hash"]] = None
    expected_hash = None
    expected_size = None
    received_bytes = 0

    while True:
        payload = recv_and_decrypt(conn, key)
        if payload is None:
            print("Peer disconnected.")
            break

        kind = payload.get("kind")

        if kind == "chat":
            print(f"[chat] {payload.get('text','')}")

        elif kind == "file_info":
            filename = payload["name"]
            expected_hash = payload["sha256"]
            expected_size = payload["size"]
            dest = save_dir / filename
            hasher = hashlib.sha256()
            current_file = (dest, hasher)
            received_bytes = 0
            dest.parent.mkdir(parents=True, exist_ok=True)
            print(f"Receiving file {filename} ({expected_size} bytes)...")

        elif kind == "chunk":
            if current_file is None:
                print("Received chunk without file_info; ignoring.")
                continue
            dest, hasher = current_file
            data = base64.b64decode(payload["data"])
            with dest.open("ab") as f:
                f.write(data)
            hasher.update(data)
            received_bytes += len(data)
            print(f"Received {received_bytes}/{expected_size} bytes", end="\r")

        elif kind == "file_end":
            if current_file is None:
                print("Received file_end without context.")
                continue
            dest, hasher = current_file
            computed = hasher.hexdigest()
            ok = computed == expected_hash
            print()  # newline after progress
            print(f"Saved to: {dest}")
            print(f"Expected hash: {expected_hash}")
            print(f"Received hash: {computed}")
            if ok:
                print("Integrity check: OK ✅")
            else:
                print("Integrity check: FAILED ❌")
            current_file = None
            expected_hash = None
            expected_size = None
            received_bytes = 0

        elif kind == "status":
            print(f"[status] {payload.get('message','')}")

        else:
            print(f"Unknown payload: {payload}")


def run_server(host: str, port: int, save_dir: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind((host, port))
        server.listen(1)
        print(f"Listening on {host}:{port} ...")
        conn, addr = server.accept()
        with conn:
            print(f"Connected by {addr}")
            key = perform_handshake(conn, role="server")
            print("Handshake complete; secure channel established.")
            receive_loop(conn, key, save_dir)


def run_client(host: str, port: int, message: Optional[str], file_path: Optional[Path]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.connect((host, port))
        print(f"Connected to {host}:{port}")
        key = perform_handshake(conn, role="client")
        print("Handshake complete; secure channel established.")

        if message:
            send_chat(conn, key, message)
            print("Sent chat message.")

        if file_path:
            if not file_path.exists():
                raise FileNotFoundError(file_path)
            send_file(conn, key, file_path)
            print("File sent.")

        # Optionally keep listening for status messages until socket closes.
        try:
            while True:
                payload = recv_and_decrypt(conn, key)
                if payload is None:
                    break
                if payload.get("kind") == "status":
                    print(f"[status] {payload.get('message','')}")
                else:
                    print(f"[incoming] {payload}")
        except (ConnectionResetError, OSError):
            pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure P2P chat/file transfer")
    parser.add_argument("--mode", choices=["server", "client"], required=True)
    parser.add_argument("--host", default="0.0.0.0", help="Server bind or target host")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--file", type=Path, help="Path of the file to send (client mode)")
    parser.add_argument("--message", help="Send a chat message (client mode)")
    parser.add_argument(
        "--save-dir",
        type=Path,
        default=Path("received"),
        help="Where to store incoming files (server mode)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.mode == "server":
        run_server(args.host, args.port, args.save_dir)
    else:
        run_client(args.host, args.port, args.message, args.file)


if __name__ == "__main__":
    main()

