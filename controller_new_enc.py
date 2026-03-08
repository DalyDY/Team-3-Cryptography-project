import socket
import json
import hashlib
import struct
import threading
import os
import numpy as np
import cv2

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from http.server import BaseHTTPRequestHandler, HTTPServer


# Config
SENDER_IP = "192.168.1.1"   # <-- change to sender device IP
PORT = 5000

AES_KEY = b"1234567890abcdef"

# Android detection
IS_ANDROID = (
    "ANDROID_STORAGE" in os.environ
    or "ANDROID_ROOT" in os.environ
    or "TERMUX_VERSION" in os.environ
    or ("com.termux" in os.environ.get("PREFIX", ""))
)

SAVE_PATH = "/storage/emulated/0/Download/received_video.mp4" if IS_ANDROID else "received_video.mp4"


# AES
def decrypt_aes(encrypted: bytes) -> bytes:
    iv = encrypted[:16]
    ciphertext = encrypted[16:]
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), 16)


# socket
def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while receiving")
        data += chunk
    return data


# ANDROID BROWSER STREAM (MJPEG)
latest_jpg = None
latest_lock = threading.Lock()

class MJPEGHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ["/", "/stream"]:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.end_headers()

        while True:
            with latest_lock:
                jpg = latest_jpg
            if jpg:
                try:
                    self.wfile.write(b"--frame\r\n")
                    self.wfile.write(b"Content-Type: image/jpeg\r\n\r\n")
                    self.wfile.write(jpg)
                    self.wfile.write(b"\r\n")
                except:
                    break  # client disconnected


def start_mjpeg_server(port=8000):
    server = HTTPServer(("0.0.0.0", port), MJPEGHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"[CONTROLLER] Android mode: open http://127.0.0.1:{port}/stream in your browser")


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SENDER_IP, PORT))
    print("[CONTROLLER] Connected to sender.")

    input("Press ENTER to START recording + livestream...")
    sock.sendall(b"START\n")

    # thread to send STOP while main thread keeps receiving frames
    def wait_stop():
        input("Press ENTER to STOP recording...")
        try:
            sock.sendall(b"STOP\n")
        except:
            pass

    threading.Thread(target=wait_stop, daemon=True).start()

    if IS_ANDROID:
        start_mjpeg_server(8000)
    else:
        print("[CONTROLLER] Desktop mode: showing OpenCV window.")

    print("[CONTROLLER] Livestream running...")

    # 1) Receive livestream frames until length == 0
    while True:
        (length,) = struct.unpack("!I", recv_exact(sock, 4))

        if length == 0:
            print("[CONTROLLER] Livestream ended marker received.")
            break

        encrypted_frame = recv_exact(sock, length)

        # Decrypt -> payload = SHA512(jpg)(64) || jpg
        try:
            payload = decrypt_aes(encrypted_frame)
        except Exception:
            continue  # skip bad/corrupted frame

        if len(payload) < 64:
            continue

        recv_hash = payload[:64]
        jpg = payload[64:]

        # Verify per-frame integrity
        if hashlib.sha512(jpg).digest() != recv_hash:
            continue  # spoofed/tampered/corrupted -> drop

        if IS_ANDROID:
            global latest_jpg
            with latest_lock:
                latest_jpg = jpg
        else:
            frame = cv2.imdecode(np.frombuffer(jpg, np.uint8), cv2.IMREAD_COLOR)
            if frame is not None:
                cv2.imshow("Controller Live", frame)
                cv2.waitKey(1)

    if not IS_ANDROID:
        cv2.destroyAllWindows()

    # 2) Receive final encrypted payload until socket closes
    print("[CONTROLLER] Receiving final encrypted video payload...")
    encrypted_data = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        encrypted_data += chunk

    sock.close()

    payload = decrypt_aes(encrypted_data)
    data = json.loads(payload)

    video_bytes = bytes.fromhex(data["video"])
    expected_hash = data["hash"]
    computed_hash = hashlib.sha512(video_bytes).hexdigest()

    if computed_hash != expected_hash:
        print("[CONTROLLER] ERROR: Hash mismatch! File corrupted.")
        return

    with open(SAVE_PATH, "wb") as f:
        f.write(video_bytes)

    print("[CONTROLLER] Video verified and saved to:")
    print(SAVE_PATH)


if __name__ == "__main__":
    main()
