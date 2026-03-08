import cv2
import socket
import os
import time
import json
import hashlib
import struct

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad


# Config
HOST = "0.0.0.0"
PORT = 5000

AES_KEY = b"1234567890abcdef"  # 16 bytes (AES-128)
VIDEO_FILE = "device_video.mp4"

FPS = 20
WIDTH, HEIGHT = 640, 480
JPEG_QUALITY = 70  # lower = faster, less bandwidth


# AES
def encrypt_aes(data: bytes) -> bytes:
    iv = os.urandom(16)
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(data, 16))
    return iv + encrypted


# Livestream: AES + SHA512 per frame
def send_frame(conn, frame):
    """
    Packet format (per frame):
      payload = SHA512(jpg) (64 bytes) || jpg
      encrypted = iv (16) || AES-CBC(padded(payload))
      send: uint32 length + encrypted
    """
    ok, buf = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), JPEG_QUALITY])
    if not ok:
        return

    jpg = buf.tobytes()

    frame_hash = hashlib.sha512(jpg).digest()  # 64 bytes
    payload = frame_hash + jpg                 # H(frame) || frame

    encrypted = encrypt_aes(payload)
    conn.sendall(struct.pack("!I", len(encrypted)) + encrypted)


def recv_cmd_nonblock(conn) -> str:
    """Non-blocking-ish command check (START/STOP)."""
    try:
        data = conn.recv(1024)
        if not data:
            return ""
        return data.decode(errors="ignore").strip()
    except socket.timeout:
        return ""


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((HOST, PORT))
    sock.listen(1)

    print(f"[SENDER] Waiting for controller on {HOST}:{PORT} ...")
    conn, addr = sock.accept()
    print("[SENDER] Controller connected:", addr)

    # wait for START
    conn.settimeout(None)
    cmd = conn.recv(1024).decode(errors="ignore").strip()
    if cmd != "START":
        print("[SENDER] Expected START, got:", cmd)
        conn.close()
        sock.close()
        return

    print("[SENDER] START received. Recording + livestreaming...")

    cap = cv2.VideoCapture(0)
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, WIDTH)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, HEIGHT)

    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    out = cv2.VideoWriter(VIDEO_FILE, fourcc, FPS, (WIDTH, HEIGHT))

    # allow STOP checks during loop
    conn.settimeout(0.001)

    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                print("[SENDER] Camera read failed.")
                break

            # record
            out.write(frame)

            # livestream
            try:
                send_frame(conn, frame)
            except Exception as e:
                print("[SENDER] Livestream send error:", e)
                break

            # optional local preview
            cv2.imshow("Sender Preview", frame)
            cv2.waitKey(1)

            # check STOP command
            cmd = recv_cmd_nonblock(conn)
            if cmd == "STOP":
                print("[SENDER] STOP received.")
                break

    finally:
        cap.release()
        out.release()
        cv2.destroyAllWindows()

    # tell controller livestream ended
    try:
        conn.sendall(struct.pack("!I", 0))  # end marker
    except:
        pass

    time.sleep(0.2)

    # send final video (encrypted JSON payload)
    if not os.path.exists(VIDEO_FILE) or os.path.getsize(VIDEO_FILE) == 0:
        print("[SENDER] ERROR: Video file missing/empty.")
        conn.close()
        sock.close()
        return

    with open(VIDEO_FILE, "rb") as f:
        video_bytes = f.read()

    video_hash = hashlib.sha512(video_bytes).hexdigest()

    payload_dict = {
        "hash": video_hash,
        "video": video_bytes.hex()
    }
    payload = json.dumps(payload_dict).encode()

    encrypted_payload = encrypt_aes(payload)

    print("[SENDER] Sending final encrypted video payload...")
    conn.sendall(encrypted_payload)

    conn.close()
    sock.close()
    print("[SENDER] Done. Controller should have the video.")


if __name__ == "__main__":
    main()
