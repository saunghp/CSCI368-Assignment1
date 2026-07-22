"""
Client.py -- run by Bob.

Implements the "Client" side of the CSCI368 A1 secure UDP channel protocol
(password-authenticated Diffie-Hellman key exchange followed by an
RC4 + SHA-1 authenticated chat). No setup step is needed on Bob's side --
Bob simply memorizes the password Alice chose in Alice/Setup.py.

  1: B -> A: "Bob"
  2: A -> B: E(H(PW), p, g, YA)          YA = g^a mod p
  3: B -> A: E(H(PW), YB)                YB = g^b mod p
  4: A -> B: E(K, NA)
  5: B -> A: E(K, NA+1, NB)
  6: A -> B: E(K, NB+1)  or  "Login Failed"
  K = SHA-1(g^ab mod p)

Then a secure chat: C = E(K, M || SHA1(K||M||K)); type 'exit' to quit.

Each side only prints the protocol messages *it sends* (not what it
receives), to keep the key-establishment trace on screen readable.

Usage:
    python3 Client.py [host_ip] [host_port]
Defaults: host_ip=127.0.0.1, host_port=50007.
"""

import hashlib
import secrets
import socket
import struct
import sys
import threading

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 50007
NONCE_LEN = 8   # bytes
HASH_LEN = 20   # SHA-1 digest length


# --------------------------- crypto helpers ---------------------------
def sha1(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def rc4(key: bytes, data: bytes) -> bytes:
    """RC4 stream cipher. Same function serves as both E() and D()."""
    S = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % kl]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out[n] = byte ^ S[(S[i] + S[j]) % 256]
    return bytes(out)


E = rc4
D = rc4


def pack_ints(*ints):
    parts = []
    for n in ints:
        raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
        parts.append(struct.pack(">H", len(raw)))
        parts.append(raw)
    return b"".join(parts)


def unpack_ints(data, count):
    ints = []
    off = 0
    for _ in range(count):
        (ln,) = struct.unpack(">H", data[off:off + 2])
        off += 2
        ints.append(int.from_bytes(data[off:off + ln], "big"))
        off += ln
    return ints


def int_to_bytes(n, length=256):
    return n.to_bytes(length, "big")


def bytes_to_int(b):
    return int.from_bytes(b, "big")


def make_secure_message(K, M):
    m = M.encode("utf-8")
    tag = sha1(K + m + K)
    return E(K, m + tag)


def parse_secure_message(K, ct):
    plain = D(K, ct)
    if len(plain) < HASH_LEN:
        return False, None
    m, tag = plain[:-HASH_LEN], plain[-HASH_LEN:]
    if sha1(K + m + K) != tag:
        return False, None
    return True, m.decode("utf-8", errors="replace")


def show(direction, desc, data):
    print(f"{direction}: {desc}")
    print(data)


# --------------------------- protocol ---------------------------
def prompt_password():
    pw = input("Enter password: ").strip()
    return sha1(pw.encode("utf-8"))


def do_handshake(sock, host_addr, h_pw):
    print("Establishing Shared Session Key\n")

    # Step 1: B -> A: "Bob"
    sock.sendto(b"Bob", host_addr)
    print("B -> A: 'Bob'")

    # Step 2: A -> B: E(H(PW), p, g, YA)  (received; not printed)
    data, addr = sock.recvfrom(8192)
    plain = D(h_pw, data)
    try:
        p, g, YA = unpack_ints(plain, 3)
        if not (2 <= g and 2 <= YA):
            raise ValueError("malformed parameters")
    except Exception:
        print("Login Failed - Incorrect Username or Password")
        return None

    # Step 3: B -> A: E(H(PW), YB)
    b = secrets.randbelow(p - 3) + 2
    YB = pow(g, b, p)
    ct3 = E(h_pw, pack_ints(YB))
    sock.sendto(ct3, host_addr)
    show("B -> A", "E(H(PW), YB)", ct3)

    K = sha1(int_to_bytes(pow(YA, b, p)))

    # Step 4: A -> B: E(K, NA)  (received; not printed)
    data, addr = sock.recvfrom(8192)
    plain = D(K, data)
    NA = bytes_to_int(plain[:NONCE_LEN])

    # Step 5: B -> A: E(K, NA+1, NB)
    NB = secrets.randbits(64)
    payload = int_to_bytes(NA + 1, NONCE_LEN) + int_to_bytes(NB, NONCE_LEN)
    ct5 = E(K, payload)
    sock.sendto(ct5, host_addr)
    show("B -> A", "E(K, NA+1, NB)", ct5)

    # Step 6: A -> B: E(K, NB+1) or "Login Failed"  (received; not printed)
    data, addr = sock.recvfrom(8192)
    if data == b"Login Failed":
        print("Login Failed - Incorrect Username or Password")
        return None

    plain = D(K, data)
    if bytes_to_int(plain[:NONCE_LEN]) != NB + 1:
        print("Login Failed - Incorrect Username or Password")
        return None
    print("\nSecure Connection Established\n")
    return K


def receiver_loop(sock, K, stop_event, my_turn):
    while not stop_event.is_set():
        try:
            sock.settimeout(0.5)
            data = sock.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            break
        ok, msg = parse_secure_message(K, data)
        # Wipe the "B: " prompt currently on this line before printing the
        # incoming message (the input loop is blocked, so it can't do it).
        print("\r" + " " * 60 + "\r", end="")
        if not ok:
            print("[!] Discarded a message that failed the integrity check.")
            continue
        if msg == "exit":
            print(f"A: {msg}")   # show Alice's exit before we close
            print("Alice has left the chat. Closing the secure session.")
            stop_event.set()
            my_turn.set()   # unblock the input loop so it can exit
            break
        print(f"A: {msg}")
        # The peer has replied -- it's our turn again, so redraw the prompt
        # (the input loop uses input("") and relies on this) and open the gate.
        print("B: ", end="", flush=True)
        my_turn.set()


def chat_loop(sock, K):
    stop_event = threading.Event()
    # Turn gate: whoever holds it may send. It starts set so either side
    # can send the first message; after that the two sides strictly
    # alternate (you cannot send again until the peer's reply arrives).
    my_turn = threading.Event()
    my_turn.set()
    t = threading.Thread(target=receiver_loop, args=(sock, K, stop_event, my_turn), daemon=True)
    t.start()
    # The prompt is drawn here once for the opening turn, then redrawn by
    # receiver_loop after each incoming message; input("") never draws its own.
    print("B: ", end="", flush=True)
    try:
        while not stop_event.is_set():
            my_turn.wait()              # block until it is our turn to send
            if stop_event.is_set():
                break
            try:
                msg = input("")
            except EOFError:
                msg = "exit"
            if stop_event.is_set():
                break
            my_turn.clear()             # close our turn before sending
            sock.send(make_secure_message(K, msg))
            if msg == "exit":
                stop_event.set()
                break
    finally:
        stop_event.set()
        my_turn.set()
        t.join(timeout=1)


def main():
    host_ip = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_HOST
    host_port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    host_addr = (host_ip, host_port)

    h_pw = prompt_password()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    try:
        K = do_handshake(sock, host_addr, h_pw)
    except Exception as e:
        print(f"Exception: {e}")
        sock.close()
        return

    if K is None:
        sock.close()
        return

    sock.connect(host_addr)
    sock.settimeout(None)
    chat_loop(sock, K)
    sock.close()


if __name__ == "__main__":
    main()
