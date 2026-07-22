"""
Host.py -- run by Alice.

Implements the "Host" side of the CSCI368 A1 secure UDP channel protocol
(password-authenticated Diffie-Hellman key exchange followed by an
RC4 + SHA-1 authenticated chat). Run Setup.py once first (in this same
directory) to create setup.txt.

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
    python3 Host.py [port]
Default port: 50007. Run this in one terminal window, then run
`python3 Client.py` (in the Bob/ directory) in another window.
"""

import hashlib
import secrets
import socket
import struct
import sys
import threading

SETUP_FILE = "setup.txt"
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


# --------------------------- setup / protocol ---------------------------
def load_setup():
    values = {}
    with open(SETUP_FILE, "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                values[k] = v
    return int(values["p"]), int(values["g"]), bytes.fromhex(values["H_PW"])


def do_handshake(sock, p, g, h_pw):
    print("Establishing Shared Session Key\n")

    # Step 1: B -> A: "Bob"  (received; not printed here -- see module docstring)
    data, client_addr = sock.recvfrom(4096)
    if data != b"Bob":
        print(f"Ignoring unexpected message from {client_addr}")
        return None, client_addr

    # Step 2: A -> B: E(H(PW), p, g, YA)
    a = secrets.randbelow(p - 3) + 2
    YA = pow(g, a, p)
    ct2 = E(h_pw, pack_ints(p, g, YA))
    sock.sendto(ct2, client_addr)
    show("A -> B", "E(H(PW), p, g, YA)", ct2)

    # Step 3: B -> A: E(H(PW), YB)  (received)
    sock.settimeout(15.0)
    try:
        data, addr = sock.recvfrom(8192)
        plain = D(h_pw, data)
        (YB,) = unpack_ints(plain, 1)
        if YB < 2:
            raise ValueError("malformed YB")
    except Exception:
        print("Login Failed - Incorrect Username or Password")
        sock.settimeout(None)
        return None, client_addr
    sock.settimeout(None)

    K = sha1(int_to_bytes(pow(YB, a, p)))

    # Step 4: A -> B: E(K, NA)
    NA = secrets.randbits(64)
    ct4 = E(K, int_to_bytes(NA, NONCE_LEN))
    sock.sendto(ct4, client_addr)
    show("A -> B", "E(K, NA)", ct4)

    # Step 5: B -> A: E(K, NA+1, NB)  (received)
    sock.settimeout(15.0)
    try:
        data, addr = sock.recvfrom(8192)
    except socket.timeout:
        print("Login Failed - Incorrect Username or Password")
        sock.settimeout(None)
        return None, client_addr
    sock.settimeout(None)
    plain = D(K, data)
    na1 = bytes_to_int(plain[:NONCE_LEN])
    NB = bytes_to_int(plain[NONCE_LEN:2 * NONCE_LEN])

    # Step 6: A -> B: E(K, NB+1) or "Login Failed"
    if na1 != NA + 1:
        fail = b"Login Failed"
        sock.sendto(fail, client_addr)
        show("A -> B", '"Login Failed"', fail)
        print("Login Failed - Incorrect Username or Password")
        return None, client_addr

    ct6 = E(K, int_to_bytes(NB + 1, NONCE_LEN))
    sock.sendto(ct6, client_addr)
    show("A -> B", "E(K, NB+1)", ct6)

    print("\nSecure Connection Established\n")
    return K, client_addr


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
        # Wipe the "A: " prompt currently on this line before printing the
        # incoming message (the input loop is blocked, so it can't do it).
        print("\r" + " " * 60 + "\r", end="")
        if not ok:
            print("[!] Discarded a message that failed the integrity check.")
            continue
        if msg == "exit":
            print(f"B: {msg}")   # show Bob's exit before we close
            print("Bob has left the chat. Closing the secure session.")
            stop_event.set()
            my_turn.set()   # unblock the input loop so it can exit
            break
        print(f"B: {msg}")
        # The peer has replied -- it's our turn again, so redraw the prompt
        # (the input loop uses input("") and relies on this) and open the gate.
        print("A: ", end="", flush=True)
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
    print("A: ", end="", flush=True)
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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PORT
    try:
        p, g, h_pw = load_setup()
    except FileNotFoundError:
        print(f"{SETUP_FILE} not found. Run 'python3 Setup.py' first.")
        sys.exit(1)
    except Exception as e:
        print(f"Exception: {e}")
        sys.exit(1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))

    try:
        K, client_addr = do_handshake(sock, p, g, h_pw)
    except Exception as e:
        print(f"Exception: {e}")
        sock.close()
        return

    if K is None:
        sock.close()
        return

    sock.connect(client_addr)
    sock.settimeout(None)
    chat_loop(sock, K)
    sock.close()


if __name__ == "__main__":
    main()
