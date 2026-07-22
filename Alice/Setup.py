"""
Setup.py -- run once by Alice to initialize the Host.

Generates/uses fixed Diffie-Hellman parameters (p, g) and stores the SHA-1
hash of the shared password PW into setup.txt, which Host.py reads on
startup. The plaintext password itself is never written to disk.

DH parameters source: RFC 3526, "More Modular Exponential (MODP)
Diffie-Hellman groups for IKE", Group 14 (2048-bit MODP Group), g = 2.
https://datatracker.ietf.org/doc/html/rfc3526#section-3

Usage:
    python3 Setup.py
"""

import hashlib

# RFC 3526 Group 14 (2048-bit MODP group)
_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD"
    "129024E088A67CC74020BBEA63B139B22514A08798E3404"
    "DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C"
    "245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406"
    "B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE"
    "45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD"
    "24CF5F83655D23DCA3AD961C62F356208552BB9ED529077"
    "096966D670C354E4ABC9804F1746C08CA18217C32905E46"
    "2E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF"
    "06F4C52C9DE2BCBF6955817183995497CEA956AE515D226"
    "1898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(_P_HEX, 16)
G = 2

SETUP_FILE = "setup.txt"


def main():
    try:
        pw = input("Enter password: ").strip()
        if len(pw) < 6 or not pw.isalnum():
            print("Password must be at least 6 alphanumeric characters.")
            return

        h_pw = hashlib.sha1(pw.encode("utf-8")).hexdigest()

        with open(SETUP_FILE, "w", encoding="ascii") as f:
            f.write(f"p={P}\n")
            f.write(f"g={G}\n")
            f.write(f"H_PW={h_pw}\n")

        print("Host Setup Completed")
    except Exception as e:
        print(f"Exception: {e}")


if __name__ == "__main__":
    main()
