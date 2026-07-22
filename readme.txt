CSCI368 Network Security - Assignment 1
Secure UDP channel via password-authenticated Diffie-Hellman key exchange
============================================================================

LANGUAGE: Python 3. No third-party libraries are
required -- only the Python standard library (socket, hashlib, secrets,
struct, threading). Run `python3 --version` to check your own version.

DIRECTORY LAYOUT
  Alice/
    Setup.py   - one-time setup: prompts for the shared password PW and
                  writes setup.txt (p, g, H(PW))
    Host.py    - the "Host" program, run by Alice
  Bob/
    Client.py  - the "Client" program, run by Bob

Each of Host.py and Client.py is fully self-contained (all DH/RC4/SHA-1
logic is inlined in the file itself), so either directory can be copied
and run independently.

CITED SOURCES
  The Diffie-Hellman parameters (p, g) are taken from RFC 3526 Group 14,
  a standard 2048-bit MODP group (g = 2), which is a well-known published
  safe-prime group used in cryptographic protocols such as IKE.

  RFC 3526 – More Modular Exponential (MODP) Diffie-Hellman Groups for IKE:
  https://datatracker.ietf.org/doc/html/rfc3526#section-3

  Using standardized Diffie-Hellman parameters is common practice because
  they are publicly vetted, widely trusted, and interoperable. New random
  private values (a and b) are generated for every session, producing a
  fresh shared session key.

  All other code (RC4 implementation, SHA-1 usage, the key establishment
  protocol, and the secure messaging protocol) was written from scratch
  for this assignment. The RC4 and SHA-1 implementations follow their
  public specifications (the RC4 KSA/PRGA algorithm and FIPS 180-1,
  respectively).

HOW TO COMPILE
  No compilation needed (Python is interpreted). Just make sure `python3`
  is on your PATH.

HOW TO RUN
  1. Open a terminal, cd into the Alice/ directory, and run the one-time
     setup script:

         cd Alice
         python3 Setup.py

     Enter a shared password PW (at least 6 alphanumeric characters) when
     prompted. This writes setup.txt containing p, g and H(PW) (SHA-1 hash
     of PW) -- the plaintext password itself is never written to disk.
     Tell Bob this password out of band so he can type it into Client.py.

  2. In that same terminal (still inside Alice/), start the Host:

         python3 Host.py

     By default it listens on 127.0.0.1:50007. Pass a different port as an
     argument if needed: `python3 Host.py 6000`.

  3. Open a SECOND terminal, cd into the Bob/ directory, and start the
     Client:

         cd Bob
         python3 Client.py

     Enter the same password PW when prompted. By default it connects to
     127.0.0.1:50007 (override with `python3 Client.py 127.0.0.1 6000`).

  4. On success both windows print "Secure Connection Established" and
     drop into a chat prompt. Alice's prompt is "A: ", Bob's is "B: ".
     Type a message and press Enter -- it is encrypted and authenticated
     under the session key K (RC4 + SHA-1) and appears on the other side.

  5. Type `exit` (Enter) on either side to close the secure session; both
     programs terminate.

  6. To see the failure path, restart both Host.py and Client.py and enter
     a WRONG password on the Bob/Client.py side. Both sides print
     "Login Failed - Incorrect Username or Password" and exit.

DISPLAY OF PROTOCOL MESSAGES
  While establishing the session key, each side prints only the messages
  *it sends* (labelled "A -> B: ..." on Host.py, "B -> A: ..." on
  Client.py), followed by the raw ciphertext bytes actually placed on the
  wire, e.g.:
      A -> B: E(H(PW), p, g, YA)
      b'\xcdl...'
  where YA = g^a mod p and YB = g^b mod p.

PROTOCOL SUMMARY
  1: B -> A: "Bob"
  2: A -> B: E(H(PW), p, g, YA)
  3: B -> A: E(H(PW), YB)
  4: A -> B: E(K, NA)
  5: B -> A: E(K, NA+1, NB)
  6: A -> B: E(K, NB+1)  or  "Login Failed"
  where K = SHA-1(g^ab mod p), and E is the RC4 stream cipher.

  Chat messages:
    Sender:   hash = SHA1(K || M || K);  C = E(K, M || hash)
    Receiver: decrypt C with K, split off the last 20 bytes as hash',
              recompute SHA1(K || M || K) and compare; accept M only if
              they match, otherwise discard/report an error.

NOTES
  - All traffic is sent to 127.0.0.1 as required for marking convenience.
  - RC4 is used strictly because the assignment specifies it; it is a
    known-weak/deprecated cipher and would not be an appropriate choice
    for a real production system.
  - Nonces NA/NB are random 64-bit integers generated with Python's
    `secrets` module (cryptographically secure RNG).
  - The chat is strictly turn-based. Either Alice or Bob may send the
    first message, but once a side sends, it cannot send again until the
    other side replies -- the two alternate. One side cannot send many
    consecutive messages before the other responds. (A turn gate shared
    between each side's input loop and its receiver thread enforces this.)
