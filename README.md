# Crypto Tool

An interactive cryptographic simulator, security analysis lab, and REST API built with Python and Flask. The project combines step-by-step algorithm visualizations, modern AEAD and asymmetric ciphers, post-quantum simulations, zero-knowledge proofs, multi-party computation, cryptanalysis and attack demonstrations, steganography, PKI tooling, and client-side WebCrypto in a single unified codebase.

---

## Table of Contents

1. [Features Overview](#features-overview)
2. [Quick Start](#quick-start)
3. [Command-Line Interface](#command-line-interface)
4. [REST API Reference](#rest-api-reference)
5. [Deployment (Vercel and Docker)](#deployment-vercel-and-docker)
6. [Project Structure](#project-structure)
7. [Testing](#testing)
8. [Security Notes](#security-notes)
9. [License](#license)

---

## Features Overview

### Symmetric, Asymmetric, and Specialized Ciphers
- **Modern AEAD & Symmetric**: AES-256-GCM, AES-256-CBC, AES-256-CTR, AES-ECB (educational comparison), AES-256-CCM, AES-SIV (nonce-misuse resistant), ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305, Salsa20, Ascon-128 (NIST SP 800-232), Camellia, Blowfish, DES, 3DES, RC4, Serpent, and Twofish.
- **Asymmetric & Key Exchange**: RSA-OAEP (2048-bit), ECC/ECIES (`secp256r1`), X25519, ECDH, and Hybrid RSA + AES-GCM encryption.
- **Format-Preserving & Homomorphic**: Feistel-based Format-Preserving Encryption (FPE) and Paillier additive homomorphic encryption.
- **Classical Ciphers**: Playfair, Hill (2x2 matrix), Vigenere, Double Rail Fence, Double Columnar Transposition, Caesar, ROT13, Atbash, Affine, Beaufort, Autokey, Enigma, ADFGVX, Bifid, Four-Square, Scytale, Baconian, and Homophonic substitution.

### Hashing, KDFs, Signatures, PKI, and Identity
- **Hashing & MACs**: MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b, BLAKE2s, BLAKE3-style parallel chunk tree hash, and HMAC.
- **Key Derivation & Wallets**: Argon2id, PBKDF2-HMAC-SHA256, scrypt, HKDF, and BIP-39 mnemonic + HD seed derivation.
- **Encodings**: Base64, Base32, Base58, Hex, Binary, URL encoding, and Morse code.
- **Digital Signatures & Certificates**: Ed25519, ECDSA (including RFC 6979 deterministic nonces), RSA-PSS, MuSig-style signature aggregation, JWT creation/inspection, 3-tier PKI chain builder (Root CA, Intermediate CA, Leaf CSR/Certificate), OpenSSH Ed25519 keygen/fingerprints, ASCII-armored PGP inspection, RFC 3161 timestamping, RFC 9421 HTTP Message Signatures, and RFC 6238 TOTP/HOTP.
- **WebAuthn & Virtual HSM**: WebAuthn/FIDO2 `authData` inspector and a Virtual HSM (`PKCS#11`-style non-exportable key slots with 3-attempt PIN lockout).

### Post-Quantum, Protocols, Threshold Crypto, ZKP, and MPC
- **Post-Quantum Cryptography**: ML-KEM, ML-DSA, Hybrid `X25519 + ML-KEM-768` (with optional `liboqs`/`oqs` detection), SPHINCS+ (WOTS+ demo), and Falcon-512 compact simulation.
- **Protocol Simulators**: TLS 1.3 1-RTT handshake, unauthenticated Diffie-Hellman MitM attack, Signal Double Ratchet, and Noise Protocol (`Noise_XX_25519_AESGCM_SHA256`).
- **Threshold & Zero-Knowledge**: Shamir's Secret Sharing (`GF(2^521 - 1)`), 2-of-3 Threshold Schnorr signatures, FROST-style Distributed Key Generation (DKG), Schnorr ZK identification, Pedersen homomorphic commitments with bit-decomposition range proofs, R1CS arithmetic circuits (`f(x) = x^3 + x + 5`), Merkle trees, Verifiable Random Functions (VRF), RSA accumulators, and pairing-style IBE/BLS demos.
- **Multi-Party Computation (MPC)**: 1-out-of-2 Oblivious Transfer and Yao's Garbled Circuit 4-bit Millionaires' comparator.

### Cryptanalysis, Attack Lab, and Security Auditing
- **Attack Demonstrations**: AES-CBC PKCS#7 Padding Oracle attack, Stream/CTR nonce reuse XOR recovery, ECDSA `secp256r1` nonce ($k$) reuse private-key recovery, SHA-256 length extension attack, RSA $e=3$ / common modulus / Wiener / Hastad broadcast attacks, Bleichenbacher PKCS#1 v1.5 oracle demo, differential cryptanalysis on a 4-round toy SPN, JWT `alg:none` and weak secret cracking, and constant-time (`hmac.compare_digest`) vs. naive `==` timing comparison.
- **Auditing & Analysis**: Entropy, Index of Coincidence, frequency analysis, Kasiski/Friedman key-length estimation, substitution hill-climbing solver, known-plaintext XOR recovery, PRNG quality testing (Chi-square and autocorrelation), 2D Gauss lattice basis reduction, automated Enigma rotor cracker, secret/key-policy scanner, X.509 policy auditor, binary Shannon entropy heatmap, and Unicode homoglyph detector.

### Media, Vault, Pipeline, and Web UI
- **Steganography & Media**: PNG LSB steganography and steganalysis, zero-width text steganography, WAV LSB and spectrogram tone steganography, GIF89a comment steganography, PNG/JPEG/PDF/DOCX metadata sanitization, 3-pass DoD 5220.22-M file shredder, chunked AES-GCM streaming encryption, `.ctool` self-describing envelopes, batch ZIP encryption, and split archives.
- **Visualizers & Developer Tools**: AES-128 round-by-round 4x4 state matrix inspector, RSA modular exponentiation and ECC point-addition visualizer, `GF(2^8)` finite field calculator, bit-diff viewer, cipher comparison matrix, multi-language code snippet generator, CyberChef-style operation pipeline, Argon2id + AES-GCM encrypted vault, interactive course, CTF lab with SQLite scoreboard, and client-side `SubtleCrypto` mode.

---

## Quick Start

### Prerequisites

- Python 3.8 or higher
- `pip`

### Installation

```bash
git clone https://github.com/mehaln/crypto_tool.git
cd crypto_tool

python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

### Running the Web Application

```bash
python app.py
```

Open `http://localhost:5000` in your browser. Interactive API documentation is available at `http://localhost:5000/docs`, and the OpenAPI 3.0 specification is served at `http://localhost:5000/api/openapi.json`.

### Desktop GUI Simulator

```bash
python main.py
# Select option 2 to launch the Tkinter GUI simulator
```

---

## Command-Line Interface

`main.py` provides both an interactive mode (when invoked with no arguments) and scriptable subcommands (supporting `--stdin` / `"-"` where applicable):

```bash
# Hashing and encodings
python main.py hash "hello" --algo sha256
echo -n "hello" | python main.py hash - --algo blake2b

# AES-256-GCM encryption and decryption
python main.py encrypt "Sensitive payload"
python main.py decrypt <ciphertext_hex> --key-hex <key_hex> --iv-hex <iv_hex> --tag-hex <tag_hex>

# Key generation, signing, and verification
python main.py keygen --algo ed25519
python main.py keygen --algo ssh
python main.py sign "message" --key-file private.pem --algo ed25519
python main.py verify "message" --sig-b64 <sig> --pub-file public.pem --algo ed25519

# Shamir's Secret Sharing and TOTP
python main.py sss split --secret "MasterKey" -n 5 -k 3
python main.py sss combine --shares "1:..." "2:..." "3:..."
python main.py totp

# Pipeline, Attack Lab, Steganography, and Analysis
python main.py pipeline "hello" --steps '[{"op":"caesar","params":{"shift":3}},{"op":"base64_encode"}]'
python main.py attack ecdsa-k
python main.py stego hide "Visible cover text" --secret "hidden"
python main.py identify "48656c6c6f"
python main.py crack "KHOOR ZRUOG" --cipher caesar
python main.py benchmark --size 4096

# Encrypted folder sync and shell completion
python main.py sync encrypt ./plain_dir ./encrypted_dir
python main.py completion --shell zsh
```

---

## REST API Reference

### Core Cipher & Utility Endpoints

| Category | Endpoints | Description |
| --- | --- | --- |
| Symmetric | `POST /api/aes`, `/api/des`, `/api/3des`, `/api/blowfish`, `/api/chacha20` | Encrypt text or uploaded files (each has a matching `*-simulate`, `/api/decrypt-*`, and `/api/download-*-binary` route) |
| Asymmetric | `POST /api/rsa`, `/api/ecc` | RSA-OAEP and ECC/ECIES encryption, simulation, decryption, and binary download |
| Classical | `POST /api/playfair`, `/api/hill`, `/api/vigenere`, `/api/railfence`, `/api/columnar` | Classical cipher encryption, simulation, decryption, and binary download |
| Utility | `POST /api/decrypt`, `GET /health`, `GET /docs`, `GET /api/openapi.json` | Universal decryption, health check, Swagger-style UI, and OpenAPI schema |

### Toolkit Endpoints (`/api/toolkit/*`)

| Group | Endpoints |
| --- | --- |
| Hashing, KDF & Encoding | `POST /api/toolkit/hash`, `/api/toolkit/hmac`, `/api/toolkit/kdf`, `/api/toolkit/encode` |
| Signatures, KEX & PKI | `POST /api/toolkit/sign/keygen`, `/api/toolkit/sign`, `/api/toolkit/verify`, `/api/toolkit/kex`, `/api/toolkit/jwt`, `/api/toolkit/x509` |
| Post-Quantum & Modes | `POST /api/toolkit/pqc/kem`, `/api/toolkit/pqc/dsa`, `/api/toolkit/classical-extra`, `GET/POST /api/toolkit/mode-visualizer` |
| Cryptanalysis & Stego | `POST /api/toolkit/identify`, `/api/toolkit/crack`, `/api/toolkit/stego/text`, `/api/toolkit/stego/image` |
| Keys, Envelopes & CTF | `POST /api/toolkit/password-strength`, `GET/POST /api/toolkit/random`, `POST /api/toolkit/key-inspect`, `/api/toolkit/hybrid`, `/api/toolkit/avalanche`, `GET/POST /api/toolkit/benchmark`, `POST /api/toolkit/envelope`, `/api/toolkit/batch-zip`, `GET/POST /api/toolkit/ctf` |

### Extended Lab Endpoints (`/api/v4/*`, `/api/v5/*`, `/api/v6/*`)

| Group | Endpoints |
| --- | --- |
| Protocols | `POST /api/v4/protocols/tls13`, `dh-mitm`, `double-ratchet`, `noise-xx` |
| Threshold & ZKP | `POST /api/v4/sss/split`, `sss/combine`, `threshold-sig`, `zkp/schnorr`, `zkp/pedersen`, `/api/v5/zkp/r1cs`, `/api/v6/frost-dkg` |
| Advanced Ciphers & PQC | `POST /api/v4/ciphers/aead`, `fpe`, `paillier`, `bip39`, `classical`, `/api/v5/pqc/hybrid`, `merkle`, `vrf`, `accumulator`, `musig`, `ciphers/serpent-twofish`, `/api/v6/ibe-bls`, `ope`, `pqc/sphincs-falcon`, `rfc6979`, `blake3-tree` |
| Attack Lab & Auditing | `POST /api/v4/attacks/*` (`padding-oracle`, `nonce-reuse`, `ecdsa-k-reuse`, `length-extension`, `rsa`, `jwt`, `timing`), `/api/v4/analyze/*` (`kasiski`, `hill-climb`, `hash-crack`, `prng`), `/api/v5/audit/*` (`secrets`, `bleichenbacher`, `lattice`, `enigma-crack`, `x509`), `/api/v6/cryptanalysis/differential`, `wiener-hastad`, `vuln-oracle`, `entropy-heatmap` |
| MPC, WebAuthn & HSM | `POST /api/v5/mpc/ot`, `mpc/garbled`, `webauthn/inspect`, `hsm` |
| PKI, Vault & Tools | `POST /api/v4/pki/chain`, `ssh/keygen`, `pgp/inspect`, `totp`, `/api/v4/vault/*`, `pipeline`, `visualize/aes-rounds`, `visualize/math`, `GET /api/v4/comparison-matrix`, `POST /api/v4/snippets`, `/api/v4/media/wav-stego`, `media/qr`, `POST /api/v5/timestamp`, `GET/POST /api/v5/scoreboard`, `spot-bug`, `GET /api/v5/stream/progress`, `GET/POST /api/v6/course`, `room/<id>`, `POST /api/v6/homoglyphs`, `gf256`, `bit-diff`, `rfc9421` |

### Optional Security Middleware

- Set `CRYPTO_TOOL_API_KEY` in the environment to require an `X-API-Key` header (or `api_key` query parameter) on all `/api/*` endpoints.
- Rate limiting and CORS headers are enabled on API routes via `app.py` and `config.py`.

---

## Deployment (Vercel and Docker)

### Vercel Serverless Deployment

The repository includes `vercel.json`, `api/index.py`, and `.vercelignore`:
- All incoming routes are mapped to `api/index.py` via `@vercel/python`.
- Ephemeral state (`.vault.ctool` and `.ctool_scoreboard.db`) defaults to `tempfile.gettempdir()` (`/tmp`) so the application operates cleanly on Vercel's read-only filesystem.
- Tests, `.venv/`, Tkinter GUI files, and Docker configuration are excluded from the deployment bundle via `.vercelignore`.

### Docker

```bash
docker compose up --build
```

This builds the image from `Dockerfile` (Python 3.12-slim + Gunicorn) and exposes port `5000`.

---

## Project Structure

```text
crypto_tool/
├── api/
│   └── index.py               # Vercel serverless WSGI entrypoint
├── app.py                     # Flask application, core cipher routes, security middleware
├── toolkit_routes.py          # Unified Flask Blueprint (/api/toolkit/*, /api/v4/*, /api/v5/*, /api/v6/*, /docs)
├── main.py                    # Interactive CLI/GUI launcher and argparse subcommands
├── crypto_frontend.html       # Single-page Web UI, visualizations, command palette, and WebCrypto lab
├── config.py                  # Application configuration and rate-limit defaults
├── setup.py                   # Package setup (crypto-tool and ctool console scripts)
├── requirements.txt           # Python dependencies
├── vercel.json                # Vercel routing configuration
├── .vercelignore              # Vercel deployment exclusions
├── Dockerfile                 # Container image definition
├── docker-compose.yml         # Container service configuration
├── test_suite_full.py         # Unified pytest suite (protocols, ZKP, MPC, attacks, fuzzing, API)
├── test_toolkit_v3.py         # Toolkit v3.0 functional and API tests
├── test_crypto.py             # Core AES-CBC/GCM tests
├── test_new_algorithms.py     # Symmetric, ECC, and classical cipher tests
├── algorithms/
│   ├── __init__.py
│   ├── aes.py                 # AES-CBC and AES-GCM primitives
│   ├── symmetric.py           # DES, 3DES, Blowfish, and ChaCha20
│   ├── classical.py           # Playfair, Hill, Vigenere, Rail Fence, and Columnar
│   ├── ecc.py                 # ECC/ECIES implementation
│   ├── hashing.py             # Cryptographic hashes, HMAC, KDFs, and encodings
│   ├── signatures.py          # Ed25519, ECDSA, RSA-PSS, X25519/ECDH, JWT, and X.509
│   ├── pqc.py                 # ML-KEM, ML-DSA, Hybrid X25519+ML-KEM, R1CS, Merkle, VRF, FROST, IBE/BLS, SPHINCS+/Falcon
│   ├── modes_and_ciphers.py   # Block mode visualizer, ChaCha20-Poly1305, Camellia, RC4, Enigma
│   ├── advanced_ciphers.py    # AES-CCM/SIV, XChaCha20, Salsa20, Ascon-128, FPE, Paillier, BIP-39, extra classical ciphers
│   ├── protocols.py           # TLS 1.3, DH MitM, Signal Double Ratchet, Noise XX
│   ├── threshold_zkp.py       # Shamir SSS, Threshold Schnorr, Schnorr ZKP, Pedersen & Range Proof
│   ├── attacks.py             # Padding Oracle, Nonce Reuse, ECDSA k-Reuse, Length Ext, RSA, JWT, Timing, Differential, Wiener/Hastad
│   └── mpc_fido.py            # Oblivious Transfer, Garbled Circuit, WebAuthn Inspector, Virtual HSM
├── identification/
│   ├── __init__.py
│   ├── analyzer.py            # Entropy, IoC, frequency analysis, hash/cipher ID, and classical crackers
│   ├── advanced_analyzer.py   # Kasiski/Friedman, hill-climbing, KPA XOR, hash cracker, PRNG tester
│   └── security_auditor.py    # Secret scanner, Bleichenbacher, 2D Gauss lattice, Enigma cracker, X.509 policy
├── simulation/
│   ├── __init__.py
│   ├── simulator.py           # Command-line block simulation
│   └── gui_simulator.py       # Tkinter desktop GUI simulator
└── utils/
    ├── __init__.py
    ├── key_generator.py       # Key and IV generation helpers
    ├── file_handler.py        # Binary file I/O helpers
    ├── file_crypto.py         # File encryption and JSON envelope helpers
    ├── steganography.py       # PNG LSB and zero-width text steganography
    ├── advanced_media.py      # Chunked AES-GCM, WAV LSB stego, PNG steganalysis, metadata stripper, QR SVG
    ├── key_manager.py         # Password strength, CSPRNG bundle, PEM/JWK, hybrid encryption
    ├── pki_identity.py        # 3-tier PKI chain, OpenSSH Ed25519, PGP armor, TOTP
    ├── vault.py               # Argon2id + AES-256-GCM encrypted keystore
    ├── pipeline.py            # Chained operation pipeline engine
    ├── visualizers.py         # AES-128 round inspector, RSA/ECC math, comparison matrix, code snippets
    ├── benchmarks.py          # Avalanche analysis and cipher throughput benchmarks
    ├── envelope.py            # Self-describing .ctool envelopes and batch ZIP encryption
    ├── ctf_lab.py             # Interactive CTF challenges with dynamic flags
    └── platform_tools.py      # Scoreboard, RFC 3161, GIF/PDF/DOCX tools, shredder, course, room relay, sync, PCAP, GF(2^8)
```

---

## Testing

Run the full test suite:

```bash
python -m pytest -v test_suite_full.py
python test_toolkit_v3.py
python test_crypto.py
python test_new_algorithms.py
```

Continuous Integration is configured in `.github/workflows/ci.yml` to run all four suites on every push and pull request.

---

## Security Notes

**Notice:** This project is intended for **educational, research, and demonstration purposes**.

- Simulation and educational modules (such as toy lattice parameters, compact ciphers, and the deliberately vulnerable padding oracle endpoint) are not meant for production security.
- Debug mode is disabled by default (`FLASK_DEBUG=False` in `config.py`).
- For production workloads, always rely on vetted cryptographic libraries, hardware-backed key management, and audited protocols.

---

## License

This project is open-source and available under the terms of the [LICENSE](LICENSE) file.
