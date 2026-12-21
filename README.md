# Crypto Tool - Interactive Cryptographic Algorithm Simulator (v3.0)

A comprehensive educational cryptographic tool and toolkit built with Python that provides interactive visualizations, step-by-step simulations, cryptanalysis, post-quantum demos, steganography, and a full REST API.

**✨ Version 3.0 Update:** Added Hashing/HMAC/KDFs, Encodings, Digital Signatures (Ed25519, ECDSA, RSA-PSS), Key Exchange (X25519, ECDH), JWT & X.509 Inspector, Post-Quantum Cryptography (ML-KEM, ML-DSA), Block Mode Visualizer (ECB vs CBC vs CTR vs GCM), Cryptanalysis & Cipher Crackers, Steganography (PNG LSB & Zero-Width Text), Key Manager & Hybrid Encryption, Avalanche & Benchmarks, `.ctool` Envelopes & Batch ZIP, CTF Lab, OpenAPI `/docs`, and CLI subcommands!

## 🚀 Quick Start

```bash
# Clone the repository
cd crypto_tool

# Install dependencies
pip install -r requirements.txt

# Run tests to verify everything works
python test_crypto.py
python test_new_algorithms.py
python test_api_response.py
python test_toolkit_v3.py

# Start the web application
python app.py
# Then open http://localhost:5000 in your browser (API docs at http://localhost:5000/docs)

# OR run the command-line interface
python main.py
python main.py hash "hello" --algo sha256
```

## 🎯 Features

### 🔐 Supported Cryptographic Algorithms

#### Modern Symmetric Ciphers
1. **AES-256-GCM (Advanced Encryption Standard)**
   - Symmetric encryption with Galois/Counter Mode
   - 256-bit key size for maximum security
   - Built-in authentication tag for data integrity
   - Step-by-step visualization of encryption process

2. **DES (Data Encryption Standard)** 🆕
   - Classic 56-bit symmetric cipher
   - Educational implementation with step-by-step simulation
   - Shows Feistel network structure

3. **3DES (Triple DES)** 🆕
   - Enhanced DES with triple encryption
   - 168-bit effective key strength
   - Demonstrates EDE (Encrypt-Decrypt-Encrypt) mode

4. **Blowfish** 🆕
   - Fast symmetric block cipher
   - Variable key length (4-56 bytes)
   - Shows P-array and S-box generation

5. **ChaCha20** 🆕
   - Modern stream cipher
   - 256-bit key, very fast
   - No padding required

#### Asymmetric Ciphers
6. **RSA-OAEP (RSA with OAEP Padding)**
   - Asymmetric encryption with 2048-bit keys
   - Optimal Asymmetric Encryption Padding (OAEP)
   - Public/private key pair generation
   - Detailed visualization of key generation and encryption

7. **ECC (Elliptic Curve Cryptography)** 🆕
   - Uses ECIES (Elliptic Curve Integrated Encryption Scheme)
   - 256-bit elliptic curve (secp256r1)
   - Perfect forward secrecy
   - Combines ECDH + KDF + AES-GCM

#### Classical Ciphers (Educational)
8. **Playfair Cipher** 🆕
   - 5×5 matrix-based substitution
   - Digraph encryption
   - Historical cipher with educational value

9. **Hill Cipher** 🆕
   - Matrix-based encryption using linear algebra
   - 2×2 matrix multiplication (mod 26)
   - Demonstrates mathematical cryptography

10. **Vigenère Cipher** 🆕
    - Polyalphabetic substitution cipher
    - Variable-length keyword
    - Classic cryptography algorithm

11. **Double Rail Fence Cipher** 🆕
    - Transposition cipher with zigzag pattern
    - Two-pass encryption
    - Classic steganographic technique

12. **Double Columnar Transposition** 🆕
    - Two-pass columnar transposition
    - Uses two keywords
    - World War era cipher

### 🎨 Three Interface Modes

#### 1. **Web Application** (Recommended)
- Beautiful gradient UI with interactive animations
- Real-time step-by-step algorithm visualization
- File upload and encryption support
- Binary download capabilities
- Decryption interface for encrypted files
- Supports both text and file inputs
- 10+ different encryption algorithms available
- Animated educational visualizations:
  - Text-to-hex conversion
  - Block division and XOR operations
  - Feistel network structure (DES/3DES)
  - S-box and P-array generation (Blowfish)
  - Matrix operations (Hill cipher)
  - Transposition patterns (Rail Fence, Columnar)
  - Elliptic curve cryptography (ECC)
  - And much more!

#### 2. **GUI Simulator** (Tkinter)
- Desktop application with colorful output
- Interactive AES encryption/decryption
- Real-time step visualization
- Copy-paste friendly interface

#### 3. **Command-Line Interface**
- Quick encryption/decryption operations
- Base64 encoded output
- Detailed step-by-step console output
- Perfect for scripting and automation

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Installation

1. **Clone the repository:**
```bash
git clone https://github.com/mehaln/crypto_tool.git
cd crypto_tool
```

2. **Create a virtual environment (recommended):**
```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

3. **Install dependencies:**
```bashpip install -r requirements.txt
```

Or install individually:
```bashpip install cryptography flask
```

## 📖 Usage

### Web Application (Recommended)

1. **Start the Flask server:**
```bash
python app.py
```

2. **Open your browser:**
Navigate to `http://localhost:5000`

3. **Features available:**
   - Choose from 10+ algorithms: AES, RSA, DES, 3DES, Blowfish, ChaCha20, ECC, Playfair, Hill, Vigenère, Rail Fence, Columnar
   - Input text or upload files for encryption
   - Click "Encrypt & Run Simulation" to see step-by-step process
   - Click on individual steps to see animated visualizations
   - Download encrypted files or text results
   - Use the decryption interface to decrypt files

### GUI Simulator

1. **Launch the GUI:**
```bash
python main.py
```

2. **Select option 2** for GUI Simulation

3. **Features:**
   - Enter text in the input field
   - Click "Start Simulation"
   - Watch color-coded step-by-step encryption
   - See decryption process in real-time

### Command-Line Interface

1. **Launch CLI:**
```bash
python main.py
```

2. **Select option 1** for Command-line Simulation

3. **Follow the prompts** to enter text and see encryption/decryption

## 🔌 API Endpoints

The web application exposes RESTful API endpoints for programmatic access:

### Modern Symmetric Cipher Endpoints
- `POST /api/aes` & `/api/aes-simulate` - AES-256-GCM encryption & simulation
- `POST /api/des` & `/api/des-simulate` 🆕 - DES encryption & simulation
- `POST /api/3des` & `/api/3des-simulate` 🆕 - Triple DES encryption & simulation
- `POST /api/blowfish` & `/api/blowfish-simulate` 🆕 - Blowfish encryption & simulation
- `POST /api/chacha20` & `/api/chacha20-simulate` 🆕 - ChaCha20 encryption & simulation

### Asymmetric Cipher Endpoints
- `POST /api/rsa` & `/api/rsa-simulate` - RSA-OAEP encryption & simulation
- `POST /api/ecc` & `/api/ecc-simulate` 🆕 - ECC/ECIES encryption & simulation

### Classical Cipher Endpoints 🆕
- `POST /api/playfair` & `/api/playfair-simulate` - Playfair cipher encryption & simulation
- `POST /api/hill` & `/api/hill-simulate` - Hill cipher encryption & simulation
- `POST /api/vigenere` & `/api/vigenere-simulate` - Vigenère cipher encryption & simulation
- `POST /api/railfence` & `/api/railfence-simulate` - Double Rail Fence encryption & simulation
- `POST /api/columnar` & `/api/columnar-simulate` - Double Columnar Transposition encryption & simulation

### Utility Endpoints
- `POST /api/decrypt` - Universal decryption endpoint (supports all algorithms)
- `GET /docs` & `GET /api/openapi.json` - Interactive API documentation & OpenAPI 3.0 spec

### Toolkit v3.0 Endpoints (`/api/toolkit/*`)
- `POST /api/toolkit/hash` & `/api/toolkit/hmac` - Hashing (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `SHA3-256/512`, `BLAKE2b/2s`) & HMAC verification
- `POST /api/toolkit/kdf` & `/api/toolkit/encode` - Key derivation (`Argon2id`, `PBKDF2`, `scrypt`, `HKDF`) & encodings (`Base64/32/58`, `Hex`, `Binary`, `URL`, `Morse`)
- `POST /api/toolkit/sign/keygen`, `/api/toolkit/sign`, `/api/toolkit/verify` - `Ed25519`, `ECDSA`, `RSA-PSS` signatures
- `POST /api/toolkit/kex`, `/api/toolkit/jwt`, `/api/toolkit/x509` - `X25519`/`ECDH` key exchange, JWT & X.509 certificate inspector
- `POST /api/toolkit/pqc/kem` & `/api/toolkit/pqc/dsa` - Post-Quantum `ML-KEM` & `ML-DSA` simulations
- `POST /api/toolkit/classical-extra` & `/api/toolkit/mode-visualizer` - `Caesar`, `ROT13`, `Atbash`, `Affine`, `Beaufort`, `Autokey`, `Enigma`, and ECB/CBC/CTR/GCM visual comparison
- `POST /api/toolkit/identify` & `/api/toolkit/crack` - Entropy/IoC/frequency analysis, hash/ciphertext ID, and Caesar/Vigenère/Rail Fence crackers
- `POST /api/toolkit/stego/text` & `/api/toolkit/stego/image` - Zero-width text & PNG LSB steganography
- `POST /api/toolkit/password-strength`, `/api/toolkit/random`, `/api/toolkit/key-inspect`, `/api/toolkit/hybrid` - Key management, CSPRNG & hybrid encryption
- `POST /api/toolkit/avalanche`, `/api/toolkit/benchmark` - 1-bit avalanche effect & live cipher benchmarks
- `POST /api/toolkit/envelope`, `/api/toolkit/batch-zip`, `GET/POST /api/toolkit/ctf` - `.ctool` self-describing envelopes, batch ZIP encryption & CTF challenges

## 📁 Project Structure

```
crypto_tool/
├── main.py                    # Interactive CLI/GUI + argparse subcommands (hash, identify, crack, benchmark, server)
├── app.py                     # Flask web application
├── toolkit_routes.py          # v3.0 Toolkit Flask Blueprint + OpenAPI /docs
├── crypto_frontend.html       # Web UI with animations + Crypto Toolkit v3.0 Studio
├── config.py                  # Configuration settings
├── setup.py                   # Package installation
├── README.md                  # This file
├── CHANGELOG_v2.md            # Version 2.0 changelog
├── test_crypto.py             # Original algorithm tests
├── test_new_algorithms.py     # v2.0 algorithm tests
├── test_api_response.py       # Simulation API response tests
├── test_toolkit_v3.py         # v3.0 toolkit & API tests
├── algorithms/
│   ├── __init__.py
│   ├── aes.py                 # AES-CBC/GCM implementation
│   ├── symmetric.py           # DES, 3DES, Blowfish, ChaCha20
│   ├── classical.py           # Playfair, Hill, Vigenère, Rail Fence, Columnar
│   ├── ecc.py                 # ECC/ECIES implementation
│   ├── hashing.py             # Hashes, HMAC, KDFs (Argon2id/PBKDF2/scrypt/HKDF), Encodings
│   ├── signatures.py          # Ed25519, ECDSA, RSA-PSS, X25519/ECDH, JWT, X.509
│   ├── pqc.py                 # Post-Quantum ML-KEM & ML-DSA simulations
│   └── modes_and_ciphers.py   # Mode Visualizer, ChaCha20-Poly1305, Camellia, RC4, Enigma, etc.
├── identification/
│   ├── __init__.py
│   └── analyzer.py            # Entropy, IoC, frequency analysis, hash/cipher ID & crackers
├── simulation/
│   ├── __init__.py
│   ├── simulator.py           # Command-line simulator
│   └── gui_simulator.py       # Tkinter GUI simulator
└── utils/
    ├── __init__.py
    ├── key_generator.py       # Cryptographic key generation
    ├── file_handler.py        # File I/O utilities
    ├── file_crypto.py         # File encryption utilities
    ├── steganography.py       # PNG LSB & zero-width text steganography
    ├── key_manager.py         # Password strength, CSPRNG, PEM/JWK, hybrid encryption
    ├── benchmarks.py          # Avalanche effect & throughput benchmarks
    ├── envelope.py            # .ctool self-describing envelope & batch ZIP encryption
    └── ctf_lab.py             # Interactive CTF challenges
```

## 🎓 Educational Value

This tool is designed for:
- **Students** learning cryptography concepts
- **Educators** teaching encryption algorithms
- **Developers** understanding crypto implementations
- **Security enthusiasts** exploring algorithm internals

### What You'll Learn

**Modern Cryptography:**
- How AES block cipher modes work (CBC, GCM)
- RSA key generation and OAEP padding
- DES and 3DES Feistel network structure
- Blowfish S-box and P-array generation
- ChaCha20 stream cipher operations
- Elliptic curve cryptography (ECC/ECIES)
- Authenticated encryption with GCM mode
- Difference between symmetric and asymmetric encryption

**Classical Cryptography:**
- Playfair cipher digraph substitution
- Hill cipher matrix operations
- Vigenère polyalphabetic substitution
- Rail Fence transposition patterns
- Columnar transposition techniques

**Security Concepts:**
- Padding schemes (PKCS7, OAEP)
- Key derivation functions (KDF)
- Authentication tags and integrity
- Perfect forward secrecy (ECC)

## 🔒 Security Notes

⚠️ **Important:** This tool is designed for **educational purposes only**. 

- Do not use for production-level encryption
- Debug mode is disabled by default (`FLASK_DEBUG=False` in `config.py`)
- Keys are generated randomly for demonstration and not stored in a persistent vault
- This is a learning tool, not a security product

For production use, always:
- Use established cryptographic libraries
- Follow current security best practices
- Implement proper key management
- Use hardware security modules where appropriate

## 🛠️ Technologies Used

- **Python 3.8+** - Core programming language
- **Flask** - Web framework for REST API
- **cryptography** - Industry-standard cryptographic primitives
- **NumPy** - Mathematical operations for Hill cipher 🆕
- **Tkinter** - GUI framework (built-in)
- **HTML/CSS/JavaScript** - Frontend with Canvas animations

## 🤝 Contributing

Contributions are welcome! Feel free to:
- Report bugs
- Suggest new features
- Add more algorithms
- Improve visualizations
- Enhance documentation

## 📝 License

This project is open-source and available for educational use.

## 👤 Author

**ByteAryan**

## 🙏 Acknowledgments

- Built using the `cryptography` library by the Python Cryptographic Authority
- Inspired by the need for better cryptography education tools
- Animations designed to make complex concepts accessible

---

**Made with ❤️ for the cryptography community**
