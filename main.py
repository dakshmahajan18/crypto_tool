import argparse
import json
import os
import sys

import config
from algorithms import aes, hashing, signatures, threshold_zkp, attacks, protocols
from identification import analyzer
from simulation.simulator import run_simulation
from utils import benchmarks, key_generator, pki_identity, pipeline, steganography, platform_tools


def run_interactive():
    """Original interactive CLI / GUI launcher."""
    try:
        choice = input("Choose mode:\n1. Command-line Simulation\n2. GUI Simulation\nEnter 1 or 2: ")

        if choice == "2":
            import tkinter as tk
            from simulation.gui_simulator import AESGuiSimulator
            root = tk.Tk()
            AESGuiSimulator(root)
            root.mainloop()
            return

        text_input = input("Enter text to encrypt: ")
        if not text_input:
            print("Error: Empty input provided")
            return

        plaintext = text_input.encode('utf-8')
        key = key_generator.generate_aes_key(config.DEFAULT_KEY_SIZE)
        iv = key_generator.generate_iv(config.DEFAULT_BLOCK_SIZE)

        print("\n=== AES Encryption/Decryption ===")
        print("Plaintext (bytes):", plaintext)

        ciphertext = aes.encrypt(plaintext, key, iv)
        print("Ciphertext (hex):", ciphertext.hex())

        decrypted = aes.decrypt(ciphertext, key, iv)
        print("Decrypted:", decrypted)

        if decrypted == plaintext:
            print("✅ Decryption successful - matches original plaintext")
        else:
            print("❌ Decryption failed - does not match original")

        print("\n=== Command-line Block Simulation ===")
        run_simulation(plaintext, key, iv)

    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)


def _read_text(arg_text: str | None) -> str:
    if arg_text == "-" or (arg_text is None and not sys.stdin.isatty()):
        return sys.stdin.read()
    return arg_text or ""


def main():
    if len(sys.argv) == 1:
        run_interactive()
        return

    parser = argparse.ArgumentParser(prog='crypto_tool', description='Crypto Tool CLI v4.0')
    sub = parser.add_subparsers(dest='command', required=True)

    p_hash = sub.add_parser('hash', help='Hash input text (supports --stdin / "-")')
    p_hash.add_argument('text', nargs='?', default=None, help='Text to hash (or "-" for stdin)')
    p_hash.add_argument('--algo', default='sha256')

    p_enc = sub.add_parser('encrypt', help='AES-256-GCM encrypt text')
    p_enc.add_argument('text', nargs='?', default=None)
    p_enc.add_argument('--key-hex', default=None, help='32-byte hex key (generated if omitted)')

    p_dec = sub.add_parser('decrypt', help='AES-256-GCM decrypt hex ciphertext')
    p_dec.add_argument('ciphertext_hex')
    p_dec.add_argument('--key-hex', required=True)
    p_dec.add_argument('--iv-hex', required=True)
    p_dec.add_argument('--tag-hex', required=True)

    p_kg = sub.add_parser('keygen', help='Generate signing or SSH keypair')
    p_kg.add_argument('--algo', choices=['ed25519', 'ecdsa', 'rsa-pss', 'ssh'], default='ed25519')

    p_sign = sub.add_parser('sign', help='Sign message with private key PEM')
    p_sign.add_argument('message')
    p_sign.add_argument('--key-file', required=True)
    p_sign.add_argument('--algo', default='ed25519')

    p_ver = sub.add_parser('verify', help='Verify signature with public key PEM')
    p_ver.add_argument('message')
    p_ver.add_argument('--sig-b64', required=True)
    p_ver.add_argument('--pub-file', required=True)
    p_ver.add_argument('--algo', default='ed25519')

    p_sss = sub.add_parser('sss', help="Shamir's Secret Sharing split/combine")
    p_sss.add_argument('action', choices=['split', 'combine'])
    p_sss.add_argument('--secret', default='')
    p_sss.add_argument('-n', type=int, default=5)
    p_sss.add_argument('-k', type=int, default=3)
    p_sss.add_argument('--shares', nargs='*', default=[])

    p_totp = sub.add_parser('totp', help='Generate TOTP (RFC 6238) code')
    p_totp.add_argument('--secret', default=None)

    p_pipe = sub.add_parser('pipeline', help='Run JSON pipeline recipe on text')
    p_pipe.add_argument('text', nargs='?', default=None)
    p_pipe.add_argument('--steps', required=True, help='JSON list of {op, params}')

    p_atk = sub.add_parser('attack', help='Run educational attack lab demo')
    p_atk.add_argument('kind', choices=['padding-oracle', 'nonce-reuse', 'ecdsa-k', 'length-ext', 'rsa', 'jwt', 'timing'])

    p_stego = sub.add_parser('stego', help='Zero-width text steganography')
    p_stego.add_argument('action', choices=['hide', 'extract'])
    p_stego.add_argument('text')
    p_stego.add_argument('--secret', default='')

    p_id = sub.add_parser('identify', help='Identify ciphertext or hash')
    p_id.add_argument('text', help='Ciphertext or hash string')
    p_id.add_argument('--kind', choices=['auto', 'hash'], default='auto')

    p_crack = sub.add_parser('crack', help='Crack classical ciphertext')
    p_crack.add_argument('text', help='Ciphertext')
    p_crack.add_argument('--cipher', choices=['caesar', 'vigenere', 'railfence'], default='caesar')

    p_bench = sub.add_parser('benchmark', help='Benchmark symmetric ciphers')
    p_bench.add_argument('--size', type=int, default=4096)

    sub.add_parser('server', help='Start the Flask web server')

    p_sync = sub.add_parser('sync', help='Encrypt/decrypt folder sync')
    p_sync.add_argument('action', choices=['encrypt', 'decrypt'])
    p_sync.add_argument('src')
    p_sync.add_argument('dst')
    p_sync.add_argument('--key-hex', default=None)

    p_comp = sub.add_parser('completion', help='Generate shell completion script')
    p_comp.add_argument('--shell', choices=['bash', 'zsh'], default='bash')

    args = parser.parse_args()
    if args.command == 'hash':
        print(json.dumps(hashing.compute_hash(_read_text(args.text).encode('utf-8'), args.algo), indent=2))
    elif args.command == 'encrypt':
        pt = _read_text(args.text).encode('utf-8')
        key = bytes.fromhex(args.key_hex) if args.key_hex else os.urandom(32)
        iv = os.urandom(12)
        ct, tag = aes.encrypt_gcm(pt, key, iv)
        print(json.dumps({'key_hex': key.hex(), 'iv_hex': iv.hex(), 'tag_hex': tag.hex(), 'ciphertext_hex': ct.hex()}, indent=2))
    elif args.command == 'decrypt':
        pt = aes.decrypt_gcm(bytes.fromhex(args.ciphertext_hex), bytes.fromhex(args.key_hex), bytes.fromhex(args.iv_hex), bytes.fromhex(args.tag_hex))
        print(pt.decode('utf-8', errors='replace'))
    elif args.command == 'keygen':
        if args.algo == 'ssh':
            print(json.dumps(pki_identity.ssh_keygen_and_fingerprint(), indent=2))
        else:
            print(json.dumps(signatures.generate_signing_keypair(args.algo), indent=2))
    elif args.command == 'sign':
        with open(args.key_file, 'r', encoding='utf-8') as f:
            priv = f.read()
        print(json.dumps(signatures.sign_message(args.message.encode('utf-8'), priv, args.algo), indent=2))
    elif args.command == 'verify':
        with open(args.pub_file, 'r', encoding='utf-8') as f:
            pub = f.read()
        ok = signatures.verify_signature(args.message.encode('utf-8'), args.sig_b64, pub, args.algo)
        print(json.dumps({'valid': ok}, indent=2))
    elif args.command == 'sss':
        if args.action == 'split':
            print(json.dumps(threshold_zkp.shamir_split(args.secret.encode('utf-8'), args.n, args.k), indent=2))
        else:
            print(json.dumps(threshold_zkp.shamir_combine(args.shares), indent=2))
    elif args.command == 'totp':
        print(json.dumps(pki_identity.totp_generate_and_verify(args.secret), indent=2))
    elif args.command == 'pipeline':
        print(json.dumps(pipeline.run_pipeline(_read_text(args.text), json.loads(args.steps)), indent=2))
    elif args.command == 'attack':
        dispatch = {
            'padding-oracle': attacks.padding_oracle_attack_demo,
            'nonce-reuse': attacks.stream_nonce_reuse_demo,
            'ecdsa-k': attacks.ecdsa_nonce_reuse_demo,
            'length-ext': attacks.sha256_length_extension_demo,
            'rsa': attacks.rsa_attacks_demo,
            'jwt': attacks.jwt_attack_demo,
            'timing': attacks.timing_side_channel_demo,
        }
        print(json.dumps(dispatch[args.kind](), indent=2))
    elif args.command == 'stego':
        if args.action == 'hide':
            print(steganography.hide_in_text(args.text, args.secret))
        else:
            print(steganography.extract_from_text(args.text))
    elif args.command == 'identify':
        if args.kind == 'hash':
            print(json.dumps(analyzer.identify_hash(args.text), indent=2))
        else:
            print(json.dumps(analyzer.identify_ciphertext(args.text), indent=2))
    elif args.command == 'crack':
        if args.cipher == 'caesar':
            print(json.dumps(analyzer.crack_caesar(args.text), indent=2))
        elif args.cipher == 'vigenere':
            print(json.dumps(analyzer.crack_vigenere(args.text), indent=2))
        else:
            print(json.dumps(analyzer.crack_railfence(args.text), indent=2))
    elif args.command == 'benchmark':
        print(json.dumps(benchmarks.benchmark_algorithms(args.size), indent=2))
    elif args.command == 'server':
        from app import main as run_server
        run_server()
    elif args.command == 'sync':
        if args.action == 'encrypt':
            key = bytes.fromhex(args.key_hex) if args.key_hex else None
            print(json.dumps(platform_tools.encrypt_folder_sync(args.src, args.dst, key), indent=2))
        else:
            print(json.dumps(platform_tools.decrypt_folder_sync(args.src, args.dst, bytes.fromhex(args.key_hex)), indent=2))
    elif args.command == 'completion':
        print(platform_tools.generate_shell_completion(args.shell))


if __name__ == "__main__":
    main()
