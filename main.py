import argparse
import json
import sys

import config
from algorithms import aes, hashing
from identification import analyzer
from simulation.simulator import run_simulation
from utils import benchmarks, key_generator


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


def main():
    if len(sys.argv) == 1:
        run_interactive()
        return

    parser = argparse.ArgumentParser(prog='crypto_tool', description='Crypto Tool CLI v3.0')
    sub = parser.add_subparsers(dest='command', required=True)

    p_hash = sub.add_parser('hash', help='Hash input text')
    p_hash.add_argument('text', help='Text to hash')
    p_hash.add_argument('--algo', default='sha256', help='Hash algorithm (sha256, sha512, sha3_256, blake2b, md5, sha1)')

    p_id = sub.add_parser('identify', help='Identify ciphertext or hash')
    p_id.add_argument('text', help='Ciphertext or hash string')
    p_id.add_argument('--kind', choices=['auto', 'hash'], default='auto')

    p_crack = sub.add_parser('crack', help='Crack classical ciphertext')
    p_crack.add_argument('text', help='Ciphertext')
    p_crack.add_argument('--cipher', choices=['caesar', 'vigenere', 'railfence'], default='caesar')

    p_bench = sub.add_parser('benchmark', help='Benchmark symmetric ciphers')
    p_bench.add_argument('--size', type=int, default=4096)

    sub.add_parser('server', help='Start the Flask web server')

    args = parser.parse_args()
    if args.command == 'hash':
        print(json.dumps(hashing.compute_hash(args.text.encode('utf-8'), args.algo), indent=2))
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


if __name__ == "__main__":
    main()
