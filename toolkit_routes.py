"""
Flask Blueprint for Crypto Tool Toolkit Endpoints + OpenAPI/Swagger Docs.
"""
import base64
import io
import json
from flask import Blueprint, request, jsonify, send_file, current_app

from algorithms import hashing, signatures, pqc, modes_and_ciphers
from identification import analyzer
from utils import steganography, key_manager, benchmarks, envelope, ctf_lab
import time
from flask import Response
from algorithms import protocols, threshold_zkp, advanced_ciphers, attacks, mpc_fido
from identification import advanced_analyzer, security_auditor
from utils import pki_identity, vault, pipeline, visualizers, advanced_media, platform_tools


toolkit_bp = Blueprint('toolkit', __name__)


def _json_body():
    return request.get_json(silent=True) or {}


def _err(msg: str, code: int = 400):
    return jsonify({'success': False, 'error': msg}), code


@toolkit_bp.errorhandler(ValueError)
@toolkit_bp.errorhandler(KeyError)
@toolkit_bp.errorhandler(TypeError)
def _handle_bad_input(e):
    return _err(str(e), 400)


# ==================== HASHING, HMAC, KDF, ENCODINGS ====================

@toolkit_bp.route('/api/toolkit/hash', methods=['POST'])
def api_hash():
    try:
        data = _json_body()
        raw = data.get('text', '').encode('utf-8')
        algo = data.get('algorithm', 'sha256')
        if algo.lower() == 'all':
            return jsonify({'success': True, 'results': hashing.compute_all_hashes(raw)})
        return jsonify({'success': True, 'result': hashing.compute_hash(raw, algo)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/hmac', methods=['POST'])
def api_hmac():
    try:
        data = _json_body()
        raw = data.get('text', '').encode('utf-8')
        key = data.get('key', '').encode('utf-8')
        algo = data.get('algorithm', 'sha256')
        expected = data.get('verify_hex')
        res = hashing.compute_hmac(raw, key, algo)
        if expected is not None:
            res['verified'] = hashing.verify_hmac(raw, key, expected, algo)
        return jsonify({'success': True, 'result': res})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/kdf', methods=['POST'])
def api_kdf():
    try:
        data = _json_body()
        password = data.get('password', '')
        kdf = data.get('kdf', 'argon2id')
        salt_hex = data.get('salt_hex')
        salt = bytes.fromhex(salt_hex) if salt_hex else None
        length = int(data.get('length', 32))
        iterations = int(data.get('iterations', 100000))
        res = hashing.derive_key(password, kdf=kdf, salt=salt, length=length, iterations=iterations)
        return jsonify({'success': True, 'result': res})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/encode', methods=['POST'])
def api_encode():
    try:
        data = _json_body()
        text = data.get('text', '')
        fmt = data.get('format', 'base64')
        action = data.get('action', 'encode')
        if action == 'decode':
            decoded = hashing.decode_data(text, fmt)
            return jsonify({'success': True, 'output': decoded.decode('utf-8', errors='replace'), 'hex': decoded.hex()})
        encoded = hashing.encode_data(text.encode('utf-8'), fmt)
        return jsonify({'success': True, 'output': encoded})
    except Exception as e:
        return _err(str(e))


# ==================== SIGNATURES, KEY EXCHANGE, JWT, X.509 ====================

@toolkit_bp.route('/api/toolkit/sign/keygen', methods=['POST'])
def api_sign_keygen():
    try:
        algo = _json_body().get('algorithm', 'ed25519')
        return jsonify({'success': True, **signatures.generate_signing_keypair(algo)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/sign', methods=['POST'])
def api_sign():
    try:
        data = _json_body()
        msg = data.get('message', '').encode('utf-8')
        priv = data.get('private_key_pem', '')
        algo = data.get('algorithm', 'ed25519')
        return jsonify({'success': True, **signatures.sign_message(msg, priv, algo)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/verify', methods=['POST'])
def api_verify():
    try:
        data = _json_body()
        msg = data.get('message', '').encode('utf-8')
        sig_b64 = data.get('signature_base64', '')
        pub = data.get('public_key_pem', '')
        algo = data.get('algorithm', 'ed25519')
        valid = signatures.verify_signature(msg, sig_b64, pub, algo)
        return jsonify({'success': True, 'valid': valid})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/kex', methods=['POST'])
def api_kex():
    try:
        proto = _json_body().get('protocol', 'x25519')
        return jsonify({'success': True, **signatures.simulate_key_exchange(proto)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/jwt', methods=['POST'])
def api_jwt():
    try:
        data = _json_body()
        action = data.get('action', 'inspect')
        if action == 'create':
            payload = data.get('payload', {'sub': '1234', 'role': 'student'})
            secret = data.get('secret', 'my-secret')
            return jsonify({'success': True, 'token': signatures.jwt_create(payload, secret)})
        token = data.get('token', '')
        secret = data.get('secret') or None
        return jsonify({'success': True, **signatures.jwt_inspect(token, secret)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/x509', methods=['POST'])
def api_x509():
    try:
        data = _json_body()
        action = data.get('action', 'inspect')
        if action == 'generate':
            pem = signatures.generate_self_signed_cert(data.get('common_name', 'crypto-tool.local'))
            return jsonify({'success': True, 'pem': pem, 'info': signatures.inspect_x509_pem(pem)})
        return jsonify({'success': True, 'info': signatures.inspect_x509_pem(data.get('pem', ''))})
    except Exception as e:
        return _err(str(e))


# ==================== POST-QUANTUM CRYPTOGRAPHY ====================

@toolkit_bp.route('/api/toolkit/pqc/kem', methods=['POST'])
def api_pqc_kem():
    try:
        variant = _json_body().get('variant', 'ML-KEM-768')
        return jsonify({'success': True, **pqc.simulate_ml_kem(variant)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/pqc/dsa', methods=['POST'])
def api_pqc_dsa():
    try:
        data = _json_body()
        msg = data.get('message', 'Post-Quantum Ready!').encode('utf-8')
        variant = data.get('variant', 'ML-DSA-65')
        return jsonify({'success': True, **pqc.simulate_ml_dsa(msg, variant)})
    except Exception as e:
        return _err(str(e))


# ==================== ADDITIONAL CIPHERS & MODE VISUALIZER ====================

@toolkit_bp.route('/api/toolkit/classical-extra', methods=['POST'])
def api_classical_extra():
    try:
        data = _json_body()
        cipher = data.get('cipher', 'caesar').lower()
        text = data.get('text', '')
        decrypt = bool(data.get('decrypt', False))
        if cipher == 'caesar':
            out = modes_and_ciphers.caesar_cipher(text, int(data.get('shift', 3)), decrypt)
        elif cipher == 'rot13':
            out = modes_and_ciphers.caesar_cipher(text, 13, False)
        elif cipher == 'atbash':
            out = modes_and_ciphers.atbash_cipher(text)
        elif cipher == 'affine':
            out = modes_and_ciphers.affine_cipher(text, int(data.get('a', 5)), int(data.get('b', 8)), decrypt)
        elif cipher == 'beaufort':
            out = modes_and_ciphers.beaufort_cipher(text, data.get('key', 'KEY'))
        elif cipher == 'autokey':
            out = modes_and_ciphers.autokey_cipher(text, data.get('key', 'KEY'), decrypt)
        elif cipher == 'enigma':
            pos = tuple(int(x) for x in data.get('positions', [0, 0, 0])[:3])
            out = modes_and_ciphers.enigma_cipher(text, pos, data.get('plugboard', ''))
        else:
            return _err(f"Unknown classical cipher: {cipher}")
        return jsonify({'success': True, 'cipher': cipher, 'output': out})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/mode-visualizer', methods=['GET', 'POST'])
def api_mode_visualizer():
    try:
        return jsonify({'success': True, **modes_and_ciphers.compare_block_modes_visual()})
    except Exception as e:
        return _err(str(e))


# ==================== CRYPTANALYSIS & IDENTIFICATION ====================

@toolkit_bp.route('/api/toolkit/identify', methods=['POST'])
def api_identify():
    try:
        data = _json_body()
        text = data.get('text', '')
        kind = data.get('kind', 'auto')
        if kind == 'hash':
            return jsonify({'success': True, 'matches': analyzer.identify_hash(text)})
        return jsonify({
            'success': True,
            'identification': analyzer.identify_ciphertext(text),
            'frequency': analyzer.frequency_analysis(text),
        })
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/crack', methods=['POST'])
def api_crack():
    try:
        data = _json_body()
        cipher = data.get('cipher', 'caesar').lower()
        text = data.get('text', '')
        if cipher == 'caesar':
            return jsonify({'success': True, 'candidates': analyzer.crack_caesar(text)})
        if cipher == 'vigenere':
            return jsonify({'success': True, **analyzer.crack_vigenere(text)})
        if cipher == 'railfence':
            return jsonify({'success': True, 'candidates': analyzer.crack_railfence(text)})
        return _err(f"Unsupported cracker: {cipher}")
    except Exception as e:
        return _err(str(e))


# ==================== STEGANOGRAPHY ====================

@toolkit_bp.route('/api/toolkit/stego/text', methods=['POST'])
def api_stego_text():
    try:
        data = _json_body()
        action = data.get('action', 'hide')
        if action == 'hide':
            out = steganography.hide_in_text(data.get('cover', ''), data.get('secret', ''))
            return jsonify({'success': True, 'stego_text': out})
        secret = steganography.extract_from_text(data.get('stego_text', ''))
        return jsonify({'success': True, 'secret': secret})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/stego/image', methods=['POST'])
def api_stego_image():
    try:
        action = request.form.get('action') or _json_body().get('action', 'hide')
        if action == 'sample':
            sample = steganography.create_sample_png()
            return jsonify({'success': True, 'png_b64': base64.b64encode(sample).decode('ascii')})

        if 'image' in request.files:
            png_bytes = request.files['image'].read()
            secret = request.form.get('secret', '').encode('utf-8')
        else:
            body = _json_body()
            b64 = body.get('png_b64', '')
            png_bytes = base64.b64decode(b64) if b64 else steganography.create_sample_png()
            secret = body.get('secret', '').encode('utf-8')

        if action == 'hide':
            stego_png = steganography.hide_in_png(png_bytes, secret)
            return jsonify({'success': True, 'png_b64': base64.b64encode(stego_png).decode('ascii')})
        extracted = steganography.extract_from_png(png_bytes)
        return jsonify({'success': True, 'secret': extracted.decode('utf-8', errors='replace')})
    except Exception as e:
        return _err(str(e))


# ==================== KEY MANAGER, BENCHMARKS, ENVELOPE, CTF ====================

@toolkit_bp.route('/api/toolkit/password-strength', methods=['POST'])
def api_password_strength():
    pw = _json_body().get('password', '')
    return jsonify({'success': True, **key_manager.analyze_password_strength(pw)})


@toolkit_bp.route('/api/toolkit/random', methods=['GET', 'POST'])
def api_random():
    data = _json_body() if request.method == 'POST' else {}
    return jsonify({
        'success': True,
        **key_manager.generate_random_bundle(
            int(data.get('bytes', 32)),
            int(data.get('words', 6)),
        ),
    })


@toolkit_bp.route('/api/toolkit/key-inspect', methods=['POST'])
def api_key_inspect():
    try:
        pem = _json_body().get('pem', '')
        return jsonify({'success': True, **key_manager.key_fingerprint_and_jwk(pem)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/hybrid', methods=['POST'])
def api_hybrid():
    try:
        data = _json_body()
        action = data.get('action', 'encrypt')
        if action == 'encrypt':
            res = key_manager.hybrid_encrypt(data.get('text', '').encode('utf-8'), data.get('public_key_pem', ''))
            return jsonify({'success': True, **res})
        pt = key_manager.hybrid_decrypt(
            data['wrapped_key_b64'], data['nonce_hex'], data['ciphertext_b64'], data['tag_hex'],
            data['private_key_pem'],
        )
        return jsonify({'success': True, 'plaintext': pt.decode('utf-8', errors='replace')})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/avalanche', methods=['POST'])
def api_avalanche():
    try:
        data = _json_body()
        res = benchmarks.avalanche_analysis(
            data.get('algorithm', 'AES-GCM'),
            data.get('text', 'Hello Crypto Tool!').encode('utf-8'),
            data.get('flip_target', 'plaintext'),
        )
        return jsonify({'success': True, **res})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/benchmark', methods=['GET', 'POST'])
def api_benchmark():
    try:
        data = _json_body() if request.method == 'POST' else {}
        size = int(data.get('data_size', 4096))
        return jsonify({'success': True, 'results': benchmarks.benchmark_algorithms(size)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/envelope', methods=['POST'])
def api_envelope():
    try:
        data = _json_body()
        action = data.get('action', 'pack')
        if action == 'pack':
            res = envelope.pack_envelope(data.get('text', '').encode('utf-8'), data.get('algorithm', 'AES-GCM'))
            return jsonify({'success': True, **res})
        env_obj = data.get('envelope')
        if isinstance(env_obj, str):
            env_obj = json.loads(env_obj)
        pt, algo = envelope.unpack_envelope(env_obj, data.get('key_hex', ''))
        return jsonify({'success': True, 'algorithm': algo, 'plaintext': pt.decode('utf-8', errors='replace')})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/batch-zip', methods=['POST'])
def api_batch_zip():
    try:
        files = request.files.getlist('files')
        if not files:
            return _err("Upload one or more files under field 'files'")
        items = [(f.filename or 'file', f.read()) for f in files]
        zip_bytes, key_hex = envelope.encrypt_batch_files(items)
        return jsonify({
            'success': True,
            'key_hex': key_hex,
            'file_count': len(items),
            'zip_b64': base64.b64encode(zip_bytes).decode('ascii'),
        })
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route('/api/toolkit/ctf', methods=['GET', 'POST'])
def api_ctf():
    try:
        if request.method == 'GET':
            return jsonify({'success': True, 'challenges': ctf_lab.list_challenges()})
        data = _json_body()
        res = ctf_lab.check_challenge_answer(data.get('challenge_id', ''), data.get('answer', ''))
        return jsonify({'success': True, **res})
    except Exception as e:
        return _err(str(e))


# ==================== OPENAPI / SWAGGER DOCS ====================

@toolkit_bp.route('/api/openapi.json', methods=['GET'])
def api_openapi():
    """Dynamically list all registered routes as an OpenAPI 3.0 spec."""
    paths = {}
    for rule in current_app.url_map.iter_rules():
        if not str(rule).startswith('/api/'):
            continue
        methods = [m.lower() for m in rule.methods if m not in ('HEAD', 'OPTIONS')]
        paths[str(rule)] = {
            m: {
                'summary': rule.endpoint,
                'responses': {'200': {'description': 'Success'}},
            }
            for m in methods
        }
    return jsonify({
        'openapi': '3.0.3',
        'info': {'title': 'Crypto Tool API', 'version': '6.0.0'},
        'paths': dict(sorted(paths.items())),
    })


@toolkit_bp.route('/docs', methods=['GET'])
def api_docs_ui():
    """Lightweight interactive API documentation page."""
    return """<!doctype html>
<html><head><title>Crypto Tool API Docs</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}
h1{color:#38bdf8}.route{background:#1e293b;padding:.75rem 1rem;margin:.5rem 0;border-radius:8px;display:flex;gap:1rem;align-items:center}
.method{background:#0284c7;color:#fff;padding:.2rem .5rem;border-radius:4px;font-size:.8rem;font-weight:700;text-transform:uppercase}</style>
</head><body><h1>Crypto Tool API</h1><p>OpenAPI JSON: <a href="/api/openapi.json" style="color:#38bdf8">/api/openapi.json</a></p>
<div id="routes">Loading...</div>
<script>fetch('/api/openapi.json').then(r=>r.json()).then(spec=>{
const el=document.getElementById('routes');el.innerHTML='';
Object.entries(spec.paths).forEach(([p,ms])=>Object.keys(ms).forEach(m=>{
el.innerHTML+=`<div class="route"><span class="method">${m}</span><code>${p}</code></div>`;
}));});</script></body></html>"""


# ==================== MERGED FROM v4_routes.py ====================

@toolkit_bp.route("/api/v4/protocols/tls13", methods=["POST"])
def api_tls13():
    try:
        msg = _json_body().get("message", "GET /secret HTTP/1.1")
        return jsonify({"success": True, **protocols.simulate_tls13_handshake(msg)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/protocols/dh-mitm", methods=["POST"])
def api_dh_mitm():
    try:
        b = _json_body()
        return jsonify({"success": True, **protocols.simulate_dh_mitm(b.get("message", "Transfer $100 to Bob"), b.get("tamper_to", "Transfer $9999 to Mallory"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/protocols/double-ratchet", methods=["POST"])
def api_double_ratchet():
    try:
        msgs = _json_body().get("messages")
        return jsonify({"success": True, **protocols.simulate_double_ratchet(msgs)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/protocols/noise-xx", methods=["POST"])
def api_noise_xx():
    try:
        payload = _json_body().get("payload", "Authenticated Noise XX payload")
        return jsonify({"success": True, **protocols.simulate_noise_xx(payload)})
    except Exception as e:
        return _err(str(e))


# ==================== THRESHOLD & ZKP ====================

@toolkit_bp.route("/api/v4/sss/split", methods=["POST"])
def api_sss_split():
    try:
        b = _json_body()
        secret = b.get("secret", "MasterKey2026!").encode("utf-8")
        n = int(b.get("n", 5))
        k = int(b.get("k", 3))
        return jsonify({"success": True, **threshold_zkp.shamir_split(secret, n, k)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/sss/combine", methods=["POST"])
def api_sss_combine():
    try:
        shares = _json_body().get("shares", [])
        return jsonify({"success": True, **threshold_zkp.shamir_combine(shares)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/threshold-sig", methods=["POST"])
def api_threshold_sig():
    try:
        b = _json_body()
        return jsonify({"success": True, **threshold_zkp.threshold_multisig_demo(b.get("message", "Approve transfer"), b.get("signers", [1, 3]))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/zkp/schnorr", methods=["POST"])
def api_zkp_schnorr():
    try:
        sx = _json_body().get("secret_x")
        return jsonify({"success": True, **threshold_zkp.zkp_schnorr_demo(int(sx) if sx is not None else None)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/zkp/pedersen", methods=["POST"])
def api_zkp_pedersen():
    try:
        b = _json_body()
        return jsonify({"success": True, **threshold_zkp.zkp_pedersen_and_range(int(b.get("v1", 25)), int(b.get("v2", 17)), int(b.get("range_bits", 8)))})
    except Exception as e:
        return _err(str(e))


# ==================== ADVANCED CIPHERS ====================

@toolkit_bp.route("/api/v4/ciphers/aead", methods=["POST"])
def api_v4_aead():
    try:
        b = _json_body()
        algo = b.get("algorithm", "xchacha20").lower()
        pt = b.get("text", "Hello AEAD!").encode("utf-8")
        aad = b.get("aad", "").encode("utf-8")
        if algo == "aes-ccm":
            res = advanced_ciphers.encrypt_aes_ccm(pt, aad=aad)
            dec = advanced_ciphers.decrypt_aes_ccm(bytes.fromhex(res["ciphertext_hex"]), bytes.fromhex(res["key_hex"]), bytes.fromhex(res["nonce_hex"]), aad)
        elif algo == "aes-siv":
            res = advanced_ciphers.encrypt_aes_siv(pt, aad=aad)
            dec = advanced_ciphers.decrypt_aes_siv(bytes.fromhex(res["ciphertext_hex"]), bytes.fromhex(res["key_hex"]), bytes.fromhex(res["nonce_hex"]), aad)
        elif algo == "ascon128":
            res = advanced_ciphers.ascon128_encrypt(pt, aad=aad)
            dec = advanced_ciphers.ascon128_decrypt(bytes.fromhex(res["ciphertext_hex"]), bytes.fromhex(res["key_hex"]), bytes.fromhex(res["nonce_hex"]), bytes.fromhex(res["tag_hex"]), aad)
        else:
            res = advanced_ciphers.encrypt_xchacha20_poly1305(pt, aad=aad)
            dec = advanced_ciphers.decrypt_xchacha20_poly1305(bytes.fromhex(res["ciphertext_hex"]), bytes.fromhex(res["key_hex"]), bytes.fromhex(res["nonce_hex"]), aad)
        res["decrypted"] = dec.decode("utf-8", errors="replace")
        return jsonify({"success": True, **res})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/ciphers/fpe", methods=["POST"])
def api_v4_fpe():
    try:
        b = _json_body()
        text = b.get("text", "4111111111111111")
        key = b.get("key", "fpe-secret-key").encode("utf-8")
        alphabet = b.get("alphabet", "0123456789")
        decrypt = bool(b.get("decrypt", False))
        out = advanced_ciphers.fpe_feistel(text, key, alphabet=alphabet, decrypt=decrypt)
        return jsonify({"success": True, "output": out})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/ciphers/paillier", methods=["POST"])
def api_v4_paillier():
    try:
        b = _json_body()
        return jsonify({"success": True, **advanced_ciphers.paillier_demo(int(b.get("m1", 42)), int(b.get("m2", 58)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/ciphers/bip39", methods=["POST"])
def api_v4_bip39():
    try:
        b = _json_body()
        return jsonify({"success": True, **advanced_ciphers.bip39_generate_and_derive(int(b.get("words", 12)), b.get("passphrase", ""))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/ciphers/classical", methods=["POST"])
def api_v4_classical():
    try:
        b = _json_body()
        cipher = b.get("cipher", "adfgvx").lower()
        text = b.get("text", "HELLO WORLD")
        key = b.get("key", "SECRET")
        decrypt = bool(b.get("decrypt", False))
        if cipher == "adfgvx":
            out = advanced_ciphers.adfgvx_cipher(text, key, decrypt)
        elif cipher == "bifid":
            out = advanced_ciphers.bifid_cipher(text, key, decrypt)
        elif cipher == "four_square":
            out = advanced_ciphers.four_square_cipher(text, key, b.get("key2", "KEYWORD"), decrypt)
        elif cipher == "scytale":
            out = advanced_ciphers.scytale_cipher(text, int(b.get("diameter", 4)), decrypt)
        elif cipher == "baconian":
            out = advanced_ciphers.baconian_cipher(text, decrypt)
        elif cipher == "homophonic":
            out = advanced_ciphers.homophonic_cipher(text, int(b.get("seed", 42)), decrypt)
        else:
            return _err(f"Unknown cipher: {cipher}")
        return jsonify({"success": True, "cipher": cipher, "output": out})
    except Exception as e:
        return _err(str(e))


# ==================== ATTACK LAB ====================

@toolkit_bp.route("/api/v4/attacks/padding-oracle", methods=["POST"])
def api_atk_padding():
    try:
        pt = _json_body().get("plaintext", "Secret Oracle Data!")
        return jsonify({"success": True, **attacks.padding_oracle_attack_demo(pt)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/nonce-reuse", methods=["POST"])
def api_atk_nonce():
    try:
        b = _json_body()
        return jsonify({"success": True, **attacks.stream_nonce_reuse_demo(b.get("msg1", "Attack at dawn!!"), b.get("msg2", "Retreat at dusk!"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/ecdsa-k-reuse", methods=["POST"])
def api_atk_ecdsa_k():
    try:
        b = _json_body()
        return jsonify({"success": True, **attacks.ecdsa_nonce_reuse_demo(b.get("msg1", "Send 1 BTC"), b.get("msg2", "Send 100 BTC"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/length-extension", methods=["POST"])
def api_atk_lenext():
    try:
        b = _json_body()
        return jsonify({"success": True, **attacks.sha256_length_extension_demo(b.get("original", "user=alice&role=guest"), b.get("append", "&role=admin"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/rsa", methods=["POST"])
def api_atk_rsa():
    try:
        msg = _json_body().get("message", "RSA_WEAK")
        return jsonify({"success": True, **attacks.rsa_attacks_demo(msg)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/jwt", methods=["POST"])
def api_atk_jwt():
    try:
        b = _json_body()
        return jsonify({"success": True, **attacks.jwt_attack_demo(b.get("payload"), b.get("weak_secret", "secret123"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/attacks/timing", methods=["POST"])
def api_atk_timing():
    try:
        b = _json_body()
        return jsonify({"success": True, **attacks.timing_side_channel_demo(b.get("secret", "S3cr3tT0k3n!"), int(b.get("trials", 10000)))})
    except Exception as e:
        return _err(str(e))


# ==================== PKI, SSH, PGP, TOTP ====================

@toolkit_bp.route("/api/v4/pki/chain", methods=["POST"])
def api_pki_chain():
    try:
        b = _json_body()
        return jsonify({"success": True, **pki_identity.build_cert_chain(b.get("root_cn", "CryptoTool Root CA"), b.get("inter_cn", "CryptoTool Intermediate CA"), b.get("leaf_cn", "app.cryptotool.local"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/ssh/keygen", methods=["POST"])
def api_ssh_keygen():
    try:
        return jsonify({"success": True, **pki_identity.ssh_keygen_and_fingerprint(_json_body().get("comment", "user@cryptotool"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/pgp/inspect", methods=["POST"])
def api_pgp_inspect():
    try:
        return jsonify({"success": True, **pki_identity.inspect_pgp_armor(_json_body().get("armored", ""))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/totp", methods=["POST"])
def api_totp():
    try:
        b = _json_body()
        res = pki_identity.totp_generate_and_verify(b.get("secret_base32"), int(b.get("digits", 6)), int(b.get("period", 30)))
        res["qr_svg"] = advanced_media.payload_to_qr_svg(res["otpauth_uri"])
        return jsonify({"success": True, **res})
    except Exception as e:
        return _err(str(e))


# ==================== VAULT, PIPELINE, VISUALIZERS ====================

@toolkit_bp.route("/api/v4/vault/unlock", methods=["POST"])
def api_vault_unlock():
    try:
        pw = _json_body().get("password", "")
        if not pw:
            return _err("Password required")
        return jsonify({"success": True, **vault.vault_instance.init_or_unlock(pw)})
    except Exception as e:
        return _err(str(e), 403)


@toolkit_bp.route("/api/v4/vault/entries", methods=["GET", "POST", "DELETE"])
def api_vault_entries():
    try:
        if request.method == "GET":
            return jsonify({"success": True, "entries": vault.vault_instance.list_entries()})
        elif request.method == "POST":
            b = _json_body()
            return jsonify({"success": True, **vault.vault_instance.add_entry(b["name"], b["value"], b.get("kind", "secret"), b.get("tags"))})
        else:
            name = _json_body().get("name", "")
            return jsonify({"success": True, "deleted": vault.vault_instance.delete_entry(name)})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/vault/entry/<name>", methods=["GET"])
def api_vault_get(name):
    try:
        return jsonify({"success": True, "entry": vault.vault_instance.get_entry(name)})
    except Exception as e:
        return _err(str(e), 404)


@toolkit_bp.route("/api/v4/pipeline", methods=["POST"])
def api_pipeline():
    try:
        b = _json_body()
        return jsonify({"success": True, **pipeline.run_pipeline(b.get("input", ""), b.get("steps", []))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/visualize/aes-rounds", methods=["POST"])
def api_vis_aes():
    try:
        b = _json_body()
        return jsonify({"success": True, **visualizers.aes128_round_visualizer(b.get("block", "Hello AES State!").encode("utf-8"), b.get("key", "Sixteen byte key").encode("utf-8"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/visualize/math", methods=["POST"])
def api_vis_math():
    try:
        b = _json_body()
        return jsonify({"success": True, **visualizers.rsa_ecc_math_visualizer(int(b.get("base", 7)), int(b.get("exp", 13)), int(b.get("mod", 77)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/comparison-matrix", methods=["GET"])
def api_comp_matrix():
    return jsonify({"success": True, "matrix": visualizers.cipher_comparison_matrix()})


@toolkit_bp.route("/api/v4/snippets", methods=["POST"])
def api_snippets():
    b = _json_body()
    return jsonify({"success": True, "snippets": visualizers.generate_code_snippets(b.get("operation", "aes_gcm"), b.get("text", "Hello Crypto Tool!"))})


# ==================== ADVANCED ANALYZER & MEDIA ====================

@toolkit_bp.route("/api/v4/analyze/kasiski", methods=["POST"])
def api_kasiski():
    try:
        return jsonify({"success": True, **advanced_analyzer.kasiski_and_friedman(_json_body().get("ciphertext", ""))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/analyze/hill-climb", methods=["POST"])
def api_hill_climb():
    try:
        b = _json_body()
        return jsonify({"success": True, **advanced_analyzer.solve_substitution_hill_climb(b.get("ciphertext", ""), int(b.get("iterations", 1500)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/analyze/hash-crack", methods=["POST"])
def api_hash_crack():
    try:
        b = _json_body()
        return jsonify({"success": True, **advanced_analyzer.crack_unsalted_hash_demo(b.get("hash", ""), b.get("algorithm", "sha256"), b.get("extra_words"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/analyze/prng", methods=["POST"])
def api_prng():
    try:
        b = _json_body()
        return jsonify({"success": True, **advanced_analyzer.prng_quality_test(b.get("source", "urandom"), int(b.get("sample_bytes", 2048)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/media/wav-stego", methods=["POST"])
def api_wav_stego():
    try:
        b = _json_body()
        action = b.get("action", "hide")
        if action == "hide":
            wav_in = base64.b64decode(b["wav_base64"]) if b.get("wav_base64") else advanced_media.create_sample_wav()
            stego = advanced_media.wav_lsb_hide(wav_in, b.get("secret", "Hidden Audio!").encode("utf-8"))
            return jsonify({"success": True, "wav_base64": base64.b64encode(stego).decode("ascii")})
        else:
            raw = advanced_media.wav_lsb_extract(base64.b64decode(b["wav_base64"]))
            return jsonify({"success": True, "secret": raw.decode("utf-8", errors="replace")})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v4/media/qr", methods=["POST"])
def api_qr_svg():
    payload = _json_body().get("payload", "https://localhost:5000")
    return jsonify({"success": True, "svg": advanced_media.payload_to_qr_svg(payload)})


# ==================== MERGED FROM v5_routes.py ====================

@toolkit_bp.route("/api/v5/pqc/hybrid", methods=["POST"])
def api_v5_hybrid():
    try:
        return jsonify({"success": True, **pqc.hybrid_x25519_mlkem(_json_body().get("variant", "ML-KEM-768"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/zkp/r1cs", methods=["POST"])
def api_v5_r1cs():
    try:
        return jsonify({"success": True, **pqc.r1cs_circuit_demo(int(_json_body().get("x", 3)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/merkle", methods=["POST"])
def api_v5_merkle():
    try:
        b = _json_body()
        return jsonify({"success": True, **pqc.build_merkle_tree(b.get("items", ["tx1", "tx2", "tx3", "tx4"]), int(b.get("target_index", 1)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/vrf", methods=["POST"])
def api_v5_vrf():
    try:
        return jsonify({"success": True, **pqc.vrf_demo(_json_body().get("seed", "block-42-lottery"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/accumulator", methods=["POST"])
def api_v5_acc():
    try:
        return jsonify({"success": True, **pqc.rsa_accumulator_demo(_json_body().get("elements"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/musig", methods=["POST"])
def api_v5_musig():
    try:
        b = _json_body()
        return jsonify({"success": True, **pqc.musig_aggregate_demo(b.get("message", "Aggregate Block"), int(b.get("num_signers", 3)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/ciphers/serpent-twofish", methods=["POST"])
def api_v5_serpent_twofish():
    try:
        b = _json_body()
        return jsonify({"success": True, **pqc.serpent_twofish_demo(b.get("text", "Block Cipher!").encode("utf-8"), b.get("variant", "serpent"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/mpc/ot", methods=["POST"])
def api_v5_ot():
    try:
        b = _json_body()
        return jsonify({"success": True, **mpc_fido.oblivious_transfer_demo(b.get("m0", "Option_A"), b.get("m1", "Option_B"), int(b.get("choice_bit", 1)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/mpc/garbled", methods=["POST"])
def api_v5_garbled():
    try:
        b = _json_body()
        return jsonify({"success": True, **mpc_fido.garbled_circuit_millionaires(int(b.get("alice", 7)), int(b.get("bob", 5)))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/webauthn/inspect", methods=["POST"])
def api_v5_webauthn():
    try:
        return jsonify({"success": True, **mpc_fido.webauthn_inspect_and_verify(_json_body().get("rp_id", "cryptotool.local"))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/hsm", methods=["POST"])
def api_v5_hsm():
    try:
        b = _json_body()
        action = b.get("action", "keygen")
        slot = b.get("slot_id", "slot-0")
        pin = b.get("pin", "1234")
        if action == "keygen":
            return jsonify({"success": True, **mpc_fido.virtual_hsm.generate_non_exportable_key(slot, pin)})
        return jsonify({"success": True, **mpc_fido.virtual_hsm.pkcs11_sign(slot, pin, b.get("message", "HSM sign").encode("utf-8"))})
    except Exception as e:
        return _err(str(e), 403)


@toolkit_bp.route("/api/v5/audit/secrets", methods=["POST"])
def api_v5_scan_secrets():
    return jsonify({"success": True, **security_auditor.scan_text_for_secrets(_json_body().get("content", ""))})


@toolkit_bp.route("/api/v5/audit/bleichenbacher", methods=["POST"])
def api_v5_bleichenbacher():
    return jsonify({"success": True, **security_auditor.bleichenbacher_oracle_demo()})


@toolkit_bp.route("/api/v5/audit/lattice", methods=["POST"])
def api_v5_lattice():
    return jsonify({"success": True, **security_auditor.gauss_lattice_reduction_demo()})


@toolkit_bp.route("/api/v5/audit/enigma-crack", methods=["POST"])
def api_v5_enigma_crack():
    return jsonify({"success": True, **security_auditor.crack_enigma_rotors(_json_body().get("ciphertext", "QMJIDO MZWZJFJR"))})


@toolkit_bp.route("/api/v5/audit/x509", methods=["POST"])
def api_v5_audit_x509():
    try:
        return jsonify({"success": True, **security_auditor.audit_x509_policy(_json_body().get("pem", ""))})
    except Exception as e:
        return _err(str(e))


@toolkit_bp.route("/api/v5/timestamp", methods=["POST"])
def api_v5_timestamp():
    return jsonify({"success": True, **platform_tools.rfc3161_timestamp(_json_body().get("text", "Document v1").encode("utf-8"))})


@toolkit_bp.route("/api/v5/scoreboard", methods=["GET", "POST"])
def api_v5_scoreboard():
    if request.method == "GET":
        return jsonify({"success": True, "leaderboard": platform_tools.get_leaderboard()})
    b = _json_body()
    return jsonify({"success": True, **platform_tools.submit_ctf_score(b.get("username", "player1"), b.get("challenge_id", ""), b.get("answer", ""))})


@toolkit_bp.route("/api/v5/spot-bug", methods=["GET", "POST"])
def api_v5_spot_bug():
    if request.method == "GET":
        return jsonify({"success": True, "challenges": platform_tools.BUG_CHALLENGES})
    b = _json_body()
    return jsonify({"success": True, **platform_tools.check_bug_fix(b.get("bug_id", ""), b.get("fix", ""))})


@toolkit_bp.route("/api/v5/stream/progress", methods=["GET"])
def api_v5_sse_progress():
    def gen():
        for pct in (0, 25, 50, 75, 100):
            yield f"data: {json.dumps({'progress': pct, 'status': 'complete' if pct == 100 else 'working'})}\n\n"
            time.sleep(0.01)
    return Response(gen(), mimetype="text/event-stream")


# ==================== MERGED FROM v6_routes.py ====================

@toolkit_bp.route("/api/v6/frost-dkg", methods=["POST"])
def api_v6_frost():
    b = _json_body()
    return jsonify({"success": True, **pqc.frost_dkg_threshold_demo(b.get("message", "FROST Tx"), int(b.get("k", 2)), int(b.get("n", 3)))})


@toolkit_bp.route("/api/v6/ibe-bls", methods=["POST"])
def api_v6_ibe_bls():
    b = _json_body()
    return jsonify({"success": True, **pqc.ibe_and_bls_demo(b.get("identity", "alice@cryptotool.local"), b.get("message", "BLS Msg"))})


@toolkit_bp.route("/api/v6/ope", methods=["POST"])
def api_v6_ope():
    return jsonify({"success": True, **pqc.ope_demo(_json_body().get("values"))})


@toolkit_bp.route("/api/v6/pqc/sphincs-falcon", methods=["POST"])
def api_v6_sphincs_falcon():
    msg = _json_body().get("message", "Post-Quantum Sig")
    return jsonify({"success": True, "sphincs": pqc.sphincs_plus_demo(msg), "falcon": pqc.falcon_compact_demo(msg)})


@toolkit_bp.route("/api/v6/rfc6979", methods=["POST"])
def api_v6_rfc6979():
    b = _json_body()
    return jsonify({"success": True, **pqc.rfc6979_deterministic_k(b.get("private_key_hex", "1" * 64), b.get("message", "Deterministic"))})


@toolkit_bp.route("/api/v6/blake3-tree", methods=["POST"])
def api_v6_blake3():
    return jsonify({"success": True, **pqc.blake3_tree_hash_demo(_json_body().get("text", "BLAKE3 Tree Hash Demo!").encode("utf-8"))})


@toolkit_bp.route("/api/v6/cryptanalysis/differential", methods=["POST"])
def api_v6_diff():
    return jsonify({"success": True, **attacks.differential_cryptanalysis_demo()})


@toolkit_bp.route("/api/v6/cryptanalysis/wiener-hastad", methods=["POST"])
def api_v6_wh():
    return jsonify({"success": True, "wiener": attacks.wiener_attack_demo(), "hastad": attacks.hastad_broadcast_demo(_json_body().get("message", "HI"))})


@toolkit_bp.route("/api/v6/vuln-oracle", methods=["POST"])
def api_v6_vuln_oracle():
    b = _json_body()
    if b.get("action", "encrypt") == "encrypt":
        return jsonify({"success": True, **attacks.vuln_oracle_encrypt(b.get("plaintext", "Oracle Target"))})
    ok = attacks.vuln_oracle_check(b["iv_hex"], b["ciphertext_hex"])
    return jsonify({"success": True, "padding_valid": ok}), (200 if ok else 400)


@toolkit_bp.route("/api/v6/entropy-heatmap", methods=["POST"])
def api_v6_entropy():
    b = _json_body()
    raw = base64.b64decode(b["data_b64"]) if b.get("data_b64") else b.get("text", "A" * 128).encode("utf-8")
    return jsonify({"success": True, **attacks.binary_entropy_heatmap(raw, int(b.get("window", 64)))})


@toolkit_bp.route("/api/v6/course", methods=["GET", "POST"])
def api_v6_course():
    if request.method == "GET":
        return jsonify({"success": True, "modules": platform_tools.COURSE_MODULES})
    b = _json_body()
    return jsonify({"success": True, **platform_tools.grade_course_quiz(b.get("module_id", ""), b.get("answer", ""))})


@toolkit_bp.route("/api/v6/room/<room_id>", methods=["GET", "POST"])
def api_v6_room(room_id):
    if request.method == "GET":
        return jsonify({"success": True, **platform_tools.room_get(room_id)})
    b = _json_body()
    return jsonify({"success": True, **platform_tools.room_post(room_id, b.get("actor", "Alice"), b.get("payload", {}))})


@toolkit_bp.route("/api/v6/homoglyphs", methods=["POST"])
def api_v6_homoglyphs():
    return jsonify({"success": True, **platform_tools.detect_homoglyphs(_json_body().get("text", "pаypal.com"))})


@toolkit_bp.route("/api/v6/gf256", methods=["POST"])
def api_v6_gf256():
    b = _json_body()
    return jsonify({"success": True, **platform_tools.gf256_calc(int(b.get("a", 0x57)), int(b.get("b", 0x83)))})


@toolkit_bp.route("/api/v6/bit-diff", methods=["POST"])
def api_v6_bit_diff():
    b = _json_body()
    return jsonify({"success": True, **platform_tools.bit_diff_viewer(b.get("hex1", "00ff"), b.get("hex2", "01ff"))})


@toolkit_bp.route("/api/v6/rfc9421", methods=["POST"])
def api_v6_rfc9421():
    b = _json_body()
    return jsonify({"success": True, **platform_tools.rfc9421_sign_request(b.get("method", "POST"), b.get("authority", "api.cryptotool.local"), b.get("path", "/api/v6/sign"))})
