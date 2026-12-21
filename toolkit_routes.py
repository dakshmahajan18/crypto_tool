"""
Flask Blueprint for Crypto Tool v3.0 Toolkit Endpoints + OpenAPI/Swagger Docs.
"""
import base64
import io
import json
from flask import Blueprint, request, jsonify, send_file, current_app

from algorithms import hashing, signatures, pqc, modes_and_ciphers
from identification import analyzer
from utils import steganography, key_manager, benchmarks, envelope, ctf_lab


toolkit_bp = Blueprint('toolkit', __name__)


def _json_body():
    return request.get_json(silent=True) or {}


def _err(msg: str, code: int = 400):
    return jsonify({'success': False, 'error': msg}), code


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
        'info': {'title': 'Crypto Tool API', 'version': '3.0.0'},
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
</head><body><h1>Crypto Tool API v3.0</h1><p>OpenAPI JSON: <a href="/api/openapi.json" style="color:#38bdf8">/api/openapi.json</a></p>
<div id="routes">Loading...</div>
<script>fetch('/api/openapi.json').then(r=>r.json()).then(spec=>{
const el=document.getElementById('routes');el.innerHTML='';
Object.entries(spec.paths).forEach(([p,ms])=>Object.keys(ms).forEach(m=>{
el.innerHTML+=`<div class="route"><span class="method">${m}</span><code>${p}</code></div>`;
}));});</script></body></html>"""
