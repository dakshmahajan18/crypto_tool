"""Unified pytest suite for Crypto Tool (all modules & API routes)."""
import base64
import hashlib
import io
import os
import random
import struct
import tempfile
import zipfile

from algorithms import (
    aes, protocols, threshold_zkp, advanced_ciphers, attacks,
    mpc_fido, signatures, pqc,
)
from identification import advanced_analyzer, security_auditor
from utils import (
    pki_identity, vault, pipeline, visualizers, advanced_media,
    ctf_lab, platform_tools,
)
from app import app


def test_protocols():
    tls = protocols.simulate_tls13_handshake("GET /api/v4 HTTP/1.1")
    assert tls["secrets_match"] is True
    mitm = protocols.simulate_dh_mitm()
    assert mitm["keys_are_different"] is True
    assert mitm["bob_received"] == "Transfer $9999 to Mallory"
    dr = protocols.simulate_double_ratchet()
    assert len(dr["events"]) == 3
    noise = protocols.simulate_noise_xx()
    assert noise["decrypted"] == "Authenticated Noise XX payload"


def test_threshold_and_zkp():
    split = threshold_zkp.shamir_split(b"TopSecretKey123!", n=5, k=3)
    shares = [split["shares"][0]["share"], split["shares"][2]["share"], split["shares"][4]["share"]]
    comb = threshold_zkp.shamir_combine(shares)
    assert comb["secret_text"] == "TopSecretKey123!"

    tsig = threshold_zkp.threshold_multisig_demo("Pay Alice", [1, 2])
    assert tsig["signature_valid"] is True

    sch = threshold_zkp.zkp_schnorr_demo()
    assert sch["verification_lhs_equals_rhs"] is True

    ped = threshold_zkp.zkp_pedersen_and_range(25, 17, 8)
    assert ped["pedersen_homomorphic"]["c1_times_c2_equals_commit_sum"] is True
    assert ped["range_proof"]["range_verified"] is True


def test_advanced_ciphers():
    pt = b"Hello Advanced Ciphers!"
    for fn_enc, fn_dec in [
        (advanced_ciphers.encrypt_aes_ccm, advanced_ciphers.decrypt_aes_ccm),
        (advanced_ciphers.encrypt_aes_siv, advanced_ciphers.decrypt_aes_siv),
        (advanced_ciphers.encrypt_xchacha20_poly1305, advanced_ciphers.decrypt_xchacha20_poly1305),
    ]:
        res = fn_enc(pt)
        dec = fn_dec(bytes.fromhex(res["ciphertext_hex"]), bytes.fromhex(res["key_hex"]), bytes.fromhex(res["nonce_hex"]))
        assert dec == pt

    s_key, s_nonce = os.urandom(32), os.urandom(8)
    s_ct = advanced_ciphers.salsa20_crypt(pt, s_key, s_nonce)
    assert advanced_ciphers.salsa20_crypt(s_ct, s_key, s_nonce) == pt

    asc = advanced_ciphers.ascon128_encrypt(pt)
    assert advanced_ciphers.ascon128_decrypt(
        bytes.fromhex(asc["ciphertext_hex"]), bytes.fromhex(asc["key_hex"]),
        bytes.fromhex(asc["nonce_hex"]), bytes.fromhex(asc["tag_hex"])
    ) == pt

    fpe_ct = advanced_ciphers.fpe_feistel("4111111111111111", b"mykey")
    assert len(fpe_ct) == 16 and fpe_ct.isdigit()
    assert advanced_ciphers.fpe_feistel(fpe_ct, b"mykey", decrypt=True) == "4111111111111111"

    assert advanced_ciphers.paillier_demo(19, 23)["homomorphic_match"] is True
    assert len(advanced_ciphers.bip39_generate_and_derive(12)["mnemonic"].split()) == 12

    assert advanced_ciphers.adfgvx_cipher(advanced_ciphers.adfgvx_cipher("ATTACKAT12", "KEY"), "KEY", decrypt=True) == "ATTACKAT12"
    assert advanced_ciphers.bifid_cipher(advanced_ciphers.bifid_cipher("HELLOWORLD", "KEY"), "KEY", decrypt=True) == "HELLOWORLD"
    assert advanced_ciphers.four_square_cipher(advanced_ciphers.four_square_cipher("HELLOWORLD", "A", "B"), "A", "B", decrypt=True) == "HELLOWORLD"
    assert advanced_ciphers.scytale_cipher(advanced_ciphers.scytale_cipher("HELLOWORLD", 4), 4, decrypt=True) == "HELLOWORLD"
    assert advanced_ciphers.baconian_cipher(advanced_ciphers.baconian_cipher("HELLO"), decrypt=True) == "HELLO"
    assert advanced_ciphers.homophonic_cipher(advanced_ciphers.homophonic_cipher("HELLO", 42), 42, decrypt=True) == "HELLO"


def test_attack_lab():
    assert attacks.padding_oracle_attack_demo("Oracle!")["success"] is True
    assert attacks.stream_nonce_reuse_demo()["success"] is True
    assert attacks.ecdsa_nonce_reuse_demo()["key_recovered"] is True
    assert attacks.sha256_length_extension_demo()["forgery_succeeded"] is True
    rsa_res = attacks.rsa_attacks_demo("HI")
    assert rsa_res["small_exponent_e3"]["success"] is True
    assert rsa_res["common_modulus"]["success"] is True
    assert attacks.jwt_attack_demo()["crack_success"] is True
    assert "naive_eq_early_mismatch_ms" in attacks.timing_side_channel_demo(trials=500)


def test_pki_vault_pipeline_visuals_media():
    chain = pki_identity.build_cert_chain()
    assert chain["chain_verified"] is True
    assert pki_identity.ssh_keygen_and_fingerprint()["fingerprint"].startswith("SHA256:")
    totp = pki_identity.totp_generate_and_verify()
    assert len(totp["otp"]) == 6

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        vpath = tf.name
    os.unlink(vpath)
    try:
        v = vault.EncryptedVault(vpath)
        v.init_or_unlock("MasterPass123!")
        v.add_entry("api_key", "supersecret", "token", ["prod"])
        assert v.get_entry("api_key")["value"] == "supersecret"
        v2 = vault.EncryptedVault(vpath)
        v2.init_or_unlock("MasterPass123!")
        assert len(v2.list_entries()) == 1
    finally:
        if os.path.exists(vpath):
            os.unlink(vpath)

    pipe = pipeline.run_pipeline("Hello", [{"op": "caesar", "params": {"shift": 3}}, {"op": "base64_encode"}])
    assert pipe["steps_executed"] == 2

    aes_vis = visualizers.aes128_round_visualizer()
    assert len(aes_vis["rounds"]) == 11
    math_vis = visualizers.rsa_ecc_math_visualizer()
    assert math_vis["modular_exponentiation"]["result"] == pow(7, 13, 77)
    assert len(visualizers.cipher_comparison_matrix()) >= 5

    chk = advanced_media.chunked_encrypt(b"A" * 150000, chunk_size=32768)
    assert advanced_media.chunked_decrypt(chk["encrypted_bytes"], bytes.fromhex(chk["key_hex"])) == b"A" * 150000

    wav = advanced_media.create_sample_wav()
    stego_wav = advanced_media.wav_lsb_hide(wav, b"HiddenAudio!")
    assert advanced_media.wav_lsb_extract(stego_wav) == b"HiddenAudio!"

    from utils.steganography import create_sample_png
    cleaned = advanced_media.strip_image_metadata(create_sample_png())
    assert cleaned["format"] == "PNG"
    assert "<svg" in advanced_media.payload_to_qr_svg("otpauth://totp/test")


def test_advanced_analyzer_and_ctf():
    assert advanced_analyzer.kasiski_and_friedman("WKLVLVDFDHVDUFLSKHUWKLVLVDFDHVDUFLSKHU")["clean_length"] > 12
    assert "score" in advanced_analyzer.solve_substitution_hill_climb("WKLV LV D WHVW PHVVDJH", 100)
    kpa = advanced_analyzer.known_plaintext_xor_recover("HELLO", bytes(a ^ b for a, b in zip(b"HELLO", b"KEY12")).hex())
    assert kpa["recovered_key_ascii"] == "KEY12"
    import hashlib
    h = hashlib.sha256(b"password123").hexdigest()
    assert advanced_analyzer.crack_unsalted_hash_demo(h, "sha256")["plaintext"] == "password123"
    assert advanced_analyzer.prng_quality_test("urandom", 1024)["sample_bytes"] == 1024
    assert len(ctf_lab.list_challenges()) >= 8


def test_v4_flask_endpoints():
    client = app.test_client()
    for path, payload in [
        ("/api/v4/protocols/tls13", {}),
        ("/api/v4/sss/split", {"secret": "hi", "n": 3, "k": 2}),
        ("/api/v4/attacks/ecdsa-k-reuse", {}),
        ("/api/v4/pipeline", {"input": "abc", "steps": [{"op": "hex_encode"}]}),
        ("/api/v4/visualize/aes-rounds", {}),
        ("/api/v4/totp", {}),
        ("/api/v4/analyze/prng", {"source": "urandom"}),
    ]:
        resp = client.post(path, json=payload)
        assert resp.status_code == 200, f"{path} failed: {resp.data}"
        assert resp.get_json()["success"] is True

    resp_m = client.get("/api/v4/comparison-matrix")
    assert resp_m.status_code == 200 and resp_m.get_json()["success"] is True


def test_pqc_v5_and_zk_primitives():
    hyb = pqc.hybrid_x25519_mlkem()
    assert hyb["decapsulation_success"] is True
    assert len(hyb["combined_hybrid_key_hex"]) == 64

    r1cs = pqc.r1cs_circuit_demo(3)
    assert r1cs["output_y"] == 35
    assert r1cs["constraints_satisfied"] is True

    merkle = pqc.build_merkle_tree(["tx1", "tx2", "tx3", "tx4"], 2)
    assert merkle["proof_verified"] is True

    vrf = pqc.vrf_demo("epoch-99")
    assert vrf["proof_verified"] is True

    acc = pqc.rsa_accumulator_demo(["alice", "bob", "carol"])
    assert acc["membership_verified"] is True

    musig = pqc.musig_aggregate_demo("Block #500", 4)
    assert musig["signature_verified"] is True

    assert pqc.serpent_twofish_demo(b"SerpentTest!", "serpent")["decrypted"] == "SerpentTest!"
    assert pqc.serpent_twofish_demo(b"TwofishTest!", "twofish")["decrypted"] == "TwofishTest!"


def test_mpc_webauthn_and_hsm():
    ot = mpc_fido.oblivious_transfer_demo("Alpha", "Beta", 1)
    assert ot["matches_expected"] is True

    gc = mpc_fido.garbled_circuit_millionaires(9, 4)
    assert gc["alice_greater_than_bob"] is True and gc["verified"] is True

    wa = mpc_fido.webauthn_inspect_and_verify("example.com")
    assert wa["assertion_verified"] is True and wa["flags"]["user_verified"] is True

    hsm = mpc_fido.VirtualHSM("4321")
    kg = hsm.generate_non_exportable_key("s1", "4321")
    assert kg["exportable"] is False
    sig = hsm.pkcs11_sign("s1", "4321", b"sign inside HSM")
    assert len(sig["signature_b64"]) > 10


def test_security_auditor():
    scan = security_auditor.scan_text_for_secrets("AWS_KEY=AKIA1234567890ABCDEF\npassword='weak'")
    assert scan["findings_count"] >= 2

    bleich = security_auditor.bleichenbacher_oracle_demo()
    assert bleich["oracle_queries"] >= 1

    lat = security_auditor.gauss_lattice_reduction_demo()
    assert lat["short_vector_norm"] < 100

    from algorithms import modes_and_ciphers
    enigma_ct = modes_and_ciphers.enigma_cipher("THISISASECRETMESSAGEFORENIGMACRACKER", (1, 2, 3), "")
    cracked = security_auditor.crack_enigma_rotors(enigma_ct, max_pos=4)
    assert cracked["best_rotor_positions"] == [1, 2, 3]

    pem = signatures.generate_self_signed_cert("audit.local")
    audit = security_auditor.audit_x509_policy(pem)
    assert audit["policy_pass"] is True


def test_v5_extras_scoreboard_timestamp_media_bugs():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        db = tf.name
    try:
        res = platform_tools.submit_ctf_score("alice", "ctf-caesar-1", "THIS IS A SECRET MESSAGE", db_path=db)
        assert res["correct"] is True
        lb = platform_tools.get_leaderboard(db_path=db)
        assert lb[0]["username"] == "alice" and lb[0]["solved"] == 1
    finally:
        if os.path.exists(db):
            os.unlink(db)

    ts = platform_tools.rfc3161_timestamp(b"Important Contract")
    assert ts["verified"] is True

    mini_gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b"
    stego_gif = platform_tools.gif_comment_stego_hide(mini_gif, b"HiddenGIF!")
    assert platform_tools.gif_comment_stego_extract(stego_gif) == b"HiddenGIF!"

    pdf_clean = platform_tools.sanitize_pdf_metadata(b"%PDF-1.4\n/Author (Alice) /Title (Secret)\n%%EOF")
    assert "Author" in pdf_clean["removed_fields"]
    assert b"(Alice)" not in pdf_clean["sanitized_bytes"]

    with tempfile.NamedTemporaryFile(delete=False) as sf:
        sf.write(b"TOP SECRET DATA")
        spath = sf.name
    assert platform_tools.secure_shred_file(spath)["shredded"] is True
    assert not os.path.exists(spath)

    assert platform_tools.check_bug_fix("bug-timing", "Use hmac.compare_digest")["passed"] is True


def test_v5_flask_endpoints():
    client = app.test_client()
    for path, payload in [
        ("/api/v5/pqc/hybrid", {}),
        ("/api/v5/zkp/r1cs", {"x": 4}),
        ("/api/v5/merkle", {"items": ["a", "b", "c"], "target_index": 1}),
        ("/api/v5/vrf", {}),
        ("/api/v5/accumulator", {}),
        ("/api/v5/musig", {}),
        ("/api/v5/ciphers/serpent-twofish", {"variant": "twofish"}),
        ("/api/v5/mpc/ot", {}),
        ("/api/v5/mpc/garbled", {"alice": 8, "bob": 3}),
        ("/api/v5/webauthn/inspect", {}),
        ("/api/v5/hsm", {"action": "keygen", "slot_id": "s0", "pin": "1234"}),
        ("/api/v5/audit/secrets", {"content": "AKIA1234567890ABCDEF"}),
        ("/api/v5/audit/bleichenbacher", {}),
        ("/api/v5/audit/lattice", {}),
        ("/api/v5/timestamp", {"text": "v5"}),
    ]:
        resp = client.post(path, json=payload)
        assert resp.status_code == 200, f"{path} failed: {resp.data}"
        assert resp.get_json()["success"] is True

    sse = client.get("/api/v5/stream/progress")
    assert sse.status_code == 200 and b'"progress": 100' in sse.data


def test_pqc_v6_frost_ibe_ope_sphincs_rfc6979_blake3():
    frost = pqc.frost_dkg_threshold_demo("FROST Tx", threshold_k=2, n_parties=3)
    assert frost["no_trusted_dealer"] is True and frost["signature_verified"] is True

    ibe = pqc.ibe_and_bls_demo("bob@cryptotool.local", "Hello BLS")
    assert ibe["ibe_keys_match"] is True and ibe["bls_verified"] is True

    ope = pqc.ope_demo([50, 10, 99, 25])
    assert ope["order_preserved"] is True

    assert pqc.sphincs_plus_demo("SLH-DSA")["signature_valid"] is True
    assert pqc.falcon_compact_demo("Falcon")["verified"] is True

    k1 = pqc.rfc6979_deterministic_k("ab" * 32, "msg")
    k2 = pqc.rfc6979_deterministic_k("ab" * 32, "msg")
    assert k1["deterministic_k_hex"] == k2["deterministic_k_hex"]

    b3 = pqc.blake3_tree_hash_demo(b"X" * 200, chunk_size=64)
    assert b3["chunks"] == 4 and len(b3["root_hash_hex"]) == 64


def test_cryptanalysis_v6():
    diff = attacks.differential_cryptanalysis_demo()
    assert diff["ddt_max_entry"] > 0 and len(diff["top_key_candidates"]) == 3

    assert attacks.wiener_attack_demo()["success"] is True
    assert attacks.hastad_broadcast_demo("HI")["success"] is True

    enc = attacks.vuln_oracle_encrypt("Padding Target")
    assert attacks.vuln_oracle_check(enc["iv_hex"], enc["ciphertext_hex"]) is True

    hm = attacks.binary_entropy_heatmap(b"\x00" * 64 + os.urandom(64), window=64)
    assert hm["blocks"][0]["entropy"] == 0.0 and hm["blocks"][1]["entropy"] > 4.0


def test_v6_platform_course_rooms_sync_pcap_media_tools():
    assert platform_tools.grade_course_quiz("mod-2-asym", "RFC 6979")["passed"] is True
    platform_tools.room_post("r1", "Alice", {"key": "abc"})
    assert len(platform_tools.room_get("r1")["messages"]) >= 1

    with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as enc, tempfile.TemporaryDirectory() as dec:
        with open(os.path.join(src, "secret.txt"), "wb") as f:
            f.write(b"Folder sync payload!")
        sync_res = platform_tools.encrypt_folder_sync(src, enc)
        assert sync_res["files_synced"] == 1
        rest = platform_tools.decrypt_folder_sync(enc, dec, bytes.fromhex(sync_res["master_key_hex"]))
        assert rest["files_restored"] == 1
        with open(os.path.join(dec, "secret.txt"), "rb") as f:
            assert f.read() == b"Folder sync payload!"

    # Minimal PCAP with 1 packet containing TLS ClientHello marker
    pcap = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    pkt = b"\x16\x03\x01\x00\x05hello"
    pcap += struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt
    p_info = platform_tools.parse_pcap_summary(pcap)
    assert p_info["packets"] == 1 and p_info["tls_handshake_packets"] == 1

    # DOCX sanitizer
    dbuf = io.BytesIO()
    with zipfile.ZipFile(dbuf, "w") as z:
        z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Alice</dc:creator></cp:coreProperties>")
    cleaned = platform_tools.sanitize_docx_xml(dbuf.getvalue())
    assert cleaned["sanitized_core_xml"] is True

    wav = platform_tools.spectrogram_encode_wav("HI")
    assert wav.startswith(b"RIFF")

    assert platform_tools.detect_homoglyphs("pаypal.com")["suspicious"] is True
    parts = platform_tools.split_archive(b"SplitArchiveData" * 5, part_size=20)
    assert platform_tools.join_archive(parts["parts_b64"], parts["sha256"]) == b"SplitArchiveData" * 5

    gf = platform_tools.gf256_calc(0x57, 0x83)
    assert gf["mul_hex"] == "0xc1"
    assert platform_tools.bit_diff_viewer("00", "0f")["differing_bits"] == 4
    assert platform_tools.rfc9421_sign_request()["verified"] is True
    assert "complete -W" in platform_tools.generate_shell_completion("bash")


def test_property_based_fuzzing_roundtrips():
    """Randomized property-based fuzzing across AES-GCM and GF(2^8) inverse."""
    rng = random.Random(2026)
    for _ in range(25):
        pt = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 256)))
        key = os.urandom(32)
        iv = os.urandom(12)
        ct, tag = aes.encrypt_gcm(pt, key, iv)
        assert aes.decrypt_gcm(ct, key, iv, tag) == pt

    for a in range(1, 256, 17):
        inv = int(platform_tools.gf256_calc(a, 1)["inv_a_hex"], 16)
        assert platform_tools.gf256_calc(a, inv)["mul_hex"] == "0x01"


def test_v6_flask_endpoints():
    app.config["TESTING"] = True
    client = app.test_client()
    for path, payload in [
        ("/api/v6/frost-dkg", {}),
        ("/api/v6/ibe-bls", {}),
        ("/api/v6/ope", {}),
        ("/api/v6/pqc/sphincs-falcon", {}),
        ("/api/v6/rfc6979", {}),
        ("/api/v6/blake3-tree", {}),
        ("/api/v6/cryptanalysis/differential", {}),
        ("/api/v6/cryptanalysis/wiener-hastad", {}),
        ("/api/v6/vuln-oracle", {"action": "encrypt", "plaintext": "hi"}),
        ("/api/v6/entropy-heatmap", {"text": "ABCD" * 32}),
        ("/api/v6/homoglyphs", {"text": "pаypal.com"}),
        ("/api/v6/gf256", {"a": 87, "b": 131}),
        ("/api/v6/bit-diff", {"hex1": "00ff", "hex2": "01ff"}),
        ("/api/v6/rfc9421", {}),
    ]:
        resp = client.post(path, json=payload)
        assert resp.status_code == 200, f"{path} failed: {resp.data}"
        assert resp.get_json()["success"] is True

    assert client.get("/api/v6/course").status_code == 200

    # Verify all 12 core encrypt/decrypt algorithms work via both /api/decrypt-<algo> and /api/decrypt
    import json
    for algo in ("aes", "des", "3des", "blowfish", "chacha20", "rsa", "ecc", "playfair", "hill", "vigenere", "railfence", "columnar"):
        enc = client.post(f"/api/{algo}", json={"data": "HELLO WORLD", "type": "text", "name": "test.txt", "size": 11}).get_json()
        assert enc["success"] is True, f"{algo} encrypt failed: {enc}"
        assert enc.get("algorithm"), f"{algo} missing 'algorithm' field"
        d1 = client.post(f"/api/decrypt-{algo}", json={"encryptedFile": json.dumps(enc)}).get_json()
        d2 = client.post("/api/decrypt", json={"encryptedFile": json.dumps(enc)}).get_json()
        assert d1["success"] is True, f"/api/decrypt-{algo} failed: {d1}"
        assert d2["success"] is True, f"/api/decrypt failed for {algo}: {d2}"

    # Edge-case validation: malformed inputs should return 400, never 500
    for bad_path, bad_body in [
        ("/api/v6/bit-diff", {"hex1": "zzzz", "hex2": "00"}),
        ("/api/v6/vuln-oracle", {"action": "check", "iv_hex": "bad", "ciphertext_hex": "bad"}),
        ("/api/v6/course", {"module_id": "nonexistent", "answer": "x"}),
        ("/api/v5/spot-bug", {"bug_id": "nonexistent", "fix": "x"}),
        ("/api/v5/scoreboard", {"username": "u", "challenge_id": "nonexistent", "answer": "x"}),
        ("/api/v6/gf256", {"a": "notanint", "b": 1}),
    ]:
        r_bad = client.post(bad_path, json=bad_body)
        assert r_bad.status_code == 400, f"Expected 400 for {bad_path}, got {r_bad.status_code}"
        assert r_bad.get_json()["success"] is False
