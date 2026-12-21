"""
Interactive CTF / Cryptography Quiz Lab.
"""
from typing import Dict, Any, List


CHALLENGES: List[Dict[str, Any]] = [
    {
        'id': 'ctf-caesar-1',
        'title': 'Caesar Intercept',
        'difficulty': 'Easy',
        'category': 'Classical',
        'prompt': 'Decrypt this Caesar-shifted message: "WKLV LV D VHFUHW PHVVDJH"',
        'hint': 'Try shifting each letter back by 3 (or use the Caesar Cracker in Cryptanalysis).',
        'answer': 'THIS IS A SECRET MESSAGE',
    },
    {
        'id': 'ctf-base64-hex',
        'title': 'Layered Encoding',
        'difficulty': 'Easy',
        'category': 'Encoding',
        'prompt': 'Decode this Base64 string, then decode the resulting Hex: "NGU2OTYzNjUyMDZhNmY2MjIx"',
        'hint': 'Use Encodings: Base64 decode first, then Hex decode.',
        'answer': 'Nice job!',
    },
    {
        'id': 'ctf-vigenere-1',
        'title': 'Polyalphabetic Puzzle',
        'difficulty': 'Medium',
        'category': 'Classical',
        'prompt': 'Crack the Vigenère ciphertext "RIJVS UYVJN" (encrypted with a 3-letter key).',
        'hint': 'Try key "KEY" on "HELLO WORLD" in reverse.',
        'answer': 'HELLO WORLD',
    },
    {
        'id': 'ctf-ecb-leak',
        'title': 'Block Mode Security',
        'difficulty': 'Medium',
        'category': 'Modern Symmetric',
        'prompt': 'Which AES mode leaks repeating 16-byte plaintext patterns in the ciphertext? (3 letters)',
        'hint': 'Check the Mode Visualizer tab!',
        'answer': 'ECB',
    },
    {
        'id': 'ctf-pqc-1',
        'title': 'Post-Quantum Standard',
        'difficulty': 'Hard',
        'points': 300,
        'category': 'Post-Quantum',
        'prompt': 'What is the NIST standardized name for Kyber (Key Encapsulation Mechanism)?',
        'hint': 'Format: ML-XXX',
        'answer': 'ML-KEM',
    },
    {
        'id': 'ctf-ecdsa-k',
        'title': 'Fatal Nonce Reuse',
        'difficulty': 'Hard',
        'points': 400,
        'category': 'Attack Lab',
        'prompt': 'If two ECDSA signatures share the exact same nonce k (same r), what secret value can be algebraically recovered?',
        'hint': 'Check the ECDSA Nonce Reuse demo in the Attack Lab.',
        'answer': 'PRIVATE KEY',
    },
    {
        'id': 'ctf-sha-ext',
        'title': 'Merkle-Damgård Trap',
        'difficulty': 'Expert',
        'points': 500,
        'category': 'Attack Lab',
        'prompt': 'Which MAC construction prevents SHA-256 Length Extension Attacks? (4 letters)',
        'hint': 'Starts with H, replaces raw H(secret || message).',
        'answer': 'HMAC',
    },
    {
        'id': 'ctf-jwt-none',
        'title': 'Unsigned Token',
        'difficulty': 'Medium',
        'points': 250,
        'category': 'Identity & Tokens',
        'prompt': 'Which JWT header algorithm value bypasses signature verification on misconfigured servers?',
        'hint': 'Check the JWT Attack Lab: {"alg": "..."}',
        'answer': 'NONE',
    },
]


def list_challenges() -> List[Dict[str, Any]]:
    """Return all CTF challenges without revealing answers."""
    return [
        {
            'id': c['id'],
            'title': c['title'],
            'difficulty': c['difficulty'],
            'points': c.get('points', 100),
            'category': c['category'],
            'prompt': c['prompt'],
            'hint': c['hint'],
        }
        for c in CHALLENGES
    ]


def check_challenge_answer(challenge_id: str, submission: str) -> Dict[str, Any]:
    """Verify a user's answer for a CTF challenge."""
    import hashlib, time
    for c in CHALLENGES:
        if c['id'] == challenge_id:
            correct = submission.strip().upper() == c['answer'].upper()
            flag = None
            if correct:
                token = hashlib.sha256(f"{challenge_id}:{int(time.time() // 3600)}".encode()).hexdigest()[:12]
                flag = f"CTOOL{{{challenge_id}_{token}}}"
            return {
                'challenge_id': challenge_id,
                'correct': correct,
                'points': c.get('points', 100) if correct else 0,
                'dynamic_flag': flag,
                'message': f'Correct! Flag captured: {flag}' if correct else 'Not quite — try using the Toolkit tabs or check the hint.',
            }
    raise ValueError(f"Unknown challenge ID: {challenge_id}")
