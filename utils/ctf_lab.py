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
        'category': 'Post-Quantum',
        'prompt': 'What is the NIST standardized name for Kyber (Key Encapsulation Mechanism)?',
        'hint': 'Format: ML-XXX',
        'answer': 'ML-KEM',
    },
]


def list_challenges() -> List[Dict[str, Any]]:
    """Return all CTF challenges without revealing answers."""
    return [
        {
            'id': c['id'],
            'title': c['title'],
            'difficulty': c['difficulty'],
            'category': c['category'],
            'prompt': c['prompt'],
            'hint': c['hint'],
        }
        for c in CHALLENGES
    ]


def check_challenge_answer(challenge_id: str, submission: str) -> Dict[str, Any]:
    """Verify a user's answer for a CTF challenge."""
    for c in CHALLENGES:
        if c['id'] == challenge_id:
            correct = submission.strip().upper() == c['answer'].upper()
            return {
                'challenge_id': challenge_id,
                'correct': correct,
                'message': 'Correct! Flag captured.' if correct else 'Not quite — try using the Toolkit tabs or check the hint.',
            }
    raise ValueError(f"Unknown challenge ID: {challenge_id}")
