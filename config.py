"""
Configuration settings for Crypto Tool.
Uses environment variables with sensible defaults.
"""
import os
from typing import Optional

# Algorithm defaults
DEFAULT_ALGORITHM = os.getenv('DEFAULT_ALGORITHM', 'AES')
DEFAULT_KEY_SIZE = int(os.getenv('DEFAULT_KEY_SIZE', '32'))  # 256-bit AES
DEFAULT_BLOCK_SIZE = int(os.getenv('DEFAULT_BLOCK_SIZE', '16'))  # AES block size in bytes

# Server configuration
HOST = os.getenv('HOST', '127.0.0.1')
PORT = int(os.getenv('PORT', '5000'))
DEBUG = os.getenv('FLASK_DEBUG', 'False').lower() == 'true'
SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')

# Asymmetric Encryption Settings
RSA_KEY_SIZE = int(os.getenv('RSA_KEY_SIZE', '2048'))
MAX_RSA_DATA_SIZE = int(os.getenv('MAX_RSA_DATA_SIZE', '190')) # For 2048-bit RSA with OAEP-SHA256

# Rate limiting
RATE_LIMIT_REQUESTS = int(os.getenv('RATE_LIMIT_REQUESTS', '100'))  # requests per window
RATE_LIMIT_WINDOW = int(os.getenv('RATE_LIMIT_WINDOW', '60'))  # seconds

# File size limits (in bytes)
MAX_TEXT_SIZE = int(os.getenv('MAX_TEXT_SIZE', '10485760'))  # 10MB
MAX_FILE_SIZE = int(os.getenv('MAX_FILE_SIZE', '104857600'))  # 100MB

# Logging
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
LOG_FILE = os.getenv('LOG_FILE', 'crypto_tool.log')

# Security settings
SESSION_TIMEOUT = int(os.getenv('SESSION_TIMEOUT', '3600'))  # 1 hour

def get_config() -> dict:
    """Get all configuration as a dictionary."""
    return {
        'algorithm': DEFAULT_ALGORITHM,
        'key_size': DEFAULT_KEY_SIZE,
        'block_size': DEFAULT_BLOCK_SIZE,
        'host': HOST,
        'port': PORT,
        'debug': DEBUG,
        'secret_key': SECRET_KEY,
        'rate_limit_requests': RATE_LIMIT_REQUESTS,
        'rate_limit_window': RATE_LIMIT_WINDOW,
        'max_text_size': MAX_TEXT_SIZE,
        'max_file_size': MAX_FILE_SIZE,
        'log_level': LOG_LEVEL,
        'log_file': LOG_FILE,
        'session_timeout': SESSION_TIMEOUT,
    }