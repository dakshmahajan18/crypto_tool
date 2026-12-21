"""Setup file for crypto_tool package."""
from setuptools import setup, find_packages

setup(
    name="crypto_tool",
    version="2.0.0",
    description="Professional cryptographic algorithm simulator and educational tool v2.0",
    packages=find_packages(),
    install_requires=[
        "cryptography>=41.0.0",
        "flask>=2.0.0",
        "numpy>=1.20.0",
        "python-dotenv>=1.0.0",
    ],
    extras_require={
        'production': [
            'gunicorn>=21.0.0',
        ],
        'development': [
            'flake8>=6.0.0',
            'black>=23.0.0',
            'mypy>=1.0.0',
            'pytest>=7.0.0',
        ],
    },
    python_requires=">=3.8",
    entry_points={
        'console_scripts': [
            'crypto-tool=app:main',
            'ctool=main:main',
        ],
    },
)
