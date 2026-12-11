"""Public crypto package exports for the local filesystem vault."""

from .errors import (
    CryptoConfigurationError,
    CryptoError,
    DecapsulationError,
    DecryptionError,
    EncapsulationError,
    InvalidKeyError,
    InvalidNonceError,
    KEMCheckFailedError,
    KEMNotAvailableError,
    KEMUnavailableError,
    KeyDerivationError,
    KeystoreError,
    SignatureBackendError,
    SigningError,
    UnsupportedAlgorithmError,
    WrongPasswordError,
)
from .interfaces import KeyDerivationFunction, KeyEncapsulationMechanism, SymmetricCipher
from .kem import KEMFactory, MLKEM
from .filevault import (
    decrypt_file,
    decrypt_file_bytes,
    decrypt_file_stream,
    encrypt_file,
    encrypt_file_bytes,
    encrypt_file_stream,
)
from .manifest import ManifestEntry, ManifestError, load_manifest
from .vault import FileVault, VaultVerificationReport
from .keystore import change_password, load_private_key, save_private_key

__all__ = [
    "CryptoError",
    "CryptoConfigurationError",
    "KEMNotAvailableError",
    "KEMUnavailableError",
    "UnsupportedAlgorithmError",
    "InvalidKeyError",
    "InvalidNonceError",
    "DecryptionError",
    "KeyDerivationError",
    "KeystoreError",
    "WrongPasswordError",
    "EncapsulationError",
    "DecapsulationError",
    "KEMCheckFailedError",
    "SigningError",
    "SignatureBackendError",
    "KeyEncapsulationMechanism",
    "KeyDerivationFunction",
    "SymmetricCipher",
    "MLKEM",
    "KEMFactory",
    "encrypt_file",
    "encrypt_file_bytes",
    "decrypt_file",
    "decrypt_file_bytes",
    "encrypt_file_stream",
    "decrypt_file_stream",
    "FileVault",
    "VaultVerificationReport",
    "ManifestEntry",
    "ManifestError",
    "load_manifest",
    "save_private_key",
    "load_private_key",
    "change_password",
]
