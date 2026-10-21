"""
Template for fira_static_sts_spec.py, which FiraDecoder imports to derive the
Static STS keys. Everything in it comes from the FiRa MAC specification, which is
licensed, so the filled-in copy is git-ignored and must never be committed.

Copy this file to fira_static_sts_spec.py and fill it in from the
specification's Static STS key derivation.
"""

STATIC_SESSION_KEY = b''    # Static STS root key
LABEL_DATA_PROT = b''       # KDF label of the data protection key
LABEL_STS_INDEX = b''       # KDF label of phyStsIndexInit
LABEL_PAYLOAD = b''         # KDF label of the payload key


def config_digest(params, cmac):
    """Configuration digest of a FiraSessionParams; cmac(key, data) is AES-CMAC."""
    raise NotImplementedError


def phy_sts_index_init(kdf_output):
    """phyStsIndexInit from the 16 byte KDF output."""
    raise NotImplementedError


def payload_key_context(config_digest, crypto_sts_index):
    """KDF context of the payload key for a cryptoStsIndex."""
    raise NotImplementedError
