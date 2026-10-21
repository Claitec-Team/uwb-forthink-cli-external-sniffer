# -*- coding: utf-8 -*-
"""
Decode FiRa ranging frames that a session transmits in Static STS mode.

In Static STS mode there is no secret: the FiRa MAC specification fixes the
session key to a published constant, and every other key is *derived* from that
constant plus the session's own configuration (channel, slot duration, session
id, vendor id, static STS IV, ...). Those configuration values are the ones the
operator sets when starting the session, so a passive listener that is told the
same configuration can recompute the same keys and read the payloads. This is
not an attack on the encryption; Static STS exists for cheap interoperability
and fast resynchronisation, not for confidentiality.

What this means in practice:

  * The SP0 data frames (control message, measurement report, result report)
    carry an encrypted payload that this module can decrypt and parse.
  * The SP3 ranging frames (poll, response, final) have no PHR and no payload at
    all, so there is nothing here to decrypt; they are identified by their slot.
  * The vendor header IE (session id and the STS index) is transmitted in clear
    in Static STS mode, so it can be read without any key.

The key derivation uses AES-CMAC in NIST SP 800-108 counter mode; the payload is
protected with AES-CCM* (8 byte tag, ENC-MIC-64). Both come from the
`cryptography` package. If the derived key is wrong the CCM* tag simply fails to
verify and `decrypt_payload` returns None, so a wrong parameter is reported
rather than producing garbage.
"""

import struct
from dataclasses import dataclass, field

try:
    from cryptography.hazmat.primitives.cmac import CMAC
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.exceptions import InvalidTag
    _HAVE_CRYPTO = True
except ImportError:          # the clear-header parsing still works without it
    _HAVE_CRYPTO = False

# The Static STS root key, KDF labels and digest encoding come from the licensed
# FiRa MAC specification and are not in the repository: copy
# fira_static_sts_spec.example.py to fira_static_sts_spec.py (git-ignored) and
# fill it in.
try:
    import fira_static_sts_spec as _spec
except ImportError:
    _spec = None

_VENDOR_OUI = bytes((0xFF, 0x18, 0x5A))        # 0x5A18FF, little endian on air
_HEADER_IE_VENDOR = 0x00                        # Element ID of the vendor header IE
_HEADER_IE_TERMINATION = 0x7E
_SEC_LEVEL_ENC_MIC_64 = 0x06

# UWB Message IDs and a short, human name for each.
MESSAGE_NAMES = {
    0x0: 'POLL',        # Ranging Initiation Message  (RIM)
    0x1: 'RESPONSE',    # Ranging Response Message    (RRM)
    0x2: 'FINAL',       # Ranging Final Message       (RFM)
    0x3: 'CONTROL',     # Control Message
    0x4: 'REPORT',      # Measurement Report Message  (MRM)
    0x5: 'RESULT',      # Ranging Result Report       (RRRM)
    0x6: 'CTRL-UPDATE',  # Control Update Message
    0x7: 'OWR',
    0x8: 'DATA',
}

# A ranging tick is 1 / (128 * 499.2 MHz); one-way distance per tick, in metres.
_RANGING_TICK_S = 1.0 / (128 * 499.2e6)
_C = 299_792_458.0
_METRES_PER_TICK = _RANGING_TICK_S * _C


@dataclass
class FiraSessionParams:
    """
    The session configuration needed to recompute the Static STS keys. The
    defaults match ``fira_360_aoa``/``run_fira_twr`` running onetomany DS-TWR.
    """
    session_id: int = 42
    channel: int = 9
    preamble_code_index: int = 10
    sfd_id: int = 2
    psdu_data_rate: int = 0             # 6.81 Mbps
    preamble_duration: int = 1          # 64 symbols
    rframe_config: int = 3              # SP3 ranging frames
    sts_config: int = 0                 # Static STS
    ranging_round_usage: int = 2        # DS-TWR deferred
    multi_node_mode: int = 1            # one-to-many
    slot_duration_rstu: int = 2400
    mac_fcs_type: int = 0               # CRC16
    controller_mac: int = 0x0000        # DEVICE_MAC_ADDRESS of the controller
    controlee_mac: int = 0x0001         # DEVICE_MAC_ADDRESS of the (first) controlee


def _cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def _kdf(root_key, label, context):
    """SP 800-108 counter mode, one 128 bit block: counter | label | context | L."""
    data = struct.pack('>I', 1) + label + context + struct.pack('>I', 128)
    return _cmac(root_key, data)


class StaticStsKeys:
    """Derives, once, the keys that depend only on the session configuration."""

    def __init__(self, params):
        if not _HAVE_CRYPTO:
            raise RuntimeError("the 'cryptography' package is required to decrypt payloads")
        if _spec is None:
            raise RuntimeError('fira_static_sts_spec.py is missing: copy '
                               'fira_static_sts_spec.example.py and fill it in from '
                               'the FiRa MAC specification')
        self.params = params
        self.config_digest = _spec.config_digest(params, _cmac)
        self.data_protection_key = _kdf(_spec.STATIC_SESSION_KEY, _spec.LABEL_DATA_PROT,
                                        self.config_digest)
        init = _kdf(self.data_protection_key, _spec.LABEL_STS_INDEX, self.config_digest)
        self.phy_sts_index_init = _spec.phy_sts_index_init(init)
        self._payload_key_cache = {}

    def payload_key(self, crypto_sts_index):
        """
        fira_static_sts_spec builds the derivation context from the config digest
        and a cryptoStsIndex. QM35/QM33 firmware uses the index of the round's
        first slot for every frame of the round; see decrypt_payload.
        """
        key = self._payload_key_cache.get(crypto_sts_index)
        if key is None:
            context = _spec.payload_key_context(self.config_digest, crypto_sts_index)
            key = _kdf(self.data_protection_key, _spec.LABEL_PAYLOAD, context)
            self._payload_key_cache[crypto_sts_index] = key
        return key


def _ccm_nonce(source_addr, crypto_sts_index):
    # source address (8 bytes) | frame counter (4 bytes) | security level (1 byte)
    return struct.pack('>QIB', source_addr, crypto_sts_index, _SEC_LEVEL_ENC_MIC_64)


@dataclass
class MacHeader:
    frame_type: int
    security: bool
    dest_addr: int
    session_id: int = None
    phy_sts_index: int = None
    mhr_len: int = 0            # offset at which the (encrypted) MAC payload starts


def parse_mac_header(frame):
    """
    Parse enough of a FiRa data frame's MAC header to locate the encrypted
    payload and to read the clear-text vendor header IE (session id, STS index).
    Returns a MacHeader, or None if this is not a parseable FiRa data frame.
    """
    frame = bytes(frame)
    if len(frame) < 4:
        return None
    fcf = frame[0] | (frame[1] << 8)
    frame_type = fcf & 0x07
    security = bool(fcf & 0x08)
    pan_id_compression = bool(fcf & 0x40)
    seq_suppressed = bool(fcf & 0x100)
    dest_mode = (fcf >> 10) & 0x03
    src_mode = (fcf >> 14) & 0x03

    off = 2
    if not seq_suppressed:
        off += 1
    # FiRa data frames use PAN ID compression with a short dest and no source,
    # so no PAN ID is present; only handle that shape, bail out on anything else.
    if dest_mode == 2 and src_mode == 0 and pan_id_compression:
        dest_addr = frame[off] | (frame[off + 1] << 8)
        off += 2
    else:
        return None

    hdr = MacHeader(frame_type=frame_type, security=security, dest_addr=dest_addr)

    if security:
        # Auxiliary security header. FiRa always uses an implicit key with the
        # frame counter suppressed, i.e. a single security-control byte.
        off += 1

    # Walk the header IEs, picking out the vendor header IE, until the
    # termination IE marks the start of the MAC payload.
    while off + 2 <= len(frame):
        ie = frame[off] | (frame[off + 1] << 8)
        length = ie & 0x7F
        element_id = (ie >> 7) & 0xFF
        off += 2
        if element_id == _HEADER_IE_TERMINATION:
            hdr.mhr_len = off
            break
        content = frame[off:off + length]
        off += length
        if element_id == _HEADER_IE_VENDOR and len(content) >= 19 and content[:3] == _VENDOR_OUI:
            # OUI(3) | padding(8) | session id(4, LE) | STS index(4, LE)
            hdr.session_id = struct.unpack('<I', content[11:15])[0]
            hdr.phy_sts_index = struct.unpack('<I', content[15:19])[0]
    else:
        hdr.mhr_len = off
    return hdr


def decrypt_payload(frame, mhr_len, keys, source_addr, crypto_sts_index, key_sts_index):
    """
    Decrypt and authenticate the MAC payload of one SP0 frame (without FCS). The
    whole MAC header is authenticated as associated data; the ciphertext and 8
    byte tag follow it.

    source_addr is the sender's short MAC address, zero-extended to 64 bits.
    crypto_sts_index goes into the nonce and is the frame's own slot index;
    key_sts_index selects the payload key and is the index of the round's first
    slot (verified on hardware: a slot-5 RESULT uses key index 0, nonce index 5).

    Returns the plaintext payload, or None if the tag does not verify.
    """
    frame = bytes(frame)
    aad = frame[:mhr_len]
    ciphertext = frame[mhr_len:]
    if len(ciphertext) <= 8:
        return None
    nonce = _ccm_nonce(source_addr, crypto_sts_index)
    try:
        return AESCCM(keys.payload_key(key_sts_index), tag_length=8).decrypt(
            nonce, ciphertext, aad)
    except InvalidTag:
        return None


@dataclass
class UwbMessage:
    message_id: int
    name: str
    fields: dict = field(default_factory=dict)


def parse_payload(plaintext):
    """
    Pull the UWB Message ID and a few interesting fields out of a decrypted
    payload. Best effort: unknown or truncated content yields just the id.
    """
    if plaintext is None or len(plaintext) < 6:
        return None
    ie = plaintext[0] | (plaintext[1] << 8)
    content = plaintext[2:2 + (ie & 0x7FF)]
    if len(content) < 4 or content[:3] != _VENDOR_OUI:
        return None
    message_id = content[3] & 0x0F
    msg = UwbMessage(message_id=message_id,
                     name=MESSAGE_NAMES.get(message_id, f'0x{message_id:x}'))
    body = content[4:]
    try:
        if message_id == 0x3:                       # Control Message Type 1
            # message control(2) | stride(1) | RDML...
            rdml_len = body[0] if body else 0
            msg.fields['rdml'] = rdml_len
            msg.fields['stride'] = body[2] if len(body) > 2 else 0
        elif message_id == 0x4:                      # Measurement Report Type 1/2
            ctrl = body[0] if body else 0
            msg.fields['reply_entries'] = (ctrl >> 2) & 0x3F
        elif message_id == 0x5:                       # Ranging Result Report Type 1
            ctrl = body[0] if body else 0
            pos = 1
            if ctrl & 0x01 and len(body) >= pos + 4:   # ToF result present
                tof = struct.unpack('<I', body[pos:pos + 4])[0]
                pos += 4
                msg.fields['distance_cm'] = round(tof * _METRES_PER_TICK * 100, 1)
            if ctrl & 0x02 and len(body) >= pos + 2:   # AoA azimuth present
                az = struct.unpack('<h', body[pos:pos + 2])[0]
                pos += 2
                msg.fields['azimuth_deg'] = round(az * 360.0 / 65536.0, 1)
            if ctrl & 0x04 and len(body) >= pos + 2:   # AoA elevation present
                el = struct.unpack('<h', body[pos:pos + 2])[0]
                pos += 2
                msg.fields['elevation_deg'] = round(el * 180.0 / 65536.0, 1)
    except (struct.error, IndexError):
        pass
    return msg
