#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

@file: offline checks for the fast RX parser and the pcap writer

@brief: runs without a dongle attached, so a wrong struct offset or a broken pcap
        header is caught before going near the hardware.

        Run with: python apps/sniffer/test_fast_rx_offline.py

"""

import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _path in ('drivers', 'middleware/UCI', 'middleware/Sniffer'):
    sys.path.insert(0, os.path.join(_REPO_ROOT, _path))

from uci_defs import EnumUciStatus
from uci_sniffer_rx_rsp import (FAST_RX_TIMESTAMP_WRAP_US, RSSI_SCALE_Q9,
                                RSSI_SCALE_Q25, SnifferFastRxResult)
import Pcap

FAILURES = []


def check(name, got, expected, tolerance=None):
    if tolerance is None:
        ok = got == expected
    else:
        ok = abs(got - expected) <= tolerance
    print(f'  {"PASS" if ok else "FAIL"}  {name}: {got!r}'
          + ('' if ok else f' (expected {expected!r})'))
    if not ok:
        FAILURES.append(name)


def build_fast_rx_payload(payload=b'\x11\x22\x33\x44', status=0, rx_mode=0,
                          rx_status=0, timestamp_low=1000, timestamp_high=2000):
    '''
        Build a SNIFFER_FAST_RX_MODE notification payload with known field values.
    '''
    buffer = bytearray(56 + len(payload))
    struct.pack_into('<B', buffer, 0, status)
    struct.pack_into('<B', buffer, 4, rx_mode)
    struct.pack_into('<H', buffer, 5, rx_status)
    struct.pack_into('<I', buffer, 7, 0x00000001)      # fp_check bit set
    struct.pack_into('<I', buffer, 15, 0x1234)         # fo_idx
    struct.pack_into('<i', buffer, 19, 32768)          # time_offset -> 1.0
    struct.pack_into('<H', buffer, 23, 700)            # mp_idx
    struct.pack_into('<h', buffer, 25, -512)           # mp_rssi
    struct.pack_into('<H', buffer, 27, 690)            # fp_idx
    struct.pack_into('<h', buffer, 29, -1024)          # fp_rssi
    struct.pack_into('<i', buffer, 31, -(2 ** 25))     # n_rssi
    struct.pack_into('<i', buffer, 35, -(2 ** 24))     # detection_threshold_rssi
    struct.pack_into('<i', buffer, 43, -(2 ** 26))     # overall_rssi
    struct.pack_into('<I', buffer, 47, timestamp_low)
    struct.pack_into('<I', buffer, 51, timestamp_high)
    struct.pack_into('<B', buffer, 55, len(payload))
    buffer[56:56 + len(payload)] = payload
    return bytes(buffer)


def test_fast_rx_fields():
    print('SnifferFastRxResult field decoding')
    payload = b'\x41\x88\x3a\xcd\xab\x01\x00\x02\x00\xde\xad\xbe\xef'
    raw = build_fast_rx_payload(payload=payload)
    result = SnifferFastRxResult.from_bytes(raw)

    lsb_q9 = 10 * math.log10(2) / RSSI_SCALE_Q9
    lsb_q25 = 10 * math.log10(2) / RSSI_SCALE_Q25

    check('status', result.status, EnumUciStatus.UCI_STATUS_OK.value)
    check('rx_status', result.rx_status, 0)
    check('fp_check', result.fp_check, 1)
    check('fo_idx', result.fo_idx, 0x1234)
    check('time_offset', result.time_offset, 1.0, 1e-9)
    check('mp_idx', result.mp_idx, 700)
    check('mp_rssi', result.mp_rssi, -512 * lsb_q9, 1e-9)
    check('fp_idx', result.fp_idx, 690)
    check('fp_rssi', result.fp_rssi, -1024 * lsb_q9, 1e-9)
    check('n_rssi', result.n_rssi, -(2 ** 25) * lsb_q25, 1e-9)
    check('detection_threshold_rssi', result.detection_threshold_rssi,
          -(2 ** 24) * lsb_q25, 1e-9)
    check('overall_rssi', result.overall_rssi, -(2 ** 26) * lsb_q25, 1e-9)
    check('timestamp', result.timestamp, 1000 * 15.65 / 1e6 + 2000 * 8.0128 / 1e3, 1e-9)
    check('payload_len', result.payload_len, len(payload))
    check('payload', result.payload, payload)
    # the __str__ used for verbose output must not raise on a decoded frame
    check('__str__ works', isinstance(str(result), str), True)


def test_fast_rx_error_frame():
    print('SnifferFastRxResult on an undecodable frame')
    #  RX_PRMBL_TIMEOUT, no payload reported
    raw = build_fast_rx_payload(status=EnumUciStatus.UCI_STATUS_FAILED.value,
                                rx_status=0x0004)
    result = SnifferFastRxResult.from_bytes(raw)
    check('status', result.status, EnumUciStatus.UCI_STATUS_FAILED.value)
    check('rx_status', result.rx_status, 0x0004)
    check('payload is None', result.payload, None)
    check('timestamp is None', result.timestamp, None)
    check('__str__ works', isinstance(str(result), str), True)


def test_timestamp_wrap_constant():
    print('Timestamp wrap constant')
    #  a full 32 bit high counter at 8.0128 ns per tick, expressed in microseconds
    check('wrap equals 2**32 high ticks', FAST_RX_TIMESTAMP_WRAP_US,
          2 ** 32 * 8.0128 / 1e3, 1e-6)


def test_pcap_global_header():
    print('Pcap global header')
    header = Pcap.get_global_header()
    check('length', len(header), 24)
    magic, major, minor, zone, sigfigs, snaplen, network = struct.unpack(
        Pcap.GLOBAL_HEADER_FMT, header)
    check('magic', hex(magic), hex(0xA1B2C3D4))
    check('version', (major, minor), (2, 4))
    check('thiszone', zone, 0)
    check('sigfigs', sigfigs, 0)
    check('snaplen', snaplen, 65535)
    check('link type', network, 230)
    tap_header = Pcap.get_global_header(Pcap.DLT_IEEE802_15_4_TAP)
    check('tap link type', struct.unpack(Pcap.GLOBAL_HEADER_FMT, tap_header)[6], 283)


def test_pcap_packet():
    print('Pcap packet record')
    payload = b'\x41\x88\x3a\xcd\xab\x01\x00'
    record = Pcap.create_packet(payload, 1700000000.123456)
    ts_sec, ts_usec, incl_len, orig_len = struct.unpack(Pcap.PACKET_HEADER_FMT,
                                                        record[:16])
    check('ts_sec', ts_sec, 1700000000)
    check('ts_usec', ts_usec, 123456, 1)
    check('incl_len', incl_len, len(payload))
    check('orig_len', orig_len, len(payload))
    check('payload preserved', record[16:], payload)


def test_pcap_tap_packet():
    print('Pcap TAP packet record')
    payload = b'\x41\x88\x3a\xcd\xab\x01\x00'
    record = Pcap.create_tap_packet(payload, 1700000000.5, channel=9, rssi=-82.25)
    _, _, incl_len, _ = struct.unpack(Pcap.PACKET_HEADER_FMT, record[:16])
    body = record[16:]
    check('incl_len matches body', incl_len, len(body))
    version, reserved, tap_length = struct.unpack('<BBH', body[:4])
    check('tap version', version, 0)
    check('tap reserved', reserved, 0)
    check('tap length is 4 byte aligned', tap_length % 4, 0)
    check('payload follows the tap header', body[tap_length:], payload)

    # walk the TLVs the way a dissector would
    tlvs = {}
    offset = 4
    while offset < tap_length:
        tlv_type, tlv_length = struct.unpack('<HH', body[offset:offset + 4])
        tlvs[tlv_type] = body[offset + 4:offset + 4 + tlv_length]
        offset += 4 + tlv_length + (-tlv_length % 4)
    check('FCS type TLV present', 0 in tlvs, True)
    check('FCS type is none', struct.unpack('<I', tlvs[0])[0], 0)
    check('RSSI TLV value', struct.unpack('<f', tlvs[1])[0], -82.25, 1e-4)
    check('channel TLV value', struct.unpack('<H', tlvs[3][:2])[0], 9)


def test_pcap_file_is_readable():
    print('Generated pcap file parses back')
    frames = [b'\x41\x88\x01\xcd\xab\x02\x00', b'\x41\x88\x02\xcd\xab\x03\x00\xff']
    blob = Pcap.get_global_header()
    for index, frame in enumerate(frames):
        blob += Pcap.create_packet(frame, 1700000000 + index * 0.001)

    offset = 24
    parsed = []
    while offset < len(blob):
        _, _, incl_len, _ = struct.unpack(Pcap.PACKET_HEADER_FMT,
                                          blob[offset:offset + 16])
        parsed.append(blob[offset + 16:offset + 16 + incl_len])
        offset += 16 + incl_len
    check('round trip', parsed, frames)


#  An IEEE 802.15.4 data frame: FCF 0x8841 (data, PAN ID compression, short
#  addresses), sequence 0x3a, PAN 0xabcd, dst 0x0002, src 0x0001, then a payload.
SAMPLE_FRAME = bytes.fromhex('41883acdab02000100') + b'UWBTEST'


def run_tshark(pcap_path, fields):
    argv = ['tshark', '-r', pcap_path, '-T', 'fields']
    for field in fields:
        argv += ['-e', field]
    completed = subprocess.run(argv, capture_output=True, text=True)
    if completed.returncode != 0:
        return None, completed.stderr.strip()
    return completed.stdout.strip().split('\n'), None


def test_tshark_dissects_output():
    '''
        The point of writing pcap is that Wireshark reads it, so ask tshark.
    '''
    print('tshark dissects the generated pcap')
    if shutil.which('tshark') is None:
        print('  SKIP  tshark is not installed')
        return

    with tempfile.TemporaryDirectory() as workdir:
        nofcs_path = os.path.join(workdir, 'nofcs.pcap')
        with open(nofcs_path, 'wb') as pcap_file:
            pcap_file.write(Pcap.get_global_header())
            for index in range(3):
                pcap_file.write(Pcap.create_packet(SAMPLE_FRAME,
                                                   1700000000 + index * 0.01))

        rows, error = run_tshark(nofcs_path, ['frame.number', 'wpan.frame_type',
                                              'wpan.src16', 'wpan.dst16'])
        if error:
            check('tshark reads DLT 230', error, '')
            return
        check('DLT 230 frame count', len(rows), 3)
        check('DLT 230 frame type is data', int(rows[0].split('\t')[1], 16), 1)
        check('DLT 230 src address', rows[0].split('\t')[2], '0x0001')
        check('DLT 230 dst address', rows[0].split('\t')[3], '0x0002')

        tap_path = os.path.join(workdir, 'tap.pcap')
        with open(tap_path, 'wb') as pcap_file:
            pcap_file.write(Pcap.get_global_header(Pcap.DLT_IEEE802_15_4_TAP))
            pcap_file.write(Pcap.create_tap_packet(SAMPLE_FRAME, 1700000000.0,
                                                   channel=9, rssi=-82.25))

        rows, error = run_tshark(tap_path, ['wpan-tap.rss', 'wpan-tap.ch_num',
                                            'wpan-tap.fcs_type', 'wpan.src16'])
        if error:
            check('tshark reads DLT 283', error, '')
            return
        # tshark formats floats using the active locale, so compare numerically
        rss, channel, fcs_type, src16 = rows[0].split('\t')
        check('TAP RSS', float(rss.replace(',', '.')), -82.25, 1e-4)
        check('TAP channel', channel, '9')
        check('TAP FCS type is none', fcs_type, '0')
        check('TAP payload still dissects', src16, '0x0001')


def main():
    for test in (test_fast_rx_fields, test_fast_rx_error_frame,
                 test_timestamp_wrap_constant, test_pcap_global_header,
                 test_pcap_packet, test_pcap_tap_packet, test_pcap_file_is_readable,
                 test_tshark_dissects_output):
        test()

    print()
    if FAILURES:
        print(f'{len(FAILURES)} check(s) failed: {", ".join(FAILURES)}')
        return 1
    print('all checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
