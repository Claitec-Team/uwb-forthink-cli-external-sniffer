#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decode a FiRa ranging session into one line per UWB message.

For every frame the sniffer hears this prints the message type (CONTROL, POLL,
RESPONSE, FINAL, REPORT, RESULT), which device sent it, and the interesting
fields, on a single line.

How much can be shown depends on the frame:

  * Message *type* comes from the slot the frame occupies in the ranging round,
    so it is known for every frame, including the STS-only SP3 ranging frames
    (poll / response / final) that carry no payload at all.
  * The clear-text header fields -- session id, the per-slot STS index, and the
    destination address -- are read directly; in Static STS mode the vendor
    header IE is not encrypted.
  * The encrypted payload of the SP0 data frames (control, measurement report,
    result report) is decrypted only when the session parameters are supplied so
    the Static STS keys can be recomputed (see FiraDecoder for why this needs no
    secret). Decryption also needs the short MAC address of the sending device,
    which goes into the CCM* nonce. Those addresses are learned from the clear
    destination field of the SP0 frames: a CONTROL or REPORT is sent to the
    controlee, a RESULT to the controller. --controller-src / --controlee-src
    override them. Until an address has been seen the frame shows "enc". When
    the tag does not verify the line still shows the type and header, marked
    "enc".

The slot-to-message mapping assumes a deferred DS-TWR round
(control, poll, response, final, report, result in slots 0..5), which is what
fira_360_aoa / run_fira_twr produce by default.
"""

import argparse
import os
import sys
import time

#  Make the script runnable directly, without the PYTHONPATH from .env being set.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _path in ('drivers', 'middleware/UCI', 'middleware/Sniffer'):
    sys.path.insert(0, os.path.join(_REPO_ROOT, _path))

from collections import Counter

from nxp_ft4222h import EnumFtdiSpiMode
from console_helper import log_i, log_e
from forthink_uwb_dongle import (forthink_uwb_dongle, print_forthink_logo,
                                 scan_uwb_dongle_devices)
from uci_defs import EnumUciMessageType, EnumUciStatus
from SnifferDevice import SnifferDevice, SnifferParam
import FiraDecoder as fd

READ_TIMEOUT_MS = 3000

# Deferred DS-TWR round layout: slot index -> (short type name, is it an SP0 data
# frame whose payload can be decrypted, is it sent by the controller).
SLOT_LAYOUT = {
    0: ('CONTROL', True, True),
    1: ('POLL', False, True),
    2: ('RESPONSE', False, False),
    3: ('FINAL', False, True),
    4: ('REPORT', True, True),
    5: ('RESULT', True, False),
}


def _fmt_fields(msg):
    if msg is None or not msg.fields:
        return ''
    return '  ' + ' '.join(f'{k}={v}' for k, v in msg.fields.items())


BROADCAST_ADDR = 0xFFFF


def _learn_address(learned, role, addr):
    """
    Record the short MAC address seen for a role ('controller' or 'controlee').
    Returns True the first time an address is seen for that role.
    """
    if addr is None or addr == BROADCAST_ADDR:
        return False
    seen = learned.setdefault(role, set())
    new = addr not in seen
    seen.add(addr)
    return new


def _known_address(learned, role):
    """The address for a role, or None if none was seen or several conflict."""
    seen = learned.get(role, set())
    return next(iter(seen)) if len(seen) == 1 else None


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    # PHY, must match the session on air
    parser.add_argument('--channel', type=int, default=9, choices=(5, 6, 8, 9))
    parser.add_argument('--preamble', type=int, default=10, choices=range(9, 25),
                        metavar='{9..24}')
    parser.add_argument('--sfd', type=int, default=2, choices=(0, 2))
    parser.add_argument('-c', '--count', type=int, default=0, metavar='N',
                        help='stop after N notifications (default: until Ctrl+C)')
    # session parameters, needed only to decrypt payloads
    parser.add_argument('--decrypt', action='store_true',
                        help='recompute the Static STS keys and decrypt SP0 payloads')
    parser.add_argument('--session-id', type=lambda s: int(s, 0), default=42)
    parser.add_argument('--multi-node', type=int, default=1,
                        help='MULTI_NODE_MODE (0 one-to-one, 1 one-to-many)')
    parser.add_argument('--round-usage', type=int, default=2,
                        help='RANGING_ROUND_USAGE (2 = DS-TWR deferred)')
    parser.add_argument('--slot-rstu', type=int, default=2400,
                        help='SLOT_DURATION in RSTU')
    parser.add_argument('--rframe', type=int, default=3,
                        help='RFRAME_CONFIG of the session (3 = SP3)')
    parser.add_argument('--controller-src', type=lambda s: int(s, 0), default=None,
                        help="override the short MAC of the controller, e.g. 0x00a1 for "
                             "--mac '00:a1' (default: learned from the frames)")
    parser.add_argument('--controlee-src', type=lambda s: int(s, 0), default=None,
                        help="override the short MAC of the controlee, e.g. 0x0003 for "
                             "--mac '00:03' (default: learned from the frames)")
    parser.add_argument('--counter-mode', choices=('phy', 'per-round'), default='per-round',
                        help='cryptoStsIndex: the slot index, reset every round (static STS, '
                             'default), or the running phyStsIndex')
    args = parser.parse_args(argv)

    keys = None
    if args.decrypt:
        params = fd.FiraSessionParams(
            ranging_round_usage=args.round_usage, multi_node_mode=args.multi_node,
            channel=args.channel, slot_duration_rstu=args.slot_rstu,
            rframe_config=args.rframe, preamble_code_index=args.preamble,
            sfd_id=args.sfd, session_id=args.session_id)
        try:
            keys = fd.StaticStsKeys(params)
            log_i(f"Static STS keys ready, phyStsIndexInit=0x{keys.phy_sts_index_init:08x}")
        except RuntimeError as exc:
            sys.exit(str(exc))

    print_forthink_logo()
    log_i("Start of sniffer decoder script...")

    dongle_list = scan_uwb_dongle_devices()
    if not dongle_list:
        sys.exit("No UWB dongle devices found. Aborting program...")
    dongle = forthink_uwb_dongle(dongle_list[0])
    dongle.ft4222_device.open(spi_frequency_hz=1e07,
                              mode=EnumFtdiSpiMode.FTDI_SPI_MODE_SINGLE)
    sniffer_app = SnifferDevice(dongle.ft4222_device)
    sniffer_app.device.hard_reset()
    result = sniffer_app.wait_response(timeout_ms=200)
    if result.status is not EnumUciStatus.UCI_STATUS_REBOOT:
        log_e(": " + str(result.status))

    sniffer_param = SnifferParam(channel=args.channel)
    sniffer_param.set_sfd_id(args.sfd)
    sniffer_param.set_preamble_id(args.preamble)
    sniffer_app.sniffer_cfg_ranging_app(sniffer_param.channel_id, sniffer_param.tx_power)
    sniffer_app.sniffer_cfg_rx_mode(sniffer_param.preamble_id, sniffer_param.sfd_id)
    result = sniffer_app.sniffer_start_fast_rx_mode()
    if result.status is not EnumUciStatus.UCI_STATUS_OK:
        sys.exit(f"Could not start fast RX mode: {result.status}")
    log_i(f"Listening on channel {sniffer_param.channel_id}, "
          f"preamble {sniffer_param.preamble_id}, sfd {sniffer_param.sfd_id}")

    slot_us = (args.slot_rstu * 416) / 499.2
    types = Counter()
    notifications = 0
    round_no = 0
    round_base_phy = None     # phyStsIndex of the round's slot 0
    round_base_ts = None
    last_ts = None
    learned = {}              # role -> set of short MAC addresses seen in clear headers

    try:
        while not args.count or notifications < args.count:
            result = sniffer_app.sniffer_fast_rx_mode_run(READ_TIMEOUT_MS)
            if result.message_type == EnumUciMessageType.UCI_MT_UNDEF:
                continue
            rx = result.uci_result
            if getattr(rx, 'rx_status', None) is None:
                continue
            notifications += 1
            ts = rx.timestamp

            # A gap much larger than a slot marks the start of a new round.
            new_round = (last_ts is None or ts is None or ts < last_ts
                         or (ts - last_ts) > slot_us * 8)
            last_ts = ts

            # The sniffer payload ends with the 802.15.4 FCS (CRC-16, MAC_FCS_TYPE 0),
            # which is not part of the CCM* ciphertext and tag.
            frame = rx.payload[:-2] if rx.payload and len(rx.payload) > 2 else rx.payload
            hdr = fd.parse_mac_header(frame) if frame else None

            if new_round:
                round_no += 1
                round_base_phy = hdr.phy_sts_index if hdr else None
                round_base_ts = ts

            # Slot within the round: exact from the clear STS index for SP0 frames,
            # else estimated from the device timestamp.
            slot = None
            if hdr and hdr.phy_sts_index is not None and round_base_phy is not None:
                slot = hdr.phy_sts_index - round_base_phy
            elif ts is not None and round_base_ts is not None and slot_us:
                slot = int(round((ts - round_base_ts) / slot_us))
            if slot is None:
                slot = 0

            name, is_sp0, from_controller = SLOT_LAYOUT.get(slot, (f'slot{slot}', False, True))
            types[name] += 1

            rssi = '' if rx.overall_rssi is None else f'{rx.overall_rssi:6.1f}dBm '
            sender = 'ctrl' if from_controller else 'clee'
            extra = ''
            if not is_sp0:
                extra = 'STS-only'
            elif keys is not None and hdr is not None:
                # The destination of a controller frame is the controlee, and the
                # destination of a controlee frame is the controller.
                peer = 'controlee' if from_controller else 'controller'
                if _learn_address(learned, peer, hdr.dest_addr):
                    log_i(f"learned {peer} short MAC 0x{hdr.dest_addr:04x} "
                          f"from {name} frame #{notifications}")
                role = 'controller' if from_controller else 'controlee'
                override = args.controller_src if from_controller else args.controlee_src
                src = override if override is not None else _known_address(learned, role)
                if args.counter_mode == 'phy':
                    crypto_index, key_index = hdr.phy_sts_index, round_base_phy
                else:
                    crypto_index, key_index = slot, 0
                plaintext = None
                if src is not None and crypto_index is not None and key_index is not None:
                    plaintext = fd.decrypt_payload(frame, hdr.mhr_len, keys,
                                                   src, crypto_index, key_index)
                if plaintext is not None:
                    extra = _fmt_fields(fd.parse_payload(plaintext)).strip()
                elif src is None:
                    extra = 'enc (' + ('sender address not seen yet' if
                                       len(learned.get(role, ())) == 0 else
                                       'several ' + role + ' addresses seen') + ')'
                else:
                    extra = 'enc'

            sess = f'sess=0x{hdr.session_id:x} ' if hdr and hdr.session_id is not None else ''
            sts = f'sts=0x{hdr.phy_sts_index:08x} ' if hdr and hdr.phy_sts_index is not None else ''
            print(f"#{notifications:<4d} r{round_no:<4d} slot{slot:<2d} {name:<8s} "
                  f"{sender} {rssi}len={rx.payload_len or 0:<3d} {sess}{sts}{extra}",
                  flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer_app.sniffer_stop_fast_rx_mode()
        dongle.ft4222_device.close()

    log_i("Types: " + ', '.join(f'{n}={c}' for n, c in types.most_common()))
    log_i("End of sniffer decoder script...")


if __name__ == '__main__':
    main()
