#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sniffer listener in fast RX mode, for looking at ranging traffic.

Like 1_sniffer_listener.py, but the device receives on its own instead of being
re-armed by one command per frame, and every notification is printed with the
time since the previous one, so frames that fail to decode can be correlated
with the frames around them.

A failed frame (RX_RS_DECODE_FAILURE, RX_SECDED_DECODE_FAILURE, ...) is a PHY level
failure: the radio found a preamble and SFD but could not decode the PHR or the
payload. It has nothing to do with decryption. A frame that does decode is
reported with its IEEE 802.15.4 header fields; its payload stays encrypted when
the security bit is set, because the session key is not known to the sniffer.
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
from uci_sniffer_rx_rsp import get_trx_bitmap_str
from SnifferDevice import SnifferDevice, SnifferParam

FRAME_TYPES = {0: 'beacon', 1: 'data', 2: 'ack', 3: 'mac-cmd',
               5: 'multipurpose', 6: 'fragment', 7: 'extended'}
ADDR_MODES = {0: 'none', 1: 'reserved', 2: 'short', 3: 'extended'}

#  How long one read waits for a notification, a timeout is normal on quiet air
READ_TIMEOUT_MS = 3000


def describe_mac_header(payload):
    '''
        One line with the IEEE 802.15.4 frame control field decoded.
    '''
    if payload is None or len(payload) < 2:
        return 'no mac header'
    fcf = payload[0] | (payload[1] << 8)
    frame_type = fcf & 0x07
    security = bool(fcf & 0x08)
    seq_suppressed = bool(fcf & 0x100)
    ie_present = bool(fcf & 0x200)
    dest_mode = (fcf >> 10) & 0x03
    version = (fcf >> 12) & 0x03
    src_mode = (fcf >> 14) & 0x03
    return (f'fcf=0x{fcf:04x} {FRAME_TYPES.get(frame_type, "reserved")} '
            f'v{version} sec={"yes" if security else "no"} '
            f'ie={"yes" if ie_present else "no"} '
            f'seq={"suppressed" if seq_suppressed else f"0x{payload[2]:02x}"} '
            f'dst={ADDR_MODES[dest_mode]} src={ADDR_MODES[src_mode]}')


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Fast RX mode listener that reports decode failures and the '
                    'time between notifications.')
    # defaults match the python-uwbzero uwbmac_fira_ranging app
    parser.add_argument('--channel', type=int, default=9, choices=(5, 6, 8, 9))
    parser.add_argument('--preamble', type=int, default=10, choices=range(9, 25),
                        metavar='{9..24}')
    parser.add_argument('--sfd', type=int, default=2, choices=(0, 2))
    parser.add_argument('-c', '--count', type=int, default=0, metavar='N',
                        help='stop after N notifications (default: until Ctrl+C)')
    args = parser.parse_args(argv)

    print_forthink_logo()
    log_i("**************************************************************")
    log_i("Start of sniffer fast listener demo script...")
    log_i("**************************************************************")

    dongle_list = scan_uwb_dongle_devices()
    if len(dongle_list) == 0:
        sys.exit("No UWB dongle devices found. Aborting program...")

    # get the first device in the list
    dongle = forthink_uwb_dongle(dongle_list[0])
    dongle.ft4222_device.open(spi_frequency_hz=1e07,
                              mode=EnumFtdiSpiMode.FTDI_SPI_MODE_SINGLE)

    # register and initialize sniffer Device (include UCI layer)
    sniffer_app = SnifferDevice(dongle.ft4222_device)

    # hard reset UWB Device, activate the device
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

    outcomes = Counter()
    last_host = None
    last_device = None
    notifications = 0
    try:
        while not args.count or notifications < args.count:
            result = sniffer_app.sniffer_fast_rx_mode_run(READ_TIMEOUT_MS)
            if result.message_type == EnumUciMessageType.UCI_MT_UNDEF:
                continue    # nothing arrived within the read timeout

            rx = result.uci_result
            rx_status = getattr(rx, 'rx_status', None)
            if rx_status is None:
                continue    # not a frame notification

            now = time.monotonic()
            host_gap = '          -' if last_host is None else f'{(now - last_host) * 1e3:10.3f}'
            last_host = now
            notifications += 1

            status_str = get_trx_bitmap_str(rx_status)
            outcomes[status_str] += 1

            # A failed frame still carries the device timestamp and the RSSI of
            # the part that was received, only the payload is missing.
            if rx.timestamp is None:
                device_gap = '          -'
            elif last_device is None or rx.timestamp < last_device:
                device_gap = '          -'    # first frame, or the counter wrapped
            else:
                device_gap = f'{(rx.timestamp - last_device) / 1e3:10.3f}'
            if rx.timestamp is not None:
                last_device = rx.timestamp

            rssi = '' if rx.overall_rssi is None else f'rssi={rx.overall_rssi:7.2f} dBm  '
            detail = ('no payload' if rx.payload is None
                      else f'len={rx.payload_len:3d}  {describe_mac_header(rx.payload)}')
            print(f"#{notifications:<5d} +{host_gap} ms (host)  "
                  f"+{device_gap} ms (device)  {status_str:<26s}  {rssi}{detail}",
                  flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer_app.sniffer_stop_fast_rx_mode()
        dongle.ft4222_device.close()

    log_i("**************************************************************")
    log_i("Summary: " + ', '.join(f'{name}={count}' for name, count in outcomes.most_common()))
    log_i("End of sniffer fast listener demo script...")
    log_i("**************************************************************")


if __name__ == '__main__':
    main()
