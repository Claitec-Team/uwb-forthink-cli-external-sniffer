#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

@file: standalone UWB capture script, no Wireshark / extcap plugin required

@brief: puts the Forthink UWB dongle into fast RX mode and streams every received
        IEEE 802.15.4a/z frame either as readable text or as a libpcap stream.

        Examples:
            # readable text, channel 9 / preamble 9 / SFD 0
            ./4_uwb_capture.py

            # write a pcap file, open it later with wireshark
            ./4_uwb_capture.py --channel 5 --preamble 10 --sfd 2 -w capture.pcap

            # live dissection without installing the extcap plugin
            ./4_uwb_capture.py -w - --quiet | wireshark -k -i -

            # same, with per frame RSSI and channel as dissected fields
            ./4_uwb_capture.py -w - --tap --quiet | tshark -r -

"""

import argparse
import os
import signal
import sys
import time

#  Make the script runnable directly, without the PYTHONPATH from .env being set.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _path in ('drivers', 'middleware/UCI', 'middleware/Sniffer'):
    sys.path.insert(0, os.path.join(_REPO_ROOT, _path))

import console_helper
from console_helper import log_e, log_i
from nxp_ft4222h import EnumFtdiSpiMode
from forthink_uwb_dongle import forthink_uwb_dongle, scan_uwb_dongle_devices

from uci_defs import EnumUciMessageType, EnumUciStatus
from SnifferDevice import SnifferDevice, SnifferParam
from uci_sniffer_rx_rsp import (FAST_RX_TIMESTAMP_WRAP_SEC, FAST_RX_TIMESTAMP_WRAP_US,
                                get_trx_bitmap_str)
import Pcap

#  A frame notification carries a device timestamp that wraps roughly every 34 s.
#  If the reconstructed capture time falls further than this behind the wall clock
#  we assume a wrap was missed while no frames were received, and catch up.
WRAP_CATCHUP_THRESHOLD_SEC = 17

#  How long a single read waits for the next frame notification. In fast RX mode the
#  device stays completely silent until a frame arrives, so a timeout is normal.
READ_TIMEOUT_MS = 3000

#  Consecutive read timeouts tolerated before the dongle is considered stuck and is
#  reset. The vendor plugin resyncs after 5 timeouts, which for a passive sniffer
#  means resetting every 15 s of quiet air and losing the timestamp anchor with it,
#  so default to a minute of silence instead. 0 disables resyncing entirely.
DEFAULT_RESYNC_TIMEOUTS = 20


class CaptureStats:
    def __init__(self):
        self.frames = 0
        self.errors = 0
        self.resyncs = 0


def open_sniffer(uid=None):
    '''
        Open the sniffer dongle and return (SnifferDevice, uid).

        Args:
            uid (str): UID of the dongle to use, or None for the first one found.
    '''
    ft4222_list = scan_uwb_dongle_devices()
    if len(ft4222_list) == 0:
        raise RuntimeError('No UWB dongle devices found')

    for ft4222_device in ft4222_list:
        dongle = forthink_uwb_dongle(ft4222_device)
        dongle.ft4222_device.open(spi_frequency_hz=1e07,
                                  mode=EnumFtdiSpiMode.FTDI_SPI_MODE_SINGLE)
        sniffer_app = SnifferDevice(dongle.ft4222_device)

        # hard reset the UWB device to activate it, it answers with a reboot status
        sniffer_app.device.hard_reset()
        result = sniffer_app.wait_response(timeout_ms=200)
        if result.status is not EnumUciStatus.UCI_STATUS_REBOOT:
            dongle.ft4222_device.close()
            continue

        device_uid = sniffer_app.sniffer_get_uid().uci_result
        if uid is None or device_uid == uid:
            return sniffer_app, device_uid
        dongle.ft4222_device.close()

    if uid is None:
        raise RuntimeError('No UWB dongle answered the reset, is it seated properly?')
    raise RuntimeError(f'Designated sniffer not found: {uid}')


def list_devices():
    '''
        Print the UID of every attached dongle.
    '''
    ft4222_list = scan_uwb_dongle_devices()
    if len(ft4222_list) == 0:
        log_e('No UWB dongle devices found')
        return 1

    for index, ft4222_device in enumerate(ft4222_list):
        dongle = forthink_uwb_dongle(ft4222_device)
        dongle.ft4222_device.open(spi_frequency_hz=1e07,
                                  mode=EnumFtdiSpiMode.FTDI_SPI_MODE_SINGLE)
        sniffer_app = SnifferDevice(dongle.ft4222_device)
        sniffer_app.device.hard_reset()
        result = sniffer_app.wait_response(timeout_ms=200)
        if result.status is EnumUciStatus.UCI_STATUS_REBOOT:
            uid = sniffer_app.sniffer_get_uid().uci_result
            print(f'{index}: UID {uid}')
        else:
            print(f'{index}: no response to reset ({result.status.name})')
        dongle.ft4222_device.close()
    return 0


class TimestampTracker:
    '''
        Rebuilds absolute capture times from the device's free running counter.

        The counter is relative and wraps, so the first frame is anchored to the
        host clock and every later frame advances that anchor by the counter delta.
    '''

    def __init__(self):
        self.last_time = None
        self.last_timestamp = None

    def reset(self):
        self.last_time = None
        self.last_timestamp = None

    def absolute_time(self, timestamp):
        if self.last_time is None:
            time_now = time.time()
        else:
            time_diff = timestamp - self.last_timestamp
            if timestamp < self.last_timestamp:
                # the device counter wrapped since the previous frame
                time_diff += FAST_RX_TIMESTAMP_WRAP_US
            time_now = self.last_time + time_diff / 1000000
            # a quiet period longer than one wrap leaves us behind, catch up
            while time.time() - time_now > WRAP_CATCHUP_THRESHOLD_SEC:
                time_now += FAST_RX_TIMESTAMP_WRAP_SEC
        self.last_time = time_now
        self.last_timestamp = timestamp
        return time_now


def format_frame_line(rx_result, capture_time, start_time, param):
    '''
        Build one readable line describing a captured frame.
    '''
    payload_hex = ' '.join(f'{byte:02x}' for byte in rx_result.payload)
    return (f'[{capture_time - start_time:11.6f}] '
            f'ch{param.channel_id} p{param.preamble_id} sfd{param.sfd_id} '
            f'rssi={rx_result.overall_rssi:7.2f} dBm '
            f'len={rx_result.payload_len:3d}  {payload_hex}')


def capture(sniffer_app, param, args, stop_requested):
    '''
        Run the fast RX capture loop until stop_requested() or the frame count is hit.
    '''
    stats = CaptureStats()
    tracker = TimestampTracker()
    start_time = time.time()

    if args.write:
        pcap_stream = (sys.stdout.buffer if args.write == '-'
                       else open(args.write, 'wb'))
        link_type = (Pcap.DLT_IEEE802_15_4_TAP if args.tap
                     else Pcap.DLT_IEEE802_15_4_NOFCS)
        pcap_stream.write(Pcap.get_global_header(link_type))
        pcap_stream.flush()
    else:
        pcap_stream = None

    try:
        while not stop_requested():
            # (re)apply the PHY configuration, then let the device receive on its own
            sniffer_app.sniffer_cfg_ranging_app(param.channel_id, param.tx_power)
            sniffer_app.sniffer_cfg_rx_mode(param.preamble_id, param.sfd_id)
            result = sniffer_app.sniffer_start_fast_rx_mode()
            if result.status is not EnumUciStatus.UCI_STATUS_OK:
                log_e(f'could not start fast RX mode: {result.status.name}')
                return stats

            timeouts = 0
            while not stop_requested():
                result = sniffer_app.sniffer_fast_rx_mode_run(args.read_timeout)

                if result.message_type == EnumUciMessageType.UCI_MT_UNDEF:
                    # nothing arrived within the read timeout, which is normal on
                    # quiet air, so only give up after a long stretch of silence
                    timeouts += 1
                    if args.resync_timeouts and timeouts >= args.resync_timeouts:
                        break
                    continue
                timeouts = 0

                rx_result = result.uci_result
                payload = getattr(rx_result, 'payload', None)
                if payload is None:
                    # a frame the radio could not decode, or an unrelated message
                    if getattr(rx_result, 'rx_status', None):
                        stats.errors += 1
                        if args.verbose:
                            log_i('rx error: '
                                  + get_trx_bitmap_str(rx_result.rx_status))
                    continue

                capture_time = tracker.absolute_time(rx_result.timestamp)
                stats.frames += 1

                if pcap_stream is not None:
                    if args.tap:
                        record = Pcap.create_tap_packet(payload, capture_time,
                                                        channel=param.channel_id,
                                                        rssi=rx_result.overall_rssi)
                    else:
                        record = Pcap.create_packet(payload, capture_time)
                    pcap_stream.write(record)
                    pcap_stream.flush()

                if not args.quiet:
                    print(format_frame_line(rx_result, capture_time, start_time, param),
                          file=sys.stderr if args.write == '-' else sys.stdout,
                          flush=True)

                if args.count and stats.frames >= args.count:
                    return stats

            if stop_requested():
                break

            # the device stopped answering, reset it and start over
            stats.resyncs += 1
            if args.verbose:
                log_i('no frames and no response, resetting the dongle')
            sniffer_app.device.hard_reset()
            sniffer_app.wait_response(timeout_ms=200)
            tracker.reset()
    finally:
        if pcap_stream is not None and pcap_stream is not sys.stdout.buffer:
            pcap_stream.close()

    return stats


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description='Capture UWB frames with a Forthink UWB dongle sniffer, '
                    'as text or as a libpcap stream.')
    parser.add_argument('--channel', type=int, default=9, choices=(5, 6, 8, 9),
                        help='UWB channel to listen on (default: 9)')
    parser.add_argument('--preamble', type=int, default=9,
                        choices=range(9, 25), metavar='{9..24}',
                        help='preamble code index (default: 9)')
    parser.add_argument('--sfd', type=int, default=0, choices=(0, 2),
                        help='SFD ID (default: 0)')
    parser.add_argument('--uid', default=None,
                        help='UID of the dongle to use, see --list')
    parser.add_argument('-w', '--write', metavar='PATH', default=None,
                        help="write a pcap stream to PATH, '-' for stdout")
    parser.add_argument('--tap', action='store_true',
                        help='use the IEEE 802.15.4 TAP link type so that RSSI '
                             'and channel become dissectable fields')
    parser.add_argument('-c', '--count', type=int, default=0, metavar='N',
                        help='stop after N frames (default: run until interrupted)')
    parser.add_argument('--read-timeout', type=int, default=READ_TIMEOUT_MS,
                        metavar='MS',
                        help=f'how long one read waits for a frame '
                             f'(default: {READ_TIMEOUT_MS} ms)')
    parser.add_argument('--resync-timeouts', type=int,
                        default=DEFAULT_RESYNC_TIMEOUTS, metavar='N',
                        help='reset the dongle after N consecutive read timeouts, '
                             f'0 to never reset (default: {DEFAULT_RESYNC_TIMEOUTS})')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='do not print a line per captured frame')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='report undecodable frames and device resets')
    parser.add_argument('--list', action='store_true',
                        help='list the attached dongles and exit')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    # keep the vendor debug logging away from a pcap stream on stdout
    console_helper.set_log_stream(sys.stderr)
    console_helper.set_log_enabled(args.verbose)

    if args.list:
        console_helper.set_log_enabled(True)
        return list_devices()

    stop = False

    def request_stop(signum, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    try:
        sniffer_app, uid = open_sniffer(args.uid)
    except RuntimeError as error:
        console_helper.set_log_enabled(True)
        log_e(str(error))
        return 1

    param = SnifferParam(channel=args.channel)
    param.set_preamble_id(args.preamble)
    param.set_sfd_id(args.sfd)

    print(f'sniffing on UID {uid}: channel {param.channel_id}, '
          f'preamble {param.preamble_id}, SFD {param.sfd_id}', file=sys.stderr)

    try:
        stats = capture(sniffer_app, param, args, lambda: stop)
    finally:
        try:
            sniffer_app.sniffer_stop_fast_rx_mode()
            sniffer_app.device.hard_reset()
        except Exception as error:
            log_e(f'could not stop the dongle cleanly: {error!r}')
        sniffer_app.device.close()

    print(f'captured {stats.frames} frames '
          f'({stats.errors} undecodable, {stats.resyncs} resets)', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
