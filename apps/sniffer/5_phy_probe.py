#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

@file: PHY parameter probe, to find an unknown UWB transmitter

@brief: the dongle is a single-PHY listener: it hears only the one channel /
        preamble code / SFD combination it is configured for. Capturing an unknown
        transmitter therefore means finding its parameters first, and fast RX mode is
        a poor search tool because it cannot tell you how close you are.

        This probe uses the regular RX mode instead, which reports per attempt how
        far the reception got:

            RX_PRMBL_TIMEOUT      no preamble detected, nothing here
            RX_SFD_TIMEOUT        preamble found, SFD never arrived
            RX_*_DECODE_FAILURE   past the SFD, PHR decode failed
            RX_SIGNAL_LOST        lost mid reception
            (a frame)             full decode

        Read that gradient, not just presence or absence.

        IMPORTANT: preamble detection is NOT evidence of the right channel. A strong
        transmitter using the same preamble code on another channel triggers preamble
        detection off channel, because UWB pulses are wideband. Only a full decode
        identifies the channel. Vary the channel with the code held fixed and compare.
        See doc/uwb-capture-research.md section 8.4.

        Examples:
            # sweep every channel and preamble code, both SFDs (slow, thorough)
            ./5_phy_probe.py

            # concentrate on one code across all channels, with a negative control
            ./5_phy_probe.py --preambles 10 --controls

            # sweep the undocumented radio presets on a known channel/code
            ./5_phy_probe.py --channels 5 --preambles 10 --radios 0x00,0x02,0x04,0x06

"""

import argparse
import os
import signal
import struct
import sys
from collections import Counter

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _path in ('drivers', 'middleware/UCI', 'middleware/Sniffer'):
    sys.path.insert(0, os.path.join(_REPO_ROOT, _path))

import console_helper
from console_helper import log_e
from nxp_ft4222h import EnumFtdiSpiMode
from forthink_uwb_dongle import forthink_uwb_dongle, scan_uwb_dongle_devices

from uci_defs import EnumUciStatus
from SnifferDevice import SnifferDevice
from SnifferRegionParams import (EnumSnifferPayloadCipherMode,
                                 EnumSnifferToaAlgorithmMode,
                                 EnumSnifferXTALTempCompMode)
from uci_sniffer_rx_rsp import get_trx_bitmap_str

ALL_CHANNELS = (5, 6, 8, 9)
ALL_PREAMBLES = tuple(range(9, 25))

#  radio presets: SnifferDevice only ever uses sfd_id + 4, i.e. 0x04 and 0x06. Only
#  even presets are valid RX configurations, the others accept the config and then
#  never receive. See doc/uwb-capture-research.md section 3.5.
SFD_TO_RADIO = {0: 0x04, 2: 0x06}


def cfg_rx_mode(app, radio, preamble_id, timeout_us):
    '''
        Same as SnifferDevice.sniffer_cfg_rx_mode, but with a settable RX timeout and
        a raw radio preset. The library hardcodes timeout = 0xFFFFFF (~16.7 s), which
        is far too long to sweep with.
    '''
    cfg = []
    cfg += struct.pack('<BBBBHIBBB',
                       radio,
                       preamble_id - 8,
                       0,
                       EnumSnifferToaAlgorithmMode.SNIFFER_TOA_ALGORITHM_ENABLE.value,
                       0,
                       timeout_us,
                       1,
                       EnumSnifferPayloadCipherMode.SNIFFER_PAYLOAD_CIPHER_DISABLE.value,
                       EnumSnifferXTALTempCompMode.SNIFFER_XTAL_TEMP_COMP_ENABLE.value)
    app.uci_sniffer_cfg_rx_mode(cfg)
    return app.wait_response(timeout_ms=200)


def probe_one(app, channel, preamble, radio, attempts, timeout_us, show_frames):
    '''
        Run `attempts` receptions on one combination.

        Returns (Counter of outcomes, list of captured frames).
    '''
    outcomes = Counter()
    frames = []

    app.sniffer_cfg_ranging_app(channel, 14)
    if cfg_rx_mode(app, radio, preamble, timeout_us).status \
            is not EnumUciStatus.UCI_STATUS_OK:
        outcomes['cfg-rejected'] += attempts
        return outcomes, frames

    for _ in range(attempts):
        rx_result = app.sniffer_start_rx_mode().uci_result
        if rx_result is None or getattr(rx_result, 'rx_status', None) is None:
            outcomes['no-response'] += 1
            continue
        if rx_result.payload:
            frames.append(bytes(rx_result.payload))
            outcomes['FRAME'] += 1
            if show_frames:
                print(f'  *** FRAME len={rx_result.payload_len} '
                      f'rssi={rx_result.max_overall_rssi:.1f} dBm '
                      f'{bytes(rx_result.payload).hex()}', flush=True)
        else:
            # rx_status 0 with no payload means the RX never ran, most likely an
            # invalid radio preset that CFG_RX_MODE accepted anyway
            outcomes[get_trx_bitmap_str(rx_result.rx_status)
                     or 'status0-no-payload'] += 1
    return outcomes, frames


def parse_int_list(text, base=10):
    return tuple(int(item, base) if base != 0 else int(item, 0)
                 for item in text.split(','))


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description='Probe channel / preamble / SFD combinations to locate an '
                    'unknown UWB transmitter, reporting how far each reception got.')
    parser.add_argument('--channels', default=None,
                        help='comma separated channels (default: 5,6,8,9)')
    parser.add_argument('--preambles', default=None,
                        help='comma separated preamble codes (default: 9..24)')
    parser.add_argument('--sfds', default='0,2',
                        help='comma separated SFD IDs (default: 0,2)')
    parser.add_argument('--radios', default=None,
                        help='raw radio presets to try instead of deriving them from '
                             '--sfds, e.g. 0x00,0x02,0x04,0x06')
    parser.add_argument('-a', '--attempts', type=int, default=4,
                        help='receptions per combination (default: 4)')
    parser.add_argument('--rx-window', type=int, default=700, metavar='MS',
                        help='RX window per attempt (default: 700 ms)')
    parser.add_argument('--controls', action='store_true',
                        help='add negative controls: the same channels with the '
                             'first preamble code shifted by one')
    parser.add_argument('--quiet-frames', action='store_true',
                        help='count frames without printing their bytes')
    return parser.parse_args(argv)


def build_cases(args):
    '''
        Expand the requested sweep into a list of (channel, preamble, radio, label).
    '''
    channels = parse_int_list(args.channels) if args.channels else ALL_CHANNELS
    preambles = parse_int_list(args.preambles) if args.preambles else ALL_PREAMBLES
    cases = []

    if args.radios:
        radios = [(f'radio 0x{radio:02X}', radio)
                  for radio in parse_int_list(args.radios, base=0)]
    else:
        radios = []
        for sfd in parse_int_list(args.sfds):
            if sfd not in SFD_TO_RADIO:
                raise SystemExit(f'SFD {sfd} is not supported, use 0 or 2')
            radios.append((f'sfd{sfd}', SFD_TO_RADIO[sfd]))

    for channel in channels:
        for preamble in preambles:
            for label, radio in radios:
                cases.append((channel, preamble, radio,
                              f'ch{channel} p{preamble} {label}'))

    if args.controls:
        # a different preamble code on the same channels, to prove that any
        # detection is code specific rather than noise triggering the correlator
        control_preamble = 11 if preambles[0] != 11 else 12
        for channel in channels:
            for label, radio in radios:
                cases.append((channel, control_preamble, radio,
                              f'ch{channel} p{control_preamble} {label} [control]'))
    return cases


def main(argv=None):
    args = parse_args(argv)
    console_helper.set_log_enabled(False)

    cases = build_cases(args)
    timeout_us = args.rx_window * 1000

    ft4222_list = scan_uwb_dongle_devices()
    if len(ft4222_list) == 0:
        console_helper.set_log_enabled(True)
        log_e('No UWB dongle devices found')
        return 1

    dongle = forthink_uwb_dongle(ft4222_list[0])
    dongle.ft4222_device.open(spi_frequency_hz=1e07,
                              mode=EnumFtdiSpiMode.FTDI_SPI_MODE_SINGLE)
    app = SnifferDevice(dongle.ft4222_device)
    app.device.hard_reset()
    app.wait_response(timeout_ms=200)

    stop = False

    def request_stop(signum, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    estimate = len(cases) * args.attempts * args.rx_window / 1000
    print(f'{len(cases)} combinations, {args.attempts} attempts of '
          f'{args.rx_window} ms each, up to ~{estimate:.0f} s\n')

    decoded = []
    try:
        for channel, preamble, radio, label in cases:
            if stop:
                break
            outcomes, frames = probe_one(app, channel, preamble, radio,
                                         args.attempts, timeout_us,
                                         not args.quiet_frames)
            if frames:
                decoded.append((label, len(frames)))
            summary = ', '.join(f'{name}={count}'
                                for name, count in outcomes.most_common())
            print(f'{label:<28} {summary}', flush=True)
    finally:
        app.device.hard_reset()
        dongle.ft4222_device.close()

    print()
    if decoded:
        print('full decodes (these identify the real channel):')
        for label, count in decoded:
            print(f'  {label}: {count}/{args.attempts}')
    else:
        print('no full decodes. Partial statuses such as RX_SFD_TIMEOUT do NOT '
              'identify a channel, they can be off channel leakage from a '
              'transmitter using the same preamble code.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
