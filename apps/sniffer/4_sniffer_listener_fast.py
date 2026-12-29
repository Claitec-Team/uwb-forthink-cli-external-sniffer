# -*- coding: utf-8 -*-
"""

@file: sniffer listener in fast rx mode demo script

@copyright  Copyright (c) 2019 - 2024, chengdu forthink tech. Co., Ltd.
                       All rights reserved
"""

import sys
from nxp_ft4222h import *
from console_helper import *
from forthink_uwb_dongle import *

from uci_port import *
from uci_defs import *
from uci_layer import *
from SnifferDevice import *
from SnifferRegionParams import *

def main():
    print_forthink_logo()
    log_i("**************************************************************")
    log_i("Start of sniffer listener fast demo script...")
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

    # python-uwbzero uwbmac_fira_ranging app parameter
    sniffer_param = SnifferParam(channel=9)
    sniffer_param.set_sfd_id(2)
    sniffer_param.set_preamble_id(10)
    
    # python-uwbzero 2_uwbmac_ccc_ranging_initiator app parameter
    # sniffer_param = SnifferParam(channel=9)
    # sniffer_param.set_sfd_id(0)
    # sniffer_param.set_preamble_id(9)

    # start sniffer listener in fast rx mode, one line per frame
    # SP3 frames of a ranging round have no payload, they show up as RX_SECDED_DECODE_FAILURE
    # or RX_RS_DECODE_FAILURE
    last_timestamp = None
    try:
        for result in sniffer_app.sniffer_fast_rx_listen(sniffer_param):
            if result is None:
                last_timestamp = None   # the device was reset, its timestamp started over
                continue
            rx = result.uci_result
            if rx.timestamp is None:
                log_e(str(rx))
                continue
            gap = 0 if last_timestamp is None else (rx.timestamp - last_timestamp) / 1000
            last_timestamp = rx.timestamp
            payload = rx.payload.hex(' ') if rx.payload else ''
            log_i(f"+{gap:8.3f} ms  {rx.overall_rssi:7.2f} dBm  {get_trx_bitmap_str(rx.rx_status)}  "
                  f"len={rx.payload_len}  {payload}")
    except KeyboardInterrupt:
        sniffer_app.device.hard_reset()     # stop receiving

    log_i("**************************************************************")
    log_i("End of sniffer listener fast demo script...")
    log_i("**************************************************************")

if __name__ == '__main__':
    main()
