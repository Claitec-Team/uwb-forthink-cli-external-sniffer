# -*- coding: utf-8 -*-
"""

@file: sniffer device Class

@author: duanqiyi

@copyright  Copyright (c) 2019 - 2024, chengdu forthink tech. Co., Ltd.
                       All rights reserved
"""

import time

from console_helper import *

from SnifferRegionParams import *
from uci_message import *
from uci_defs import *
from uci_layer import UCILayer

FAST_RX_READ_TIMEOUT_MS = 3000

#  The dongle calibrates its receiver when it is reset, and stops hearing frames once
#  its temperature has moved away from that: 8 s after a cold start in the worst case
#  seen. Resetting it more often than that is the only cure.
RECALIBRATE_S = 5
#  Quiet air to wait for before the reset, so that it falls between two ranging rounds,
#  and how long to look for it before resetting anyway.
RECALIBRATE_GAP_MS = 20
RECALIBRATE_GAP_SEARCH_S = 1

QUIET_REPORT_S = 15

class SnifferParam():

    def __init__(self, channel):
        self.channel_id = channel
        self.sfd_id = 0
        self.preamble_id = 9
        self.tx_power = 14
        self.tx_num = 5
        self.tx_interval = 10000

    def set_channel(self, channel: int):
        '''
            channel: 5, 6, 8, 9
        '''
        if channel not in (5, 6, 8, 9):
            raise ValueError('Invalid value for channel. Must be 5, 6, 8, or 9')
        self.channel_id = channel

    def set_tx_power(self, dbm: int):
        '''
            TX power (-12 ~ 14 dBm)
        '''
        if dbm < -12 or dbm > 14:
            raise ValueError('Invalid value for TX power. Must be between -12 ~ 14 dBm')
        self.tx_power = dbm

    def set_sfd_id(self, sfd_id: int):
        '''
            sfd_id: 0, 2
        '''
        if sfd_id not in [0, 2]:
            raise ValueError('Invalid value for SFD ID. Must be 0 or 2')
        self.sfd_id = sfd_id

    def set_preamble_id(self, preamble_id: int):
        '''
            preamble_id: 9 ~ 24
        '''
        if preamble_id < 9 or preamble_id > 24:
            raise ValueError('Invalid value for preamble ID. Must be between 9 ~ 24')
        self.preamble_id = preamble_id

    def set_tx_num(self, tx_num: int):
        '''
            tx_num: 0 ~ 0xFF; if set to 0, it weill repeat indefinitely until reset device, and it will not return any response
        '''
        if tx_num < 0 or tx_num > 0xFF:
            raise ValueError('Invalid value for TX number. Must be between 0 ~ 0xFF')
        self.tx_num = tx_num

    def set_tx_interval(self, tx_interval: int):
        '''
            tx_interval: 0 ~ 0xFFFFFF us
        '''
        if tx_interval < 0 or tx_interval > 0xFFFFFF:
            raise ValueError('Invalid value for TX interval. Must be between 0 ~ 0xFFFFFF')
        self.tx_interval = tx_interval

class SnifferDevice(UCILayer):
    def __init__(self, device):
        super().__init__(device)
        self.dev = device

    def sniffer_cfg_ranging_app(self, channel_id: int, tx_power: int):
        '''
            config sniffer ranging parameters
        '''
        match channel_id:
            case 5:
                frequency = 6489600
            case 6:
                frequency = 6988800
            case 8:
                frequency = 7488000
            case 9:
                frequency = 7987200
            case default:
                log_e('Error: Invalid channel id.')
                return
        tx_ramp_up = 80     # tx ramp-up time: 80us
        rx_ramp_up = 100    # rx ramp-up time: 100us
        tx_power_value = tx_power * 4 # tx power value: 0.25dBm/step
        cfg = []
        cfg += struct.pack('<IBHHbBBBB', frequency, 
                           EnumSnifferPllMode.SNIFFER_PLL_MODE_ON.value, 
                           tx_ramp_up, rx_ramp_up, tx_power_value, 
                           EnumSnifferNBICMode.SNIFFER_NBIC_DISABLE.value,
                           EnumSnifferPayloadCipherMode.SNIFFER_PAYLOAD_CIPHER_DISABLE.value,
                           EnumSnifferTXTempCompMode.SNIFFER_TX_TEMP_COMP_DISABLE.value,
                           EnumSnifferXTALTempCompMode.SNIFFER_XTAL_TEMP_COMP_ENABLE.value)
        self.uci_sniffer_cfg_ranging_app(cfg)

        result = self.wait_response(timeout_ms=200)
        if result.status is not EnumUciStatus.UCI_STATUS_OK:
            log_e("Error: " + str(result.status))


    def sniffer_cfg_rx_mode(self, preamble_id: int, sfd_id: int):
        '''
            config sniffer rx mode
        '''
        radio = sfd_id + 4                  # Radio select depends on default radio setting, in this case, sfd 0 is radio 0x04 and sfd 2 is radio 0x06
        preamble_index = preamble_id - 8    # Preamble index depends on default preamble setting, in this case, preamble 9 is index 1 and preamble 24 is index 16
        sts_offset = 0
        rx_delay = 0                        # Execute rx immediately
        timeout = 0xFFFFFF                  # Rx timeout: 16777215us, ~ 16.7ms
        rx_cycles = 1                       # Rx cycles: 1
        cfg = []
        cfg += struct.pack('<BBBBHIBBB', radio, preamble_index, sts_offset,
                           EnumSnifferToaAlgorithmMode.SNIFFER_TOA_ALGORITHM_ENABLE.value,
                           rx_delay, timeout, rx_cycles,
                           EnumSnifferPayloadCipherMode.SNIFFER_PAYLOAD_CIPHER_DISABLE.value,
                           EnumSnifferXTALTempCompMode.SNIFFER_XTAL_TEMP_COMP_ENABLE.value)
        self.uci_sniffer_cfg_rx_mode(cfg)

        result = self.wait_response(timeout_ms=200)
        if result.status is not EnumUciStatus.UCI_STATUS_OK:
            log_e("Error: " + str(result.status))

    def sniffer_start_rx_mode(self):
        '''
            start sniffer rx mode
        '''
        self.uci_sniffer_start_rx_mode()

        result = self.wait_response(timeout_ms=17000)

        return result

    def sniffer_start_fast_rx_mode(self):
        '''
            start sniffer fast rx mode: the device keeps receiving on its own and
            pushes one notification per frame until stopped
        '''
        self.uci_sniffer_start_fast_rx_mode()

        result = self.wait_response(timeout_ms=200)

        return result

    def sniffer_fast_rx_mode_run(self, timeout_ms=3000):
        '''
            read the next frame notification pushed by the fast rx mode, an empty
            read is normal on quiet air and is not logged
        '''
        return self.wait_response(timeout_ms=timeout_ms, log_timeout=False)

    def sniffer_arm_fast_rx_mode(self, param: SnifferParam):
        '''
            hard reset the device, configure it from param and start fast rx mode,
            which takes about 32 ms
        '''
        self.device.hard_reset(low_s=0.01, boot_s=0)
        result = self.wait_response(timeout_ms=200)
        if result.status is not EnumUciStatus.UCI_STATUS_REBOOT:
            log_e("no reboot status after the reset: " + str(result.status))
        self.sniffer_cfg_ranging_app(param.channel_id, param.tx_power)
        self.sniffer_cfg_rx_mode(param.preamble_id, param.sfd_id)
        return self.sniffer_start_fast_rx_mode()

    def sniffer_fast_rx_notifications(self, param: SnifferParam,
                                      read_timeout_ms=FAST_RX_READ_TIMEOUT_MS):
        '''
            yield the notifications of a running fast rx mode, forever

            The dongle is reset every RECALIBRATE_S to renew its calibration, in a gap
            between messages if there is one. None is yielded when that happens, because
            the reset also restarts the device timestamp.
        '''
        calibrated = last_heard = time.monotonic()
        gap_search_since = None     # set while a reset is due and waiting for a gap
        quiet_since = None          # set while there is no traffic
        while True:
            if gap_search_since is None and time.monotonic() - calibrated >= RECALIBRATE_S:
                gap_search_since = time.monotonic()
            searching = gap_search_since is not None
            result = self.sniffer_fast_rx_mode_run(RECALIBRATE_GAP_MS if searching
                                                   else read_timeout_ms)
            now = time.monotonic()
            heard = result.message_type != EnumUciMessageType.UCI_MT_UNDEF
            if heard:
                if quiet_since is not None:
                    log_i(f"{time.strftime('%H:%M:%S')} traffic again after "
                          f"{now - quiet_since:.0f} s")
                    quiet_since = None
                last_heard = now
                yield result
            elif quiet_since is None and now - last_heard >= QUIET_REPORT_S:
                quiet_since = last_heard
                log_i(f"{time.strftime('%H:%M:%S')} no traffic for "
                      f"{now - quiet_since:.0f} s, still listening")

            if searching and (not heard
                              or now - gap_search_since >= RECALIBRATE_GAP_SEARCH_S):
                with log_muted():
                    status = self.sniffer_arm_fast_rx_mode(param).status
                if status is not EnumUciStatus.UCI_STATUS_OK:
                    log_e(f"could not restart fast RX mode: {status}")
                calibrated = time.monotonic()
                gap_search_since = None
                yield None

    def sniffer_stop_fast_rx_mode(self):
        '''
            stop sniffer fast rx mode, draining notifications still in flight first
        '''
        for _ in range(3):
            self.wait_response(timeout_ms=2, log_timeout=False)
        self.uci_sniffer_stop_fast_rx_mode()

        result = self.wait_response(timeout_ms=200)

        return result

    def sniffer_get_uid(self):
        '''
            get the device UWB device ID (UID)
        '''
        self.uci_sniffer_get_uid()

        result = self.wait_response(timeout_ms=200)

        return result

    def sniffer_cfg_tx_mode(self, preamble_id: int, sfd_id: int, tx_num: int, tx_interval: int):
        '''
            config sniffer tx mode
        '''
        radio = sfd_id + 4 + 0x10           # Radio select depends on default radio setting, in this case, sfd 0 is radio 0x14 and sfd 2 is radio 0x16
        preamble_index = preamble_id - 8    # Preamble index depends on default preamble setting, in this case, preamble 9 is index 1 and preamble 24 is index 16
        sts_offset = 0
        tx_delay = tx_interval              # tx delay between each frame
        timeout = 0xFFFFFF                  # Tx timeout: 16777215us
        tx_cycles = tx_num                  
        cfg = []
        cfg += struct.pack('<BBBBHIBBBBB', radio, preamble_index, sts_offset,
                           EnumSnifferToaAlgorithmMode.SNIFFER_TOA_ALGORITHM_ENABLE.value,
                           tx_delay, timeout, tx_cycles,
                           EnumSnifferTXTempCompMode.SNIFFER_TX_TEMP_COMP_DISABLE.value,
                           EnumSnifferPayloadCipherMode.SNIFFER_PAYLOAD_CIPHER_DISABLE.value,
                           EnumSnifferTXTempCompMode.SNIFFER_TX_TEMP_COMP_DISABLE.value,
                           EnumSnifferXTALTempCompMode.SNIFFER_XTAL_TEMP_COMP_ENABLE.value)
        self.uci_sniffer_cfg_tx_mode(cfg)

        result = self.wait_response(timeout_ms=200)
        if result.status is not EnumUciStatus.UCI_STATUS_OK:
            log_e("Error: " + str(result.status))

    def sniffer_start_tx_mode(self, payload):
        '''
            start sniffer tx mode
        '''
        payload_len = len(payload)
        if payload_len > 127 or payload_len < 2:
            raise ValueError("Payload length must be between 2 ~ 127 bytes")
        data = []
        data += struct.pack('<B', payload_len)
        data += payload
        self.uci_sniffer_start_tx_mode(data)

        result = self.wait_response(timeout_ms=200)
        return result
    
    def sniffer_generate_ranging_cmd(self, preamble_id: int, sfd_id: int, delay: int, timeout: int, psdu_index: int):
        '''
            generate ranging command
        '''
        radio = sfd_id + 4           # Radio select depends on default radio setting, in this case, sfd 0 is radio 0x04 and sfd 2 is radio 0x06
        preamble_index = preamble_id - 8    # Preamble index depends on default preamble setting, in this case, preamble 9 is index 1 and preamble 24 is index 16
        sts_offset = 0
        cfg = []
        cfg += struct.pack('<BBBBHIBB', 
                           EnumSnifferRangingActionMode.SNIFFER_RANGING_ACTION_RX_WITHOUT_TOA.value,
                           radio, preamble_index, sts_offset, round(delay), round(timeout),
                           EnumSnifferDataInPSDUMode.SNIFFER_DATA_IN_PSDU_PRE_PSDU_AND_TIMESTAMPS.value,
                           psdu_index)
        return cfg
    
    def sniffer_cfg_ranging_seq(self, cfg):
        '''
            config ranging sequence
        '''
        self.uci_sniffer_cfg_ranging_seq(cfg)

        result = self.wait_response(timeout_ms=200)
        return result
    
    def sniffer_start_ranging(self):
        '''
            start ranging
        '''
        self.uci_sniffer_start_ranging()

        result = self.wait_response(timeout_ms=17000)
        return result

    def sniffer_get_ranging_status(self):
        '''
            get ranging status
        '''
        self.uci_sniffer_get_ranging_status()

        result = self.wait_response(timeout_ms=200)
        return result
    
    def sniffer_get_ranging_result(self):
        '''
            get ranging timestamp result
        '''
        self.uci_sniffer_get_ranging_result()

        result = self.wait_response(timeout_ms=200)
        return result
    
    def sniffer_get_payload(self, index: int):
        '''
            get payload
        '''
        self.uci_sniffer_get_payload(index)

        result = self.wait_response(timeout_ms=200)
        return result
