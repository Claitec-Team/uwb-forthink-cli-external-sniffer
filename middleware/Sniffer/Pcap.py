# -*- coding: utf-8 -*-
"""

@file: minimal libpcap writer for captured UWB frames

@brief: the sniffer hands out bare IEEE 802.15.4 MPDUs without an FCS, which maps
        onto LINKTYPE_IEEE802_15_4_NOFCS (230). Wireshark/tshark dissect that
        link type with the IEEE 802.15.4 dissector out of the box.

"""

import struct

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535

#  DLT / LINKTYPE values, see https://www.tcpdump.org/linktypes.html
DLT_IEEE802_15_4_NOFCS = 230
DLT_IEEE802_15_4_TAP = 283

GLOBAL_HEADER_FMT = '<LHHIILL'
PACKET_HEADER_FMT = '<LLLL'


def get_global_header(link_type=DLT_IEEE802_15_4_NOFCS):
    '''
        Get the PCAP global header.

        Args:
            link_type (int): DLT / LINKTYPE value describing the packet payloads.

        Returns:
            bytes: the 24 byte PCAP file header.
    '''
    return struct.pack(GLOBAL_HEADER_FMT, PCAP_MAGIC,
                       PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
                       0, 0, PCAP_SNAPLEN, link_type)


def create_packet(packet: bytes, timestamp_seconds: float):
    '''
        Create a PCAP packet.

        Args:
            packet (bytes): a captured IEEE 802.15.4 MPDU, without FCS.
            timestamp_seconds (float): absolute capture time, unix epoch seconds.

        Returns:
            bytes: a PCAP formatted packet record.
    '''
    timestamp_floor = int(timestamp_seconds)
    timestamp_offset_us = int((timestamp_seconds - timestamp_floor) * 1000000)

    return struct.pack(PACKET_HEADER_FMT,
                       timestamp_floor,
                       timestamp_offset_us,
                       len(packet),
                       len(packet)) + packet


def create_tap_packet(packet: bytes, timestamp_seconds: float, channel: int = None,
                      rssi: float = None):
    '''
        Create a PCAP packet using the IEEE 802.15.4 TAP link type, which carries
        the per frame radio metadata the sniffer reports as dissectable TLVs.

        Args:
            packet (bytes): a captured IEEE 802.15.4 MPDU, without FCS.
            timestamp_seconds (float): absolute capture time, unix epoch seconds.
            channel (int): UWB channel the frame was received on.
            rssi (float): received signal strength in dBm.

        Returns:
            bytes: a PCAP formatted packet record.
    '''
    tlvs = b''
    #  TLV type 0: FCS type, 0 == no FCS present
    tlvs += struct.pack('<HHI', 0, 4, 0)
    if rssi is not None:
        #  TLV type 1: RSSI as a float, in dBm
        tlvs += struct.pack('<HHf', 1, 4, rssi)
    if channel is not None:
        #  TLV type 3: channel assignment, page 0
        tlvs += struct.pack('<HHHBB', 3, 3, channel, 0, 0)
    #  TAP header: version, reserved, total length of header plus TLVs
    tap = struct.pack('<BBH', 0, 0, 4 + len(tlvs)) + tlvs

    return create_packet(tap + packet, timestamp_seconds)
