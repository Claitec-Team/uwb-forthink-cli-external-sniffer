# uwb-forthink-cli-external-sniffer

A fork of [forthink-xyz/python-sniffer](https://github.com/forthink-xyz/python-sniffer)
that adds a command line UWB capture tool needing no Wireshark and no extcap plugin,
along with the device's fast RX mode that upstream does not implement.

See [section 2.4](#24-uwb_capture) for the capture tool,
[section 2.5](#25-phy_probe) for finding an unknown transmitter's parameters, and
[doc/uwb-capture-research.md](doc/uwb-capture-research.md) for how the fast RX mode
protocol was recovered, what is verified against hardware, and the wrong turns taken
along the way.

Everything below this line is upstream's documentation, extended in place.

---

## 1. Introduction
A beginner-friendly python library for uwb dongle sniffer.

Supported Hardware: [Forthink UWB-Dongle-Sniffer](https://item.taobao.com/item.htm?id=846844890768)

### 1.1 Architecture

- Hardware: UWB Chips Support IEEE 802.15.4z, e.g. NCJ29D5, SR150, DW3000, etc. 

- Hardware Interface：NXP vendor specific UCI (UWB Command Interface)，communication interface, include in this library.

- Middleware：UCI interfaces, include in this library.

- Application：without UWB MAC，listener and transmitter for sniffer.


## 2. Example Apps

Example apps in the app floders.

### 2.1 sniffer_listener

The sniffer_listener example shows how to use the sniffer to listen the UWB frames.

 - `apps\sniffer\1_sniffer_listerner`, when the example is running, it continuously listens for the UWB signal in the air corresponding to the settings.
    **Sniffer Listener Paramters**  
    | Parameters | Available Value | Configurable default values |
    |  --- | ----------            | --- |
    | channel id | 5\6\8\9         | 9   |
    | sfd id     | 0\2             | 0   |
    | preamble id| 9~24            | 9   |

### 2.2 sniffer_transmitter

The sniffer_transmitter example shows how to use the `uwb dongle sniffer device` to transmit the UWB frames.

 - `apps\sniffer\2_sniffer_transmitter`, When the example runs, it sends the configured UWB signal.
    **Sniffer Transmitter Paramters**
    | Parameters | Available Value | Configurable default values |
    |  --- | ----------            | --- |
    | channel id | 5\6\8\9         | 9   |
    | sfd id     | 0\2             | 0   |
    | preamble id| 9~24            | 9   |
    | tx power   | -12~14 dBm      | 14 dBm|
    | tx num     | 0~0xFF, 0 means indefinitely | 100   |
    | tx interval| 0~0xFFFFFF us   | 50000 us ( 50ms ) |
    | tx payload | 2~127 bytes     | 0x11, 0x22, 0x33, 0x44 |


To watch the example running, you can run the `sniffer_v1.0.1.exe` with another `uwb dongle sniffer deivce` and config the Protocol `IEEE 802.15.4a/4z`, set the Channel ID 9, SFD ID 0, Preamble ID 9, like the picture shows:

![](pic/2_sniffer_tool_recv.png)

Save and Start, then you will capture the examples sent UWB frames.

### 2.3 sniffer_listener_sequence
The sniffer_listener_sequence example shows how to use the sniffer to listen into a sequence of UWB frames.

 - `apps\sniffer\3_sniffer_listener_sequence`, When the example runs, it listens for a series of UWB frames based on pre-configured sequence information. You can control the interval between frames and the timeout time of each frame.

### 2.4 uwb_capture

`apps/sniffer/4_uwb_capture.py` is a standalone capture tool. Unlike the Wireshark
extcap plugin it needs no Wireshark installation, no plugin in the extcap folder and
no profile: it prints frames as text, or writes a libpcap stream you can open later
or pipe into Wireshark live.

It uses the device's **fast RX mode**, in which the dongle receives on its own and
pushes one notification per frame, rather than the one-command-per-frame polling the
listener examples above do.

```bash
# list the attached dongles and their UIDs
python apps/sniffer/4_uwb_capture.py --list

# readable text, one line per frame
python apps/sniffer/4_uwb_capture.py --channel 9 --preamble 9 --sfd 0

# write a pcap file
python apps/sniffer/4_uwb_capture.py --channel 5 --preamble 10 --sfd 2 -w capture.pcap

# live dissection, without installing the extcap plugin
python apps/sniffer/4_uwb_capture.py -w - --quiet | wireshark -k -i -

# same, but with per frame RSSI and channel as dissectable Wireshark fields
python apps/sniffer/4_uwb_capture.py -w - --tap --quiet | tshark -r -
```

Frames are written as `LINKTYPE_IEEE802_15_4_NOFCS` (230), since the dongle reports
the MPDU without an FCS. With `--tap` the link type becomes
`LINKTYPE_IEEE802_15_4_TAP` (283) instead, which additionally carries the RSSI and
channel of each frame as metadata TLVs.

Use `-w -` together with `--quiet` when piping: the pcap goes to stdout while all
logging and the per frame text go to stderr, so the stream stays clean.

**Parameters must match the transmitter exactly.** The dongle is a single-PHY
listener: it hears only the one channel / preamble / SFD combination it is configured
for, there is no promiscuous mode. Reading nothing usually means the parameters are
wrong rather than that the tool is broken.

`apps/sniffer/test_fast_rx_offline.py` checks the notification parser and the pcap
writer without a dongle attached, and additionally asks `tshark` to dissect the
generated pcap when tshark is installed:

```bash
python apps/sniffer/test_fast_rx_offline.py
```

### 2.5 phy_probe

`apps/sniffer/5_phy_probe.py` finds the parameters of an unknown transmitter, which
is the prerequisite for capturing it. Fast RX mode is a poor search tool because it
only tells you whether a frame decoded; this probe uses the regular RX mode, which
reports per attempt *how far* the reception got — no preamble, preamble but no SFD,
SFD but failed PHR decode, or a full frame.

```bash
# sweep every channel and preamble code, both SFDs
python apps/sniffer/5_phy_probe.py

# concentrate on one preamble code across all channels, with negative controls
python apps/sniffer/5_phy_probe.py --preambles 10 --controls
```

Read the outcome gradient, and be careful: **preamble detection does not identify the
channel.** A strong transmitter using the same preamble code on a different channel
triggers preamble detection off channel, because UWB pulses are wideband. Only a full
decode identifies the channel. `--controls` adds a different preamble code on the same
channels so you can tell a real signal from the correlator firing on noise.

### 2.6 sniffer_listener_fast

`apps/sniffer/6_sniffer_listener_fast.py` is `1_sniffer_listener.py` in fast RX mode,
for looking at ranging traffic. It prints every notification, including frames that
failed to decode, with the gap since the previous one on the host clock and on the
device clock, the RSSI, and the decoded IEEE 802.15.4 frame control field.

```bash
# defaults match a FiRa session on channel 9, preamble 10, SFD 2
python apps/sniffer/6_sniffer_listener_fast.py
python apps/sniffer/6_sniffer_listener_fast.py --channel 9 --preamble 9 --sfd 0 -c 100
```

During FiRa ranging, expect `RX_SECDED_DECODE_FAILURE` / `RX_RS_DECODE_FAILURE` on
the poll, response and final. Those are SP3 frames with no PHR and no payload, so
there is nothing to decode. Their timing and RSSI still show which device sent them.
Use this script rather than `1_sniffer_listener.py` for anything timing-related: the
single-shot listener misses any frame that follows another by 2 ms.

This script and `7_sniffer_decoder.py` reset the dongle every 5 s, in a gap between
messages. Its receiver is calibrated by a reset and stops hearing frames when its
temperature changes, within 20 s after a cold start. They also report once when there
has been no traffic for 15 s, and when it is back.

See [doc/uwb-capture-research.md](doc/uwb-capture-research.md) for the protocol
details behind fast RX mode, how they were recovered, and the mistakes made along the
way.

### 2.7 sniffer_decoder

`apps/sniffer/7_sniffer_decoder.py` prints one line per UWB message, naming the
message type and the interesting fields, for a FiRa ranging session.

```bash
# message type, sender and clear header fields for every frame (no key needed)
python apps/sniffer/7_sniffer_decoder.py --channel 9 --preamble 10 --sfd 2

# additionally decrypt the SP0 payloads (control, report, result)
python apps/sniffer/7_sniffer_decoder.py --decrypt --session-id 42 --multi-node 1
```

The message **type** is taken from the slot the frame occupies in the deferred
DS-TWR round (control, poll, response, final, report, result in slots 0..5), so
it is reported for every frame, including the STS-only SP3 ranging frames that
carry no payload. The clear-text header fields (session id, per-slot STS index,
destination) are read directly.

With `--decrypt`, the Static STS keys are recomputed from the session
configuration you pass. This needs no secret: in Static STS mode the session key
is a published constant and everything else is derived from the configuration
(see [middleware/Sniffer/FiraDecoder.py](middleware/Sniffer/FiraDecoder.py)). The
derivation is verified against the FiRa MAC specification's own reference values
and against hardware (the computed `phyStsIndexInit` matches the STS index the
devices put on air). Decrypting an SP0 payload also needs the short MAC address of
the sending device, which goes into the CCM* nonce. The tool learns both addresses
from the clear destination field of the SP0 frames: a CONTROL or REPORT is sent to
the controlee, a RESULT to the controller. Frames shown before both addresses have
been seen are marked `enc`. `--controller-src` / `--controlee-src` override the
learned values. A frame whose tag does not verify shows its type and header, also
marked `enc`. `--decrypt` requires the `cryptography` package.

The Static STS root key, KDF labels and digest encoding come from the FiRa MAC
specification, which is licensed, so they are not in this repository. Copy
[middleware/Sniffer/fira_static_sts_spec.example.py](middleware/Sniffer/fira_static_sts_spec.example.py)
to `middleware/Sniffer/fira_static_sts_spec.py` (git-ignored) and fill it in from
the specification before using `--decrypt`.

See [doc/fira-decoder-research.md](doc/fira-decoder-research.md) for what is
verified, what is not (the CCM\* nonce source), and the dead ends.

## 3. drivers

The hardware driver interface to operate the UWB hardware. The UWB Dongle use the FT4222h to support the 6-wire SPI FiRa-UCI.

## 4. middleware

### 4.1 UCI

The UCI Layer, to support FiRa-UCI Generic interface, support the FiRa-UCI Generic protocol.

### 4.2 Sniffer

- `SnifferDevice.py`, support the `SnifferDevice` and `SnifferParam` for the sniffer application.'
- `SnifferRegionParams.py`, the Sniffer params in Enum.
- `Pcap.py`, writes captured frames as a libpcap stream Wireshark can dissect.

## 4.3 tools

- `tools/pyinstaller_extract.py`, recovers the bundled modules from a PyInstaller
  executable. Used to read the fast RX mode protocol out of the vendor's extcap
  plugin; see [doc/uwb-capture-research.md](doc/uwb-capture-research.md).

## 5. How to use the Library 

*Recommend using the Visual Studio Code for debugging and developing.*

### 5.1 Install the dependencies

Install the python libraries:

`python -m pip install -r requirements.txt`

if install slow, use the tsinghua source:

`pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple/`

The Python version : Python 3.11.3

On Linux the FT4222 library also has to be present system wide, the `ft4222` python
package only wraps it. Download the D2XX / FT4222 library from
[ftdichip](https://ftdichip.com/drivers/d2xx-drivers/) and install `libft4222.so` into
`/usr/lib`. To use the dongle without root, give the device world access via udev, for
example in `/etc/udev/rules.d/ft4222.rules`:

```
SUBSYSTEM=="usb", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="601c", MODE="0666"
```

### 5.2 set the PYTHONPATH in .env

In our application, the drivers and middleware libraries already added to the `.env` file, which can be well supported by the Visual Studio Code default configuration.

All scripts in `apps/sniffer` add the
library folders to `sys.path` themselves, so they can be run directly from a shell
without PYTHONPATH being set.

### 5.3 run the apps

Go to the `apps/`, run the application script. In the current application scripts, after you have script `1_sniffer_listener.py` or `3_sniffer_listener_sequence.py` running, run script `2_sniffer_transmitter.py` and you will see information about the sniffed UWB frames.

## 6. Known issues

If running the example scripts in the `apps/` folder, Trackback: `ModuleNotFoundError: No module named nxp_ft4222h`, you can create a virtual environment with the Visual Studio Code, and install the requirements.txt file. `Ctrl + Shift + P` and type `Python: Create Environment`.

## 7. Release log

### (2024.12.05-v0.1.2)
- **Features**:
  - First version of the `python-sniffer`, currently only support the Forthink UWB Dongle Sniffer Hardware.

## 8. Contact us

WebSite: https://www.forthink.com.cn
Email: dksupports@everhigh.com.cn
Shop:  [Forthink store](https://shop224007954.taobao.com/)
