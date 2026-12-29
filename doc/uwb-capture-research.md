# Standalone UWB capture: research notes

Working notes from adding `apps/sniffer/4_uwb_capture.py`, a capture tool that needs
no Wireshark, no extcap plugin and no Wireshark profile.

Everything below was established on Linux (Arch, kernel 7.1) with one Forthink UWB
Dongle Sniffer, UID `d1238690`, `libft4222.so.1.4.4.232`, CPython 3.11.15,
`ft4222==1.13.0`, Wireshark/tshark 4.7.2.

§6.2 and §7.3 add two known FiRa transmitters: a QM35825DK (`fira_360_aoa`) and a
QM33120 (UCI/MAC 2.0.0, `run_fira_twr`).

Conclusions are marked as **verified on hardware**, **verified offline** or
**unverified**. Section 8 lists the wrong turns, because several of them are easy to
repeat.

---

## 1. Summary

- This library shipped only a *probe* (one command per frame), not a *capture*. The
  device also has a **fast RX mode** where it receives autonomously and pushes one
  notification per frame. That mode lives on the vendor GID and was missing here.
- The missing protocol was recovered from the vendor's Linux extcap plugin, which is
  a PyInstaller bundle of the same Python modules as this library, plus the two it
  does not ship: `Sniffer` (the capture loop) and `Pcap` (the pcap writer).
- Frames come out as bare IEEE 802.15.4 MPDUs with no FCS, which is
  `LINKTYPE_IEEE802_15_4_NOFCS` (230).
- The shipped Linux plugins never find a dongle, and neither did this library. Both
  match the FTDI interface letter against the `serial` field, which is empty on
  Linux. One-constant fix.
- **The dongle is a single-PHY listener.** It hears exactly the one
  channel / preamble code / SFD combination it is configured for. There is no
  promiscuous mode, and finding an unknown transmitter is the hardest part of using
  this hardware.
- **Most of a FiRa ranging round cannot be decoded, by design.** The poll, response
  and final are SP3 frames: preamble, SFD and STS, with no PHR and no payload. The
  dongle detects them and reports `RX_SECDED_DECODE_FAILURE` /
  `RX_RS_DECODE_FAILURE`. Only the SP0 control and report messages decode, and their
  payloads are encrypted (§6.2, §7.3).

---

## 2. What existed, and what was missing

The extcap binary `forthink_sniffer_linux_x86` is a PyInstaller bundle (CPython
3.11) containing modules that are near-identical copies of this library —
`nxp_ft4222h`, `nxp_crc`, `uci_port`, `uci_defs`, `uci_layer`, `uci_message`,
`uci_sniffer_rx_rsp`, `SnifferDevice`, `SnifferRegionParams`, `console_helper` —
matching line-for-line, same line numbers.

Present in the plugin, absent from this library:

| Missing piece | Where it went |
|---|---|
| Fast RX mode start/stop | `uci_layer.py`, `SnifferDevice.py` |
| `SnifferFastRxResult` (per-frame notification) | `uci_sniffer_rx_rsp.py` |
| Fast RX rsp/ntf callbacks, serial-number callback | `uci_message.py` |
| `sniffer_get_uid` / `SNIFFER_GET_SERIAL_NUM` | `uci_layer.py`, `SnifferDevice.py` |
| `SnifferParam.set_channel` | `SnifferDevice.py` |
| pcap writer | new `middleware/Sniffer/Pcap.py` |
| The `serial` → `description` enumeration fix | `drivers/nxp_ft4222h.py` |
| Capture loop, timestamp reconstruction | new `apps/sniffer/4_uwb_capture.py` |

The plugin's `Pcap.py` docstring still says *"Packet in the Nordic BLE packet
format"*, so the vendor's extcap started life as a copy of Nordic's nRF Sniffer
extcap template.

### How it was recovered

`strings` on the binary finds nothing useful — the Python lives in a zlib-compressed
PYZ archive. There is no working decompiler for 3.11 bytecode in this environment
(`pycdc`, `uncompyle6`, `decompyle3` all unavailable or too old), so the method was:

1. Parse the PyInstaller CArchive (`MEI\014\013\012\013\016` cookie at EOF) and
   inflate the PYZ — see `tools/pyinstaller_extract.py`.
2. Disassemble the extracted `.pyc` with the stdlib `dis` under a **matching 3.11
   interpreter** (`uv python install 3.11`); `marshal` cannot load 3.11 code objects
   on a newer CPython.
3. Read constants and opcodes directly. Tedious but exact — every struct offset,
   scaling factor and magic constant below came out of the disassembly, not guesswork.

```bash
uv python install 3.11
~/.local/bin/python3.11 tools/pyinstaller_extract.py forthink_sniffer_linux_x86 out/
~/.local/bin/python3.11 -c "import dis,marshal;f=open('out/PYZ/ForthinkSniffer/Pcap.pyc','rb');f.read(16);dis.dis(marshal.load(f))"
```

---

## 3. Protocol reference

### 3.1 Fast RX mode — **verified on hardware**

These live on `FORTHINK_VENDOR_GID` (**0x0A**), *not* the sniffer GID (0x0E). Their
opcode numbers therefore overlap sniffer-group opcodes without conflicting.

| Action | GID | OID | Payload | Full UCI bytes |
|---|---|---|---|---|
| Start fast RX | 0x0A | 0x3A | `[0x00, 0x01]` | `2A 3A 00 02 00 01` |
| Stop fast RX | 0x0A | 0x3A | `[0x01, 0x01]` | `2A 3A 00 02 01 01` |
| Get UID | 0x0A | 0x30 | — | `2A 30 00 00` |

Header byte 0 is `MT<<5 | PBF<<4 | GID` = `0x20 | 0x0A` = `0x2A`.

Sequence, as the vendor plugin does it:

```
SNIFFER_CFG_RANGING_APP  (channel, tx power)
SNIFFER_CFG_RX_MODE      (preamble, sfd)
start fast RX            -> RSP: UCI_STATUS_OK
  repeat: wait_response() -> one NTF per received frame
stop fast RX
```

The device then **pushes notifications on its own** — no command per frame. This is
the whole point of the mode and the reason the old listener loop cannot keep up.

### 3.2 `SnifferFastRxResult` layout — **verified on hardware**

Notification payload, little-endian. Offsets are into the UCI payload (i.e. after
the 4-byte UCI header):

| Offset | Fmt | Field | Scaling |
|---|---|---|---|
| 0 | `<B` | `status` | |
| 4 | `<B` | `rx_mode` | 0 = carries a received frame |
| 5 | `<H` | `rx_status` | bitmap, see `get_trx_bitmap_str` |
| 7 | `<I` | `fp_check` | `& 0x01` |
| 15 | `<I` | `fo_idx` | |
| 19 | `<i` | `time_offset` | `/ 32768` |
| 23 | `<H` | `mp_idx` | main path index |
| 25 | `<h` | `mp_rssi` | `× 10·log10(2) / 512` |
| 27 | `<H` | `fp_idx` | first path index |
| 29 | `<h` | `fp_rssi` | `× 10·log10(2) / 512` |
| 31 | `<i` | `n_rssi` | `× 10·log10(2) / 2²⁵` |
| 35 | `<i` | `detection_threshold_rssi` | `× 10·log10(2) / 2²⁵` |
| 43 | `<i` | `overall_rssi` | `× 10·log10(2) / 2²⁵` |
| 47 | `<I` | `timestamp_low` | 15.65 ps ticks |
| 51 | `<I` | `timestamp_high` | 8.0128 ns ticks |
| 55 | `<B` | `payload_len` | |
| 56.. | | `payload` | raw 802.15.4 MPDU, **no FCS** |

Offsets 11–14 and 39–42 are not read by the vendor code and remain unidentified.

Note the two different RSSI scalings: `mp_rssi`/`fp_rssi` are Q9 (`/512`), the other
three are Q25 (`/2²⁵`). Getting these mixed up yields plausible-looking but wrong
dBm values.

A failed reception arrives as a **56-byte** notification with the same layout:
`rx_mode = 0`, a non-zero `rx_status`, `payload_len = 0`, and the measurement block
(RSSI, path indices, timestamp) filled in. So a frame that fails to decode still has
a time and a level. **Verified on hardware**: the timestamps of failed frames fall on
the same 2 ms slot grid as the decoded frames around them (§6.2).

### 3.3 Timestamps — **verified on hardware**

```
timestamp_us = timestamp_low * 15.65 / 1e6  +  timestamp_high * 8.0128 / 1e3
```

The counter is free-running and relative, and **wraps at 34414713.9493888 µs**. That
constant is not arbitrary: it is exactly `2³² × 8.0128 ns`, i.e. a full 32-bit
counter at ~124.8 MHz. The vendor hardcodes both the µs form (`34414713.9493888`)
and the seconds form (`34.414713949388805`).

The capture loop anchors the first frame to `time.time()` and integrates counter
deltas from there, adding one wrap period on rollover. If the reconstructed time
falls more than 17 s behind the wall clock — meaning a wrap was missed during a
quiet stretch — it catches up in whole wrap periods.

Verified against real traffic: 25 consecutive frames reconstructed to
**199.994 ms** spacing, matching an in-frame counter incrementing by a constant 100
per frame. Absolute epoch times land correctly in `capinfos`.

**Unverified:** the exact relationship between the two counter halves. `8.0128 ns /
15.65 ps = 512.0` exactly, so they are not an obvious 32/32 split of one counter. The
vendor formula is reproduced verbatim and empirically produces correct inter-frame
spacing, but the semantics of `timestamp_low` as a standalone 32-bit field are not
understood.

### 3.4 UID query — **verified on hardware**

The response payload is an ASCII hex string, but **byte-swapped**, and it includes
the status/reserved bytes. The vendor decodes the whole payload as characters, strips
`\x00` (which conveniently removes the leading status and reserved bytes when status
is OK), then reverses the byte order:

```python
serial_num = ''.join(chr(b) for b in payload).replace('\x00', '')
uid = int(serial_num, 16)
swapped = int.from_bytes(uid.to_bytes((uid.bit_length() + 7) // 8, 'little'), 'big')
uid = hex(swapped)[2:].zfill(len(serial_num))
```

Reproduced as-is. It relies on the status byte being zero; a non-OK status would
corrupt the string rather than fail cleanly. Left faithful to the vendor rather than
"fixed", since the wire format behind it is not documented.

### 3.5 Radio presets — **verified on hardware, partially understood**

`sniffer_cfg_rx_mode` derives `radio = sfd_id + 4`, so only presets **0x04** (SFD 0)
and **0x06** (SFD 2) are ever used; TX uses `sfd_id + 4 + 0x10` (0x14 / 0x16). The
preset — not any field of `CFG_RX_MODE` — is what fixes **preamble length, data rate,
PAC size and PHR mode**. Those are exactly the parameters the vendor GUI exposes on
its "Protocol Configuration" page and that the extcap plugin does not.

Sweeping the raw `radio` byte 0x00–0x0B on channel 5, preamble 10:

| Preset | Behaviour |
|---|---|
| 0x00, 0x02, 0x04, 0x06 | real receptions (`SFD_TIMEOUT`, `RS_DECODE_FAILURE`, …) |
| 0x01, 0x03, 0x05, 0x07, 0x08–0x0B | return immediately, `rx_status = 0`, no payload |

So **only even presets are valid RX configurations**; odd/high ones are no-ops. The
config command accepts them (`UCI_STATUS_OK`) and then simply does not receive — see
the trap in §8.5.

What 0x00 and 0x02 actually configure was not determined. They do detect a
channel 9 / BPRF 6.81 Mbps transmitter, but fail to decode every one of its frames,
including the ones 0x06 decodes (§7.3). There is no exposed knob
for PHR mode, which matters for §7.2.

### 3.6 Opcode numbering gotcha

The plugin's `uci_defs.py` writes the sniffer opcodes in **decimal**, so they look
different from this library's hex but are numerically identical (`26` = `0x1A`,
`40` = `0x28`, …). Two vendor-GID opcodes were added whose numbers collide with
sniffer-group opcodes — `SNIFFER_GET_SERIAL_NUM = 0x30` (= `SNIFFER_LOOPBACK_OID`)
and `SNIFFER_FAST_RX_MODE_OID = 0x3A` (= `SNIFFER_STORE_RANGING_APP_SETTINGS_OID`).
Harmless, because the callback tables are keyed on `gid * 256 + oid`, but confusing
to read.

---

## 4. pcap output

| | Link type | Carries |
|---|---|---|
| default | `LINKTYPE_IEEE802_15_4_NOFCS` (230) | MPDU only |
| `--tap` | `LINKTYPE_IEEE802_15_4_TAP` (283) | MPDU + RSSI + channel + FCS-type TLVs |

230 is the correct default: the device reports the MPDU with no FCS, and 195
(`WITHFCS`) would make Wireshark read two payload bytes as a checksum.

The `--tap` mode exists because the per-frame RSSI, first/main path indices and
timestamp that the notification carries are otherwise **thrown away**. TAP puts RSSI
and channel back as dissectable fields. **Verified on hardware**: real captured
frames report `wpan-tap.rss = -69.75`, `wpan-tap.ch_num = 9`,
`wpan-tap.fcs_type = 0`, with the MPDU still dissecting underneath.

`fp_idx`, `mp_idx`, `time_offset` and the device timestamp still have no TAP TLV
representation and are only visible in the text output.

---

## 5. Deliberate deviations from the vendor plugin

**Resync threshold.** The plugin breaks out, `hard_reset()`s the dongle and
reconfigures after **5** consecutive read timeouts (~15 s). In fast RX mode the
device is *completely silent* until a frame arrives, so for a passive sniffer on
quiet air that means resetting every 15 s and discarding the timestamp anchor each
time. Default here is 20 timeouts (~60 s), and `--resync-timeouts 0` disables it.
That applies to `4_uwb_capture.py`, which therefore still loses frames when the
dongle's temperature changes. `6_sniffer_listener_fast.py` and `7_sniffer_decoder.py`
reset it every 5 s instead: see §8.9.

**Logging.** `console_helper` gained `set_log_stream()` / `set_log_enabled()`. The
vendor `log_*` functions `print()` to stdout, which would corrupt a pcap stream on
stdout and flood the terminal on every read timeout. Defaults are unchanged, so
existing apps behave identically.

**Self-bootstrapping path.** The new scripts insert the library folders into
`sys.path` themselves, so they run from a plain shell without the `.env` PYTHONPATH
that the existing examples require.

---

## 6. Verification

**Offline** (`apps/sniffer/test_fast_rx_offline.py`, no dongle needed): every field
of `SnifferFastRxResult` against synthesized bytes, both RSSI scalings, the error
path with no payload, the wrap constant against `2³² × 8.0128 ns`, pcap global and
packet headers field by field, TAP TLV walking, and a pcap round-trip. Then it shells
out to `tshark` and asserts the generated pcap dissects — frame type, addresses, and
in TAP mode the RSS/channel/FCS-type values.

**On hardware**: device enumeration and UID; the full command sequence
(`CFG_RANGING_APP`, `CFG_RX_MODE`, fast RX start/stop, `hard_reset`) all returning
`UCI_STATUS_OK`; SIGINT/SIGTERM teardown; pcap-on-stdout emitting exactly 24 header
bytes with all logging on stderr; and finally 25 real frames captured, written and
dissected. The pre-existing vendor examples still run — and now actually find the
dongle on Linux, which they never did before.

### 6.1 The frames that closed the loop

A FiRa device pair ranging nearby, found at **channel 9, preamble code 10, SFD 2**:

```
[  0.130272] ch9 p10 sfd2 rssi= -68.49 dBm len= 67  49 2b 01 00 26 13 00 ff 18 5a ...
[  0.330266] ch9 p10 sfd2 rssi= -68.63 dBm len= 67  49 2b 01 00 26 13 00 ff 18 5a ...
```

25/25 attempts, 199.994 ms spacing, −68.5 dBm. tshark:

```
IEEE 802.15.4 Data, Dst: 0x0001
  FCF 0x2b49  Frame Version: IEEE Std 802.15.4-2015
              Security Enabled, PAN ID Compression,
              Sequence Number Suppression, Information Elements Present
              Source Addressing Mode: None
  Auxiliary Security Header
    Security Level: Encryption with 64-bit MIC (0x6)
    Key Identifier Mode: Implicit Key
    Frame Counter Suppression: True
  Header IEs
    Vendor Specific IE, len 19, Vendor OUI: 5a:18:ff (FiRa Consortium)
      Data: 08080808080808082a000000ecebe504
    Header Termination 1 IE
  MIC: 6caf915d6f53ab6f
  Data (31 bytes)   <- encrypted, no key set
```

Byte layout across frames: bytes 0–27 header, a 32-bit counter at bytes 22–25
(inside the FiRa vendor IE) incrementing by exactly **100** per frame, then 31 bytes
of ciphertext and an 8-byte MIC.

One incidental observation: the **first 29 ciphertext bytes are byte-identical across
every captured frame**, only the last 2 and the MIC vary. CCM* encrypts with AES-CTR,
so position-local ciphertext variation implies the same keystream — hence the same
nonce — is reused frame to frame, which is consistent with the observed Frame Counter
Suppression. Not investigated further; noted because it is unusual.

The frames are also byte-identical **across sessions**. Two separate 5 s QM35825
sessions on 2026-10-21, one of them with `--dis-encryption` (§7.3), produced the same
67-byte control messages in the same order, counter values included.

Payload decryption needs the session key (Vupper64 + session ID, normally exchanged
out-of-band over BLE), so contents stay opaque. This is expected and matches the
vendor documentation.

### 6.2 A full FiRa ranging round — **verified on hardware**

Two known transmitters, both under a metre from the sniffer, on 2026-10-21:

- **Controller:** QM35825DK, `fira_360_aoa -r --node onetomany`. Its defaults are
  channel 9, preamble code 10, SFD 2, BPRF 6.81 Mbps, 64-symbol preamble,
  `--frame sp3`, static STS, deferred DS-TWR, `--slot-span 2400`, 200 ms rounds.
- **Controlee:** QM33120 (UCI/MAC 2.0.0), `run_fira_twr --controlee --node onetomany`
  with the same defaults. It sat closer to the sniffer than the controller.

The pair ranged normally (about 106 cm). `apps/sniffer/6_sniffer_listener_fast.py`
captured 45 rounds. Every round sits on a **2.000 ms** grid of the sniffer's device
clock, which is the 2400 RSTU slot:

| Slot | Time | Sender | Message | Frame | What the sniffer reports |
|---|---|---|---|---|---|
| 0 | 0 ms | controller, −73 dBm | Control Message | SP0 | 67 B, decodes, encrypted |
| 1 | 2 ms | controller, −73 dBm | Poll (RIM) | SP3 | always fails |
| 2 | 4 ms | controlee, −56 dBm | Response (RRM) | SP3 | always fails |
| 3 | 6 ms | controller, −73 dBm | Final (RFM) | SP3 | always fails |
| 4 | 8 ms | controller, −73 dBm | Measurement Report | SP0 | 57 B, decodes, encrypted |
| 5 | 10 ms | controlee, −56 dBm | probably the result report (RRRM) | SP0 | 49 B, decodes, encrypted |

The sender column is measured. The two devices were at different distances, so RSSI
tells them apart. The message names for slots 0–4 come from the FiRa deferred DS-TWR
layout (FiRa MAC 2.0 §5.9), which
`~/aio/qm33/DW3_QM33_SDK/QM33_QM35825_Interop_Investigation.md` §7.1 maps out from the
device side. Slot 5 is not in that table; "result report" is a guess from the
`rrrm` round-control flag.

What the round shows:

- **The failures are not a weak link.** Slot 2 fails at −56 dBm, 17 dB stronger than
  the controller frames that decode.
- **SECDED and RS failures mix in the same slot from round to round.** That fits
  reading STS chips as if they were a PHR. Usually the SECDED check rejects the
  "PHR". When it passes by chance, the payload decode that follows fails.
- **Rarely, noise passes both checks.** One SP1 run produced a 68-byte "frame" with
  FCF `0x0a4c` (frame type 4, reserved) in slot 1. An earlier single-shot capture had
  a 26-byte one with FCF `0x9184`. A decode in a ranging slot with a nonsensical FCF
  is garbage.
- **The controller polls every round, even with no controlee.** Run alone, it sent
  the slot-1 poll in 40 of 42 rounds, each reported as a failure. See §8.8 for why
  this once looked otherwise.
- **Fast RX mode drops some frames.** Slot 1 was reported in 37 of 45 rounds here.
  Some slots are simply missing from some rounds.

---

## 7. Limitations

### 7.1 Single-PHY listener

One channel, one preamble code, one SFD at a time. No promiscuous mode. **Reading
nothing almost always means the parameters are wrong, not that the tool is broken.**
Sweeping costs frames, because each dwell must be long enough to catch a
transmission.

### 7.2 DW1000-style PHYs are probably out of reach

A DW1000 tag was sought on channel 5, PRF 64 MHz, preamble length 128, 6.8 Mbps,
preamble code 10, PAC 8, standard SFD, **PHR mode extended**. It was never captured.

Extended PHR is a DecaWave-proprietary long PHR, not 802.15.4z standard, and the
dongle's PHR decoder lives in the radio preset with no exposed control (§3.5). The
best that was ever seen on channel 5 was `RS_DECODE_FAILURE` / `SECDED_DECODE_FAILURE`
— PHR decode failures — and even those turned out to be off-channel leakage (§8.4)
rather than the tag. Treat non-802.15.4z PHYs as unsupported through this code path
until proven otherwise.

### 7.3 FiRa ranging frames cannot be decoded — **verified on hardware**

The poll, response and final of a FiRa round carry the timestamps that ranging is
built on, and this dongle cannot decode any of them. Every route tried on 2026-10-21
with the pair from §6.2 ended the same way:

| `RFRAME_CONFIG` | Accepted by | Ranging | Sniffer on slots 1–3 |
|---|---|---|---|
| `sp3` (default) | both | OK | always fails: the frame has no PHR and no payload to decode |
| `sp1` | both | OK (45 of 49 controlee measurements `Ok`) | always fails: the STS sits between SFD and PHR, and no preset skips it |
| `sp0` | neither | — | session goes Idle with `ErrorInvalidRFrameConfig` |

Details:

- **SP1** was sniffed with presets 0x06 (the normal SFD 2 preset), 0x00 and 0x02.
  Presets 0x00 and 0x02 failed *every* frame, including the SP0 control and report
  messages that 0x06 decodes (0x02: 238 of 238; 0x00: 230 of 231, the odd one an
  empty `SUCCESS` like §8.5). So neither is an STS-aware profile for this PHY. They
  most likely differ in data rate or PHR mode, which keeps §7.2 open.
- **SP0** was rejected on both devices with `--frame sp0 --nb-sts-segments 0
  --aoa-report all-disabled`. On the QM33120 it was also rejected with `STS_LENGTH`
  left out, and with `ss-deferred` and `ds-non-deferred` rounds. Only bytecode
  remains of an old local `run_fira_twr_sp0`. Its help text says SP0 needs an antenna
  set configured for PDoA mode 1 (`send_calset ranging_evb_pdoa_1_azimut`). That was
  not tried on the QM35825, to leave its 360 AoA calibration alone. The QM33120's
  antenna set 0 is a single RX antenna, so PDoA is not its reason, and why it rejects
  SP0 is unknown.
- **`--dis-encryption`** (`MAC_PAYLOAD_ENCRYPTION = 0`) does not help either. The
  QM33120 rejects the parameter, so its session never starts. The QM35825 accepts it,
  but its control messages stay byte-identical to an encrypted session (§6.1):
  security level 6, same ciphertext.

So on this pair the sniffer sees a FiRa round as decodable SP0 frames with opaque
payloads, plus timestamp-and-RSSI detections for the ranging frames. That is still
useful: the detections give the slot timing and show which device transmitted.

### 7.4 Other

- **Frame loss** is a vendor-acknowledged issue in the dongle firmware/tool
  ("frame loss during listening" in their release notes). The part of it that is
  caused by temperature is avoided (§8.9). About 1.5 % remains, mostly poll, response
  and final messages.
- **Encrypted payloads** need session keys this tool does not handle, and on the
  tested FiRa pair encryption could not be turned off (§7.3).
- **One dongle cannot TX and RX simultaneously**, so there is no self-test loopback;
  validating against a known transmitter needs a second dongle or another UWB device.
- Fast RX mode gives **no channel-energy readout**. For that, use the regular RX mode
  (§8.3).

---

## 8. Wrong turns

Recorded because most of these are easy to walk into again.

### 8.1 "The extcap is just this library packaged"

Mostly true — ~80% of the modules are line-for-line identical, which makes it tempting
to skip the extraction. But the two modules that are *not* in this library (`Sniffer`,
`Pcap`) plus fast RX mode are precisely the ones that make continuous capture work.
The 20% was the whole job.

### 8.2 Reaching for `strings` and a decompiler

`strings` on the binary yields nothing about the protocol — the Python is inside a
compressed PYZ. And there is no usable 3.11 decompiler here. Time was lost before
settling on "extract, then read `dis` output under a matching interpreter". A first
extractor draft also carried a bogus `marshal_lite` import and an f-string syntax
error; the real constraint is simply that **`marshal` needs the same CPython minor
version** that produced the bytecode.

### 8.3 "Fast RX silence is uninformative" — wrong

Initial reasoning: fast RX only notifies on success, and `cfg_rx_mode` hardcodes a
16.7 s RX timeout, so a PHY mismatch is indistinguishable from an empty room.

**Wrong.** Fast RX mode does report failed receptions — a lone
`RX_SECDED_DECODE_FAILURE` notification during a sweep proved it, and incidentally
gave the first real-hardware exercise of the notification parser's error path.

But the useful correction is the diagnostic that followed: the **regular** RX mode
returns, per attempt, both `rx_status` and RSSI/noise figures, and `rx_status`
separates the cases that matter:

| `rx_status` | Meaning |
|---|---|
| `RX_PRMBL_TIMEOUT` | no preamble detected — nothing on this channel/code |
| `RX_SFD_TIMEOUT` | preamble found, SFD never arrived |
| `RX_SECDED_DECODE_FAILURE` | got past SFD, the PHR failed its SECDED check |
| `RX_RS_DECODE_FAILURE` | the PHR passed, the payload's Reed-Solomon decode failed |
| `RX_SIGNAL_LOST` | lost mid-reception |

An STS-only ranging frame produces both decode failures, mixed, at full signal
strength (§6.2, §7.3).

That gradient is what actually located the transmitter. Fast RX mode alone cannot
tell you how *close* you are. `sniffer_cfg_rx_mode` hardcodes `timeout = 0xFFFFFF`,
so a shorter, settable RX window has to be built by packing the config by hand —
which is what `apps/sniffer/5_phy_probe.py` now does.

### 8.4 Attributing channel-5 detections to a channel-5 transmitter — wrong

On channel 5 / preamble 10, every attempt got past preamble detection
(`SFD_TIMEOUT`, `RS_DECODE_FAILURE`), while codes 9, 11 and 12 gave clean
`PRMBL_TIMEOUT`. That code-specific contrast looked like solid evidence of a
transmitter on channel 5 using code 10 — and it was reported as such.

**Wrong.** It was a device on **channel 9** using the same preamble code 10, bleeding
through the correlator: UWB pulses are wideband enough to trigger preamble detection
off-channel. The tells, once the channel was varied while holding code and preset
fixed:

- channel 9: **8/8 full decodes**
- channel 8: 4/8 full decodes (adjacent 499.2 MHz band, partial capture)
- channels 5 and 6: 0 decodes, only partial-progress statuses

A signal only decodes on its real centre frequency. **Preamble-detection hits are not
evidence of channel; only successful decodes are.** Always vary the channel with code
and preset held fixed, and keep a negative control (a different preamble code on the
same channel) in the same run — the control is what rules out plain noise triggering.

`5_phy_probe.py --preambles 10 --controls` shows the whole trap in one run. Code 10
produces partial progress on *every* channel, yet full decodes happen only on 9 and
its neighbour 8, while code 11 is silent everywhere:

```
ch5 p10 sfd0             RX_SIGNAL_LOST=2, RX_SFD_TIMEOUT=2
ch5 p10 sfd2             RX_RS_DECODE_FAILURE=2, RX_SIGNAL_LOST=2
ch6 p10 sfd0             RX_SFD_TIMEOUT=4
ch6 p10 sfd2             RX_SIGNAL_LOST=2, RX_SFD_TIMEOUT=1, RX_RS_DECODE_FAILURE=1
ch8 p10 sfd0             RX_SFD_TIMEOUT=2, RX_RS_DECODE_FAILURE=1, RX_SECDED_DECODE_FAILURE=1
ch8 p10 sfd2             RX_SFD_TIMEOUT=2, FRAME=1, RX_SECDED_DECODE_FAILURE=1
ch9 p10 sfd0             RX_SIGNAL_LOST=4
ch9 p10 sfd2             FRAME=3, RX_SECDED_DECODE_FAILURE=1
ch5 p11 sfd0 [control]   RX_PRMBL_TIMEOUT=4      <- all eight controls
ch5 p11 sfd2 [control]   RX_PRMBL_TIMEOUT=4         are uniformly silent
...                                                 on every channel
ch9 p11 sfd2 [control]   RX_PRMBL_TIMEOUT=4
```

Note also that SFD 0 never decodes even on channel 9 — the SFD matters as much as
the channel, and `RX_SIGNAL_LOST=4` on `ch9 p10 sfd0` is what a correct channel with
the wrong SFD looks like.

### 8.5 Reading `rx_status = 0` as success — wrong

In the radio-preset sweep, presets 0x01/0x03/0x05/0x07 and 0x08–0x0B printed
`SUCCESS`, briefly suggesting a pile of working presets. `get_trx_bitmap_str(0)`
returns `'SUCCESS'`, but those responses came back **instantly and with no payload**:
the RX never ran. `CFG_RX_MODE` had accepted the invalid preset with
`UCI_STATUS_OK`. Check `payload`/latency, not just the status bitmap — and do not
trust `UCI_STATUS_OK` from a config command as proof the config is usable.

### 8.6 `timeout_ms=0` means "wait forever" — a latent driver hang

`wait_for_gpio(pin, level, timeout_ms=0)` loops with no exit condition, and
`transmit_uci_command` defaulted to `timeout_ms=0`. Every vendor `uci_sniffer_*`
command calls it without a timeout, so **any command sent while the device still has
notifications pending blocks the process forever** — in `wait_for_gpio(INT_N, True, 0)`
inside the pending-message drain, or `wait_for_gpio(RDY_N, False, 0)` right after.

Fast RX mode hits this reliably, because it is by definition a continuous
notification stream: tearing it down sends `stop fast RX` into a device that is still
pushing frames. Symptom was a capture that printed all its frames and then never
exited — `--count 4` reached at 0.246 s, then a hang that survived SIGTERM, needing
SIGKILL. Ctrl-C had the same problem.

That the vendor's `sniffer_stop_fast_rx_mode` drains three notifications with
`wait_response(timeout_ms=2)` before sending the stop command is presumably a
workaround for exactly this, but draining a fixed three is not enough when frames keep
arriving.

Fixed by giving `transmit_uci_command` a real default,
`SPI_HANDSHAKE_TIMEOUT_MS = 200`. RDY_N and INT_N settle in microseconds, so a stall
means something is wrong rather than slow, and a timeout returns a proper status
instead of wedging. Teardown now completes in under a second: 1.3 s total for a
`--count` run, 855 ms for Ctrl-C.

Making timeouts actually reachable exposed a second latent bug: four error-return
paths in `transmit_uci_command` / `receive_uci_message` return with **CS_N still
asserted**, which wedges the following transaction. Those now release it first. This
was previously unreachable in practice, because the paths that could return early
either could not time out or were bounded at 10 ms.

Worth remembering as a class of bug: an infinite default timeout does not just risk a
hang, it also hides every error path behind it.

### 8.7 Reading ranging decode failures as decryption errors or a weak link — wrong

During FiRa ranging, `RX_SECDED_DECODE_FAILURE` and `RX_RS_DECODE_FAILURE` show up
next to perfectly decoded frames. They were first read as failures to decrypt the
messages, then as marginal reception from a device further away.

**Both wrong.** These are PHY statuses, so encryption never enters into it. And a
failed frame carries an RSSI (§3.2): the failing slots arrive as strong as, or
stronger than, the frames that decode. What fails is the frame type. SP3 ranging
frames have no PHR or payload at all (§6.2, §7.3). Check the slot timing and RSSI of
the failures before blaming the link.

### 8.8 Characterising traffic with the single-shot listener — wrong

`1_sniffer_listener.py` sends one `START_RX_MODE` per frame. After each frame it
needs more than 2 ms to report and re-arm, so it **never sees a frame that follows
another by one slot**. Against the QM35825 controller running alone it caught 41
control messages and 0 polls. Fast RX mode caught the poll in 40 of 42 rounds.

That gap produced two false conclusions: that a controller alone sends only its
control message, and that the decode failures start only when a controlee joins. In
fact the controller polls every round. With a controlee present there are frames at
4–10 ms as well, and the single-shot listener catches whichever one it re-arms in
time for, one per round. Use fast RX mode (`4_uwb_capture.py`,
`6_sniffer_listener_fast.py`) for anything timing-related.

### 8.9 A dongle that hears nothing is just listening to quiet air — wrong

`6_sniffer_listener_fast.py` and `7_sniffer_decoder.py` used to start fast RX mode
once and read for ever. Two failures followed on the same machine, both with a FiRa
session of 30 messages per second on air at -77 dBm:

- 2026-12-28: a decoder running since boot had received nothing in 5 h.
- 2026-12-29: a decoder started 5 min after boot was down to 27 % of the messages
  after 4 min. Ranging rounds were cut short or missing altogether. RSSI, noise floor
  and frequency offset were the same as in a healthy capture.

**The cause is a change of temperature.** The dongle calibrates its receiver when it is
reset, and loses frames once it has warmed up or cooled down from there. Both failures
started within minutes of the machine being switched on after at least a night off. To reproduce
them the chip spent 3 min without receiving, was armed once, and the controller logged
every round it ran:

| Run | Chip before | Messages per second after arming |
|---|---|---|
| 1 | held in reset | 27 (0–10 s), 5 (10–20 s), 0 (20–50 s) |
| 2 | idle, not in reset | 28 (0–4 s), 29 (4–8 s), 25 (8–12 s), 16 (12–17 s), 2 (17–21 s) |

So the reset itself is not to blame. Run 2 was reset at 33 s, heard 30 per second again
and started to lose messages once more at 85 s, still warming up. A dongle that had
been receiving for a while before it was armed heard 94–101 % for 9 min.

The chip does not report its temperature, so this is inferred. Its crystal agrees: it
ran 1.9 ppm slow against the controller in the first seconds of run 1, and 3.5 to
3.7 ppm slow in all the captures of a warm dongle.

What does and does not help:

- Only a hard reset brings it back. Stopping and starting fast RX mode, also with
  `CFG_RX_MODE` and `CFG_RANGING_APP` in between, answers `UCI_STATUS_OK` and leaves
  it at 0 messages.
- The dongle does not report any of this. It keeps answering commands, and while fast
  RX mode is active it refuses `CFG_RX_MODE` with status `0xA5`, which is not in
  `EnumUciStatus`.
- `hard_reset()` used to take 200 ms of fixed waits. A 10 ms pulse and waiting for the
  reboot notification, which comes after 7 ms, brings reset, configuration and start
  down to 32 ms (12 of 12 worked, and as many with 2 ms and 0.5 ms pulses).

So `SnifferDevice.sniffer_fast_rx_notifications()` resets the dongle every 5 s, after
20 ms of quiet air. A FiRa round leaves 188 ms, so no message is lost. If there is no
such gap within 1 s it resets anyway.

Checked from the same cold start: in 150 s and 28 resets, `7_sniffer_decoder.py` heard
750 of 750 control messages and 727 of 750 polls, as many as a warm dongle. The
controlee was off in that test, so there were only two messages per round. With it on,
another cold start gave 96 to 98 % of all six messages in every 10 s of the first 90.

**Only fast RX mode does this.** The single-shot mode of `1_sniffer_listener.py`, one
`START_RX_MODE` per frame, does not need the resets. The original script from
`python-sniffer` was run from the same cold start, with a single reset at the beginning:

| Run | Traffic | Heard |
|---|---|---|
| 30 s | 1 frame per round within its reach | 149 of 150 |
| 90 s | 2 frames per round within its reach | 876 of 900 |
| 90 s | 2 frames per round within its reach | 891 of 900 |

Fast RX mode, armed once from the same start 5 min later, was down to 9 per second
after 20 s and then to 0. One earlier run of a separate test script did go silent in
single-shot mode after 5 s, until a hard reset. It was not reproduced or explained.
Single-shot mode still misses most of a round (§8.8), so it is not a way around this.

What that means for the official Forthink tools:

- `python-sniffer`, where this repository comes from, has no fast RX mode, so it is not
  affected.
- `uwb-sniffer-wireshark` 0.0.3 uses it. It resets only after 5 empty 3 s reads in a
  row, and any message restarts that count. A deaf dongle comes back after 15 s, one
  that loses part of the messages does not. Read from its bytecode, not measured.
- `forthink_uwb_sniffer_tool` 1.0.6 uses it in IEEE mode, and resets after 1000 empty
  reads of 2 ms in a row. FiRa and CCC mode use the ranging sequence instead, which was
  not measured. Read from its bytecode too.

What was suspected first, and ruled out:

- **Silence.** A dongle armed once, with the controller switched off and on again,
  heard the first frames after 41 s, 53 s, 8 min and 33 min.
- **A slow reader.** The dongle queues about 50 notifications. After 5 s and 60 s
  without reading them it carried on at full rate.
- **The RX timeout in `CFG_RX_MODE`.** With 50 ms, reception continues across the
  190 ms gaps between ranging rounds.

### 8.10 Small ones

- **No traffic in the room at first.** An initial full sweep — 4 channels × 16
  preamble codes × 2 SFDs — returned nothing at all, which is indistinguishable from
  a broken implementation. Offline tests carried the confidence until a real
  transmitter appeared; build them first.
- **`tshark` field names use hyphens**, not underscores: `wpan-tap.rss`, not
  `wpan_tap.rss`. The wrong name fails with "Some fields aren't valid".
- **`tshark` formats `wpan.frame_type` as `0x0001`**, not `0x1`. Compare numerically.
- **`tshark` formats floats with the locale decimal separator** (`-82,25` here), so
  parse with `.replace(',', '.')` before `float()`.
- **A hand-written test frame had its FCF bytes reversed** (`88 41` instead of
  `41 88`) and dissected as a Beacon. FCF is little-endian; a malformed fixture looks
  exactly like a broken writer.
- **Backgrounding a command piped into `tail` hides all progress** until it exits,
  which is unhelpful for a multi-minute sweep.

---

## 9. Environment

- `libft4222.so` must be installed system-wide (`/usr/lib`); the `ft4222` Python
  package only wraps it. From
  [ftdichip D2XX](https://ftdichip.com/drivers/d2xx-drivers/).
- No root needed with a udev rule for `0403:601c`:
  ```
  SUBSYSTEM=="usb", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="601c", MODE="0666"
  ```
- Python ≤3.13 — `ft4222` has no cp314 wheel. 3.11 matches the vendor's own build.
- The dongle presents **two** FTDI interfaces: `FT4222 A` (SPI) and `FT4222 B`
  (GPIO), at consecutive `location` values. The code opens A and A+1.

---

## 10. Open questions

- What exactly drifts with temperature (§8.9)? And does the ranging sequence mode
  (`SNIFFER_START_RANGING`) suffer from it too? It was not measured.
- What do radio presets **0x00** and **0x02** configure? Both fail every frame of a
  channel 9 / code 10 / SFD 2 / 6.81 Mbps BPRF transmitter, so not the same profile
  with an STS (§7.3). A different data rate or PHR mode is the likely difference. If
  either is extended PHR, §7.2 might be solvable.
- What is the 49-byte controlee frame in slot 5 of a deferred DS-TWR round (§6.2)?
  The result report is a guess.
- Does the QM35825 accept SP0 once a PDoA-mode-1 antenna set is loaded (§7.3)? If
  so, the ranging frames would carry a PHR and payload the dongle can decode.
- Can a full radio configuration be written directly
  (`SNIFFER_STORE_RADIO_SETTINGS_OID = 0x10`), rather than picking a preset? The
  vendor GUI exposes preamble length, data rate and PRF, so some path exists.
- Unidentified notification bytes at offsets 11–14 and 39–42.
- Semantics of `timestamp_low` as a standalone 32-bit field (§3.3).
- `SNIFFER_GET_CIR_OID = 0x37` is defined but unused here; the GUI plots channel
  impulse response, so the command shape is presumably recoverable the same way.
- A `--scan` mode folding `5_phy_probe.py`'s sweep into the capture tool.
