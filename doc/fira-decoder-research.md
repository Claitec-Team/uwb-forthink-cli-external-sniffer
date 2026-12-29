# FiRa message decoder: research notes

Working notes from adding `apps/sniffer/7_sniffer_decoder.py` and
`middleware/Sniffer/FiraDecoder.py`, which print one line per UWB message of a FiRa
ranging session.

Established on 2026-10-21 with the Forthink sniffer, a QM35825DK controller (remote
Raspberry Pi, `fira_360_aoa` / `run_fira_twr`) and a QM33120 controlee (UCI/MAC 2.0.0,
`run_fira_twr`), channel 9, preamble 10, SFD 2, session id 42, one-to-many DS-TWR.

Conclusions are marked **verified on hardware**, **verified offline** or **unverified**.

The FiRa MAC specification is licensed and confidential. This document and the code
contain only observations, no specification text and no reference test vectors. The
Static STS root key, KDF labels and digest encoding are kept out of the repository, in
the git-ignored `middleware/Sniffer/fira_static_sts_spec.py` (see section 3).

---

## 1. Summary

- **Message type** is known for every frame, including the STS-only SP3 ranging frames,
  from the slot a frame occupies in the deferred DS-TWR round. No key is needed.
  **Verified on hardware.**
- **Clear header fields** (session id, per-slot STS index, destination) are read
  directly, because Static STS does not encrypt the vendor header IE. **Verified on
  hardware.**
- **Static STS key derivation** is implemented and correct: it reproduces the
  specification's own reference values, and the `phyStsIndexInit` it computes for
  session 42 equals the STS index the QM35825 puts on air. **Verified offline and on
  hardware.**
- **Payload decryption of the SP0 frames works.** CONTROL frames from the controller
  and a RESULT frame from the controlee decrypt, and the RESULT gives a distance of
  2.351 m. **Verified on hardware.** Three things were needed:
  1. strip the 2 byte IEEE 802.15.4 CRC-16 FCS that the Forthink sniffer leaves at the
     end of `rx.payload` (it shifted the ciphertext/tag boundary and broke every tag);
  2. use the **sender's short MAC address, left-padded with zeros**, as the nonce
     source address (`0x0000000000000003` for a controlee with `--mac '00:03'`);
  3. derive the payload key with cryptoStsIndex **0** for every slot of the round,
     and put the frame's **slot index** only in the nonce.
- **SP0 ranging sessions cannot be started** on either chip, so SP0 traffic cannot be
  produced on this bench other than as the control, report and result frames inside an
  SP3 session.

---

## 2. What the tool prints

```bash
python apps/sniffer/7_sniffer_decoder.py --channel 9 --preamble 10 --sfd 2
python apps/sniffer/7_sniffer_decoder.py --decrypt --session-id 42 --multi-node 1
```

One line per received frame: running number, round, slot, type, sender (`ctrl` or
`clee`), RSSI, length, session id, STS index, and either decoded fields, `STS-only`
(SP3 frames, no payload) or `enc` (SP0 payload not decrypted).

### 2.1 Slot layout of the deferred DS-TWR round

| Slot | Message | Frame | Sender | `phyStsIndex` delta |
|------|---------|-------|--------|---------------------|
| 0 | CONTROL | SP0, encrypted payload | controller | 0 |
| 1 | POLL | SP3, STS only | controller | +4 |
| 2 | RESPONSE | SP3, STS only | controlee | |
| 3 | FINAL | SP3, STS only | controller | |
| 4 | REPORT | SP0, encrypted payload | controller | |
| 5 | RESULT | SP0, encrypted payload | controlee | +5 |

The `phyStsIndex` advances by 100 (`0x64`) from one round to the next, and is not reset
per round. SP3 frames have no PHR and no payload, so the tool places them by device
timestamp. Rounds are separated by a device-time gap larger than eight slots.

### 2.2 Frame format of the SP0 frames (verified on hardware)

An SP0 frame is an IEEE 802.15.4 data frame:

- frame control `49 2b`: data, security enabled, sequence number suppressed, IE present,
  short destination, frame version 2, no source address;
- destination short address (2 bytes, little endian);
- auxiliary security header `26`: security level 6 (ENC-MIC-64), implicit key, frame
  counter suppressed (one byte);
- vendor header IE: header `13 00`, OUI `ff 18 5a`, 8 bytes of padding `08`, session id
  (4 bytes, little endian), STS index (4 bytes, little endian);
- header termination IE `00 3f`;
- encrypted payload, then an 8 byte authentication tag.

The Forthink sniffer reports the frame as 67 bytes, but the last 2 bytes are the
IEEE 802.15.4 CRC-16 FCS appended by the radio. The actual MAC frame is 65 bytes: a
28 byte header, 29 bytes of encrypted payload and an 8 byte CCM\* authentication tag.

### 2.3 Message ids

`0x0` POLL (RIM), `0x1` RESPONSE (RRM), `0x2` FINAL (RFM), `0x3` CONTROL, `0x4` REPORT
(measurement report), `0x5` RESULT (ranging result report), `0x6` CONTROL-UPDATE,
`0x7` OWR, `0x8` DATA. The CONTROL and RESULT parsers are **verified on hardware** (a
RESULT with a ToF of 501 ticks, 2.351 m). The REPORT parser is verified against the
specification's example only, because the capture holds no REPORT frame.

---

## 3. Static STS key derivation

In Static STS mode there is no secret. The session key is a published constant and every
other key is derived from it and the session configuration, so a passive listener that
is told the configuration can recompute the keys. This is not an attack on the
encryption: Static STS exists for cheap interoperability and fast resynchronisation, not
confidentiality. It is the approach chosen with the user after a brute-force parameter
sweep was abandoned.

Derivation, implemented in `FiraDecoder.StaticStsKeys` with AES-CMAC in NIST SP 800-108
counter mode (`cryptography` package). The root key, the KDF labels and the digest
encoding come from the specification and live in the git-ignored
`middleware/Sniffer/fira_static_sts_spec.py`; `fira_static_sts_spec.example.py` is the
template to fill in.

1. configuration digest over the session configuration;
2. data protection key from the Static STS root key and the digest;
3. `phyStsIndexInit` from the data protection key and the digest;
4. payload key from the data protection key, the digest and a 4 byte
   cryptoStsIndex. The firmware uses index 0 (the round's first slot) for every frame
   of the round; see section 4.

Evidence:

- steps 1 to 4 reproduce the specification's reference values and decrypt its reference
  control frame (**verified offline**);
- the computed `phyStsIndexInit` for session 42 is `0x57bbcf97`, which is the STS index
  of the first frame the QM35825 transmits (**verified on hardware**). This confirms the
  digest and the data protection key against real devices.

The payload key (step 4) with index 0 is confirmed on hardware: for session 42 it is
`08153a6b42c63a52b07883143c7151a3`, and it decrypts both slot 0 and slot 5 frames.

Defaults in `FiraSessionParams` match `fira_360_aoa` / `run_fira_twr`: session 42,
channel 9, preamble 10, SFD 2, RFRAME config 3, Static STS, one-to-many DS-TWR
(deferred), slot 2400 RSTU.

---

## 4. The CCM\* nonce (solved)

The AEAD is AES-CCM\* with an 8 byte tag. The nonce is 13 bytes:
`source_addr(8) | cryptoStsIndex(4) | securityLevel(1)`, all big endian, with security
level `0x06`. The authenticated data is the complete MAC header (the first 28 bytes of
the MAC frame, before the encrypted payload). **Verified on hardware.**

- **Source address:** the sender's short MAC address (the session's
  `DEVICE_MAC_ADDRESS`), left-padded with zeros to 8 bytes. The controller in the
  capture used the default `00:00`, so its nonce address is all zeros; the controlee
  used `00:03`, and its RESULT frame only verifies with `0x0000000000000003`.
- **Nonce counter:** the frame's slot index in the round (0 for CONTROL, 5 for RESULT).
- **Payload key:** derived with cryptoStsIndex 0 for every slot. A slot 5 RESULT frame
  verifies with key index 0 and nonce counter 5, and with no other pair in 0..63.

The captured frames do not distinguish "index of the round's first slot" from "always 0",
because the index resets every round in Static STS (section 4.1).

### 4.1 The cryptoStsIndex resets every round (verified on hardware)

An earlier session concluded that the firmware does not reset the counter per round,
because the control message's ciphertext differed between rounds. **That was wrong.**
Comparing the control frame over many rounds:

- the first 29 of its 31 ciphertext bytes are identical in every round;
- only the last 2 ciphertext bytes change (a per-round field in the control message),
  plus the tag, because the STS index inside the authenticated header changes.

In a counter-mode cipher a changing key or nonce would change every byte. So the key and
the nonce counter are constant for a slot and the cryptoStsIndex is the slot index,
reset each round, as the specification states for Static STS. The tool's default
`--counter-mode` is now `per-round` (commit `c5f1e9d`).

The capture used here starts at the session's first message (its STS index equals
`phyStsIndexInit`), so the control slot's counter is 0 in every round, including the very
first one. Restarting the devices to get a known first counter therefore adds nothing.

### 4.2 The FCS trap

All earlier decryption attempts failed because the Forthink sniffer's `rx.payload`
includes the 2 byte IEEE 802.15.4 CRC-16 FCS. The 67 byte payload is actually 65 bytes
of MAC frame plus 2 bytes of FCS. With the FCS included, the ciphertext/tag boundary
shifts by 2 bytes, the tag is wrong, and every address and nonce variant fails.

Evidence that exposed this:

- the first 29 of the 31 "ciphertext" bytes were identical across rounds (section 4.1);
  with a 29 byte ciphertext (after stripping the FCS), all ciphertext bytes are identical,
  as expected for a constant key and nonce, and the "2 changing bytes" are the first 2
  bytes of the authentication tag, which changes because the STS index in the AAD differs;
- computing CRC-16/KERMIT (the 802.15.4 FCS) over the first 65 bytes yields the last 2 bytes of the
  67 byte payload, confirming them as the FCS.

After stripping the FCS, the CONTROL frame decrypts with the controller's address
(`0x0000`) and counter 0. The RESULT frame additionally needed the key/nonce split above.

### 4.3 Historical: where the address was sought

Before the FCS was identified, the following were tested and failed. With the FCS still
in the ciphertext no candidate could verify, so none of these results says anything
about the address:

- short MAC addresses of both devices in every byte layout;
- the destination address from the frame header;
- VENDOR_ID/STATIC_STS_IV combinations and permutations;
- all 2^32 values in five 4 byte windows of the 8 byte address (AES-NI brute-force);
- all 8! permutations of {0x01..0x08};
- modified key derivation with vupper64 in the config digest;
- every ordering of the three nonce fields.

---

## 5. SP0 sessions cannot be started

The idea was to see SP0 data frames in a session of their own, using an antenna set
configured for PDoA mode 1.

- Both the QM35825 and the QM33120 move a session to Idle with `ErrorInvalidRFrameConfig`
  (`0x25`) when `RFRAME_CONFIG=0` is requested. Tried variants: default STS segments,
  `--nb-sts-segments 0`, single-sided deferred and non-deferred rounds, `--sts dyn`,
  `--sfd 0`. The sniffer heard no frame.
- On the QM35825 the result is the same with the stock `ant_set0` and with a custom
  dual-receiver `ant_set1` (`rx_ants` 0xFF0100, two antennas, pairs enabled). The
  antenna set is not the cause; the firmware refuses SP0 itself. The calibration was
  backed up (`get_cal -fa all`), `ant_set1` was restored, and the diff against the
  backup was empty.
- `send_calset`, which the help text of the earlier `run_fira_twr_sp0` script mentions,
  does not exist in the SDK. That script and `fira_sp0_data` exist only in the git
  history of the `SP0_tests` branch of qm35-sdk. There is no PDoA mode key in the
  calibration (`set_cal -l` lists only `ant_set*`, `ant_pair*`, `pdoa_lut*`), and
  `set_cal` takes integers (little-endian packed for 24 bit fields), not `00:01:ff`.
- A QM33120 controlee also rejects SP0, so a two-sided SP0 run is not possible with
  this bench.

SP0 would need different firmware or a vendor-supplied SP0 / PDoA-1 configuration.

---

## 6. Other transmitters

- **STM32H5 project (`~/aio/stm32h5`).** It drives the QM35 over SPI, so the FiRa MAC and
  the nonce stay in the QM firmware. It sends the same frames the sniffer already sees.
- **DW3000 driver SDK (`~/aio/qm33/DW3_QM33_SDK/Drivers/API`).** It has no FiRa MAC. It
  provides `dwt_do_aes`, `dwt_configure_aes`, `dwt_configurestskey` /
  `dwt_configurestsiv` and the STS modes OFF, 1, 2, ND and SDC, which is enough raw
  material to build SP0 data frames, but its 802.15.4 helper is a fixed SS-TWR AES
  header with no information elements. The vendor header IE, the termination IE, the
  session id and the STS index would all have to be written from scratch. Not tried.

---

## 7. Wrong turns

- **Brute-force parameter sweeps.** Trying many parameter combinations against a captured
  frame to find one that decrypts it was stopped by a safety classifier, twice, even on
  the user's own devices. The approach was dropped for deterministic derivation from
  known parameters plus a handful of documented unknowns.
- **A search that never tried the real value.** An early digest search only tried RFRAME
  config 0 and 1, never 3, which is what the session uses, and looked like a
  cryptographic failure.
- **Retyped hex.** A hand-typed copy of the specification's frame had one padding byte
  too many, which made the header parser return a wrong header length and look like a
  module bug. Read frames from capture files instead of retyping them.
- **The counter conclusion in section 4.1.** An inference from ciphertext that differed
  between rounds, made without checking which bytes differed.
- **The FCS in `rx.payload`.** The Forthink sniffer includes the 2 byte CRC-16 FCS at the
  end of `rx.payload`. Every decryption attempt used 2 extra bytes as ciphertext, shifting
  the tag. This was the root cause of all tag-verification failures, and was found only
  after a full 2^32 AES-NI brute-force and an exhaustive permutation search, by computing
  CRC-16 over the frame and noticing the last 2 bytes matched.
- **"The nonce address is all zeros."** Concluded from the CONTROL frame alone, whose
  sender happened to have short MAC `0x0000`. The controlee's RESULT frame showed that
  the address is the sender's short MAC, and that the payload key does not follow the
  slot index. Check a conclusion against frames from both devices.
- **`cryptography` in a uv venv.** `.venv` has no pip; install with
  `uv pip install --python .venv/bin/python cryptography`. `requirements.txt` is UTF-16
  little endian with CRLF line endings.
- **zsh.** A bare `======` line runs as a command, `$VAR` lists do not word-split (use
  `${=VAR}`), and `read -d ''` in a `while` loop misbehaves in the harness shell, so
  PDF conversion was done with a bash script.

---

## 8. Reproducing

Controlled run with known MAC addresses (controller `00:a1` on the QM35825, controlee
`00:c2` on the QM33120), sniffer started first so the session's first frame is captured:

```bash
python apps/sniffer/4_uwb_capture.py --channel 9 --preamble 10 --sfd 2 > capture.txt &
ssh qm35825-wifi "... fira_360_aoa -r -t 10 --node onetomany --mac '00:a1' --dest-mac \"['00:c2']\""
run_fira_twr -p /dev/ttyACM0 --controlee --node onetomany --mac '00:c2' --dest-mac "['00:a1']"
```

Then group the frames of `capture.txt` by round and compare the 67 byte control frames.

To decode live, pass the short MACs if they differ from the `00:00` / `00:01` defaults:

```bash
python apps/sniffer/7_sniffer_decoder.py --decrypt --session-id 42 --multi-node 1 \
    --controller-src 0x00a1 --controlee-src 0x00c2
```
