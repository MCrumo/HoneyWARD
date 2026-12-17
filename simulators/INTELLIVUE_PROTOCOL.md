# Philips IntelliVue Data Export over MIB/RS232: implementation notes

Specification used by `intellivue_proto.py`, `intellivue_sim.py` (monitor) and `phantom_consumer.py --mode intellivue` (client). It was extracted from the OpenICE source (mdpnp/mdpnp, BSD-2, `org.mdpnp.devices.philips.intellivue` and `interop-lab/demo-devices`) and cross-checked against VSCaptureMP (fork `BySlin/VSCaptureMP`, since the original repository returns 404).

The association request that `intellivue_proto.aarq()` builds is byte-identical to VSCaptureMP's hard-coded request, and the frame checksum reproduces OpenICE's unit-test vectors (see the test list at the end). Anything not read in code is marked **[inferred]**. All integers are big-endian.

## 1. RS232 transport
- **Line:** 115200 baud, 8N1, no flow control. The Digi port must be set to 115200: in `accns.json` this is `"baudrate": "115200"`, a string; an integer is silently ignored.
- **Frame:** `C0 | 11 01 | LEN(u16, user data only) | user data | FCS_lo FCS_hi | C1`. The receiver rejects a protocol id other than 0x11 or a message type other than 0x01.
- **Escaping:** applied to every byte between BOF and EOF, FCS included. 0xC0, 0xC1 and 0x7D become `7D, byte^0x20`. `7D C1` aborts the frame.
- **FCS:** PPP FCS-16 / CRC-16/X-25 (reflected polynomial 0x8408, init 0xFFFF, complemented), computed over `11 01 LEN` plus the user data, sent low byte first.
- The user data is the same as the UDP payload on the LAN interface (ports 24005/24105).

## 2. Association layer
The first byte of the user data selects the message: 0xE1 is Data Export; otherwise it is the SPDU type.

| SPDU | Value |
|---|---|
| Connect (AARQ) | 0x0D |
| Accept (AARE) | 0x0E |
| Refuse | 0x0C |
| Finish (RLRQ) | 0x09 |
| Disconnect (RLRE) | 0x0A |
| Abort | 0x19 |

- **Layout:** `SPDU | LI | session PIs | C1 LI | presentation header | ASN.1 length + MDSEUserInfoStd | trailer`. The presentation headers are fixed byte arrays.
- **User info:**
  - protocol version 0x80000000, nomenclature version 0x40000000;
  - system type: client 0x80000000, server 0x00800000;
  - start-up mode 0x20000000;
  - supported profiles: PollProfileSupport (minimum poll period in 125 µs ticks, MTUs, options 0x60000000, extensions 0x8E000000) and MdibObjectSupport.
- **The monitor's AARE** uses system type server, a minimum poll period of 500 ms and an MTU of 1456 (216 bytes). OpenICE's own acceptor sends system type *client* and 60 s; this is a quirk of that code.
- **Release and abort:** the receiver of a Finish answers with a Disconnect. RLRQ, RLRE and Abort match VSCaptureMP byte for byte.

## 3. Data Export
- **Headers:**
  - `SPpdu`: `E1 00 | ctx`. OpenICE sends 0 and VSCaptureMP sends 2; this implementation sends 2 [inferred: real monitors].
  - `ROapdus`: `ro_type | len`, where `ro_type` is 1 ROIV, 2 RORS, 3 ROER or 5 RORLS.
  - ROIV/RORS: `invoke | command | len | body`.
  - RORLS adds `state, count` in front.
- **Commands:** 0 event report, 1 confirmed event report, 3 get, 5 confirmed set, 7 confirmed action.
- **MDS Create (monitor → client)**, a confirmed event report:
  - body: `MOI(MDS) | event time | 0x0D06 | len | MOI | AttributeList`;
  - attributes sent: system model 0x0928 (two VariableLabels: vendor and model), bed label 0x091E (UTF-16), production specification 0x092D (serial number), absolute time 0x0987 (BCD) and relative time 0x098F;
  - the client confirms with an RORS (command 1) that echoes the MOI with event type 0x0D06 and an empty body.
- **Polls**, always addressed to MOI MDS `00 21 00 00 00 00` with scope 0:
  - single poll 0x0C16, arguments `poll no. | Type(1, class) | attribute group`;
  - extended poll 0xF13B, the same arguments plus an AttributeList that may hold `NOM_ATTR_TIME_PD_POLL` 0xF13E (stream for this period).
- **Classes polled:** numerics 0x0006, demographics 0x002A (group 0x0807), alarm monitor 0x0036 (group 0x0811, used as a keep-alive).
- **Poll result:**
  - header: `RORS | MOI(MDS) | action | len | poll no. | [sequence no., extended only] | relative time | absolute time | Type | group | PollInfoList`;
  - nesting: `PollInfoList = count len {context count len {handle AttributeList}*}*`.
- **Streaming:** periodic results are sent as plain RORS reusing the poll's invoke id, once per second in this simulator (OpenICE's simulated oximeter uses 334 ms) [inferred: real monitors use RORLS for these].

## 4. Attributes and codes
- **Numeric value:** `NOM_ATTR_NU_VAL_OBS` 0x0950 = `physio id | state | unit | FLOAT`. NBP uses the compound value `NOM_ATTR_NU_CMPD_VAL_OBS` 0x094B (a list of three) [inferred].
- **Other numeric attributes:** handle 0x0921, label TextId 0x0924, absolute time stamp 0x0990.
- **FLOAT:** signed int8 exponent followed by a signed 24-bit mantissa. 72 is `00 00 00 48`; 36.8 is `FF 00 01 70`.
- **Physio IDs and units:**

| Parameter | Physio ID | Unit |
|---|---|---|
| Heart rate | 0x4182 | bpm 0x0AA0 |
| SpO2 | 0x4BB8 | % 0x0220 |
| Pulse rate (pleth) | 0x4822 | bpm 0x0AA0 |
| Respiratory rate | 0x500A | rpm 0x0AE0 |
| Temperature | 0x4B48 | °C 0x17A0 |
| NBP systolic / diastolic / mean | 0x4A05 / 0x4A06 / 0x4A07 | mmHg 0x0F20 |

- **Demographics:**
  - given name 0x095D, family name 0x095C, patient ID 0x095A (strings: `u16 length` followed by UTF-16BE, no BOM);
  - date of birth 0x0958 (BCD);
  - sex 0x0961 (1 male, 2 female);
  - height 0x09DC and weight 0x09DF (FLOAT followed by the unit: cm 0x0511, kg 0x06C3);
  - demographic state 0x0957 (2 admitted) and patient type 0x0962 (1 adult).

## 5. Timing
- **Client (OpenICE):**
  - sends an AARQ every 2 s while negotiating;
  - re-associates after 5 s of silence;
  - sends a keep-alive when idle for 4 s;
  - repeats the 600-second extended poll every 9 minutes.
- **Monitor side** [inferred]: drops the association after about 10 s without traffic (the same rule as the client's timeout for a 500 ms minimum poll period).
- **The phantom consumer** additionally polls the demographics every 5 minutes (a choice, not documented anywhere), and backs off its AARQs from 2 s up to 30 s when nobody answers.

## 6. Verification
`intellivue_proto.py` was checked against the vectors extracted from OpenICE and VSCaptureMP:
- AARQ identical to VSCaptureMP;
- AARE, RLRQ, RLRE and Abort byte-identical;
- framed RLRQ with FCS 0x0841 and framed keep-alive with FCS 0x9D4D;
- extended poll request;
- deframe round trip, detection of a corrupted frame, poll-result round trip, FLOAT 36.8.

The monitor and the client were then run through a local bridge, and through the emulated Digi on port 4.

Nothing here was compared with a real monitor. The decoding is our own, so an error common to our encoder and decoder would not show up. A check against an independent decoder (OpenICE's Java parser or VSCaptureMP) remains to be done.
