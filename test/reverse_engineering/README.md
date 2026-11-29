# reverse_engineering - a high speed DAQ capture and signal analysis suite

This suite has two parts. The first is an ESP32 DAQ node. It gets a capture at a high rate from an
external instrument, with a trigger or with no trigger. It streams the capture over WiFi, in a compact binary frame
that describes itself. The second is a Python engine. It turns the result into leakage and attack
analytics, across four attack families that are really different:

- The _statistical_ attacks need many aligned traces: TVLA leakage detection, SNR points of interest, and
  a streaming Correlation Power Analysis (CPA) against an AES-128 target.
- The _structural_ attack needs only ONE trace: Simple Power Analysis (SPA). It reads a secret directly
  from the shape of one trace. That includes the places where a trace goes quiet. Quiet also has a
  pattern: when the burst of an operation is not there, that tells as much as when it is there.
- The attack _with a profile_ does one expensive characterization pass first. After that, it needs only a few
  live traces (template attacks).
- The last attack needs no probe, no amplifier and no ADC at all: only a stopwatch and a socket (timing
  side channels).

See "SPA on one trace" below. It is the most important attack to learn early, because it makes
constant-time code necessary. The timing section below makes the same point from a completely
different direction, with no analog signal.

The same pipeline (probe -> amplifier -> DAQ -> capture window -> network) applies to three areas. They
are side-channel analysis (below), tests that do not damage the part, and general hardware reverse
engineering. A test that does not damage the part is the capture of ultrasonic, eddy current or acoustic
emission transients.
Hardware reverse engineering is a bus or signal capture, in a frame around an external trigger. No part
before the AES hypothesis stage on the Python side is specific to SCA.

**Authorized use only.** This project does not support side-channel analysis of a device that you do not
own. It also does not support it on a device that you have no explicit written permission to test. This suite is for security research,
hardware evaluation labs, CTF and educational use, and authorized red team work. It is also for correct
hardware research: interoperability, and clean room engineering against a competitor product. That is the
characterization of the physical behavior of a part, and not a copy of the protected implementation of
another person.

All of that work must be on hardware that you own, or that you have permission to test. That is the same
position as published academic SCA tooling (ChipWhisperer, `Riscure Inspector`), and as the TVLA/ISO-17825
leakage assessment method that it implements.

One design goal is a **low cost platform to teach in a school cyber range**. An ESP32 and a standard ADC
front end cost a small part of a commercial SCA rig. Or use only a lab bench scope that you already have.
Run it against weak crypto with no protection, for example a bare AES implementation with no mask and no
hiding countermeasure. That teaches _why_ constant-time and masked implementations exist.

Students see a real key come out of a real power or EM trace, and do not only trust that the
vulnerability exists. That is the same spirit as the rest of this library (say hi to Squirty in the root
documentation). It is easy enough for a motivated young person to get a real result on real hardware. It
is also strict enough to be the exact tool that a working security engineer uses later.

## Architecture

```
NF/EM probe or          conditioning        ADC / oscilloscope       ESP32 DAQ node        WiFi        Python engine
current shunt      -->  amplifier      -->  (the three front     -->  (this firmware)  -->        -->  (dpa_cpa_*.py)
                         (AC-coupled,         ends below)
                          fixed or VGA)
```

There are three firmware front ends that you can select, and one wire protocol
(`include/daq_protocol.h`). See the top comment of `src/main.cpp` for the full picture.

**The firmware does not build with the current library.** `src/main.cpp` uses `protocore_client_*`,
`protocore_dma_*`, `protocore_ntp_*` and `protocore_pq_*` functions, which the library does not have. The
Python engine and its tests do not need the firmware, and they run.

- **`daq_scpi_scope`** (default). This is the realistic case for most labs. The "high speed DAQ" is a
  real oscilloscope. Its output is the answer of `:WAVeform:DATA?` over SCPI, with or without the trigger of
  the scope itself.

    The firmware is a SCPI **controller**. It opens a TCP connection to the
    SCPI-RAW socket of the scope (port 5025, on almost each modern bench). It drives it with the codec of
    `services/instrumentation/scpi`.

    It needs no local ring buffer, because the scope already did its own pre-trigger and post-trigger
    acquisition.

- **`daq_adc_dma`**. The bare metal case, for a bench with no scope. An external ADC is behind an FPGA/CPLD
  burst capture front end. The ADC can be an AD9226 (12-bit, 65 MSPS, one channel) or an AD9238 (12-bit,
  20-65 MSPS, two channels). See `adc_profiles.h` for others. That front end sends a triggered burst to the node over SPI
  or UART DMA.

    The burst goes through the DMA lane of the preempt work queue (`server/core/preempt_queue`), safe for an
    ISR, to `server/signaling/trace_capture`. That holds a pre-trigger ring of some milliseconds, and sends
    the whole pre-trigger and post-trigger window at the moment of a trigger.

    `server/peripherals/ad9238` starts the SPI _configuration_ port of the AD9238, over the real Arduino SPI
    library, with a write and read-back self-test at boot. That port controls power-down, output format and
    test pattern. It is not the sample data path, which is only parallel, and which an MCU cannot read at
    these rates.

- **`daq_adc_audio`**. No external ADC chip at all. It uses the built-in ADC of the ESP32, which reads a
  $1-2 `piezo` disc or electret microphone again and again with `analogRead()` (`AUDIO_ADC_PIN`, default GPIO34; the
  `DAQ_ADC_INTERNAL_AUDIO` profile of `adc_profiles.h`). It still gives the samples to the same window
  assembler of `server/signaling/trace_capture` as the DMA front end above. But a poll task at a fixed rate gives
  them one sample at a time, and not as a DMA burst. The reason is that there is no external peripheral.

    A rolling RMS envelope over the last `AUDIO_RMS_WINDOW` samples arms the trigger when the input goes
    `AUDIO_TRIGGER_MARGIN_CODES` above an ambient level that the code tracks slowly. Thus "capture what
    occurred when you made a sound" needs no external trigger wire. Acoustic leakage in the audio band (coil
    noise, capacitor and relay clicks) is a real, published side channel: Genkin, Shamir & Tromer, _RSA Key
    Extraction via Low-Bandwidth Acoustic Cryptanalysis_ (CRYPTO 2014).

Build each with PlatformIO from this directory:

```sh
DAQ_WIFI_SSID='your-ssid' DAQ_WIFI_PASS='your-pass' \
  DAQ_SCOPE_HOST='192.168.1.60' DAQ_ANALYSIS_HOST='192.168.1.50' \
  pio run -e daq_scpi_scope -t upload --upload-port COM7

# free-run variant - no scope trigger armed ("the output of an oscope ... without triggering")
pio run -e daq_scpi_scope_freerun -t upload --upload-port COM7

# bare-metal ADC front end (AD9238 by default; -DDAQ_ADC_PROFILE=DAQ_ADC_AD9226 for the single-
# channel, no-SPI part)
DAQ_WIFI_SSID='your-ssid' DAQ_WIFI_PASS='your-pass' DAQ_ANALYSIS_HOST='192.168.1.50' \
  pio run -e daq_adc_dma -t upload --upload-port COM7

# audio-band acoustic front end - the ESP32's own built-in ADC, no external chip needed
DAQ_WIFI_SSID='your-ssid' DAQ_WIFI_PASS='your-pass' DAQ_ANALYSIS_HOST='192.168.1.50' \
  pio run -e daq_adc_audio -t upload --upload-port COM7
```

`daq_adc_dma` runs on the DMA **simulator** of MMgr (`PROTOCORE_DMA_SIMULATE=1`, the default). A real
SPI/UART backend behind the `mmgr_praet_hw_*` hooks must have a hardware verification before the library
uses it. That is the rule of this project to test on hardware (see `docs/KNOWN_LIMITATIONS.md`). The DMA
-> preempt queue -> trace capture -> network pipeline above it is real. It runs in the same way with a
real backend, and nothing in this firmware changes.

### Analog front end

```
NF/EM probe or shunt --> conditioning amp (fixed or VGA gain, AC-coupled) --> ADC / scope input
```

Connect the amplifier output to the ADC through a capacitor (AC coupling). Thus the input range of the ADC
holds the swing of the signal around 0 V. A DC bias then does not take part of the full scale.

If the amplifier is a VGA with digital control, connect its gain control to the `daq_set_frontend_gain_db()`
weak hook of `main.cpp`. ADI's AD8331/AD8332 is the common VGA with an AD9226/AD9238 front end in
reference designs. Put the applied gain into `FRONTEND_GAIN_LINEAR`. Thus the network engine sees physical
volts at a known gain, and not raw codes at an unknown gain.

## Wire protocol

`include/daq_protocol.h` and the `HEADER_FORMAT` of `dpa_cpa_network_engine.py` must stay exactly the same.
The engine asserts `struct.calcsize(HEADER_FORMAT) == 56` at import, and `DAQ_PROTO_VERSION` is 2. One
packet is `[56-byte header][payload_len bytes of samples][uint16 payload CRC16]`.

It is binary, framed with `memcpy`, with no text format in the hot path of each window. See the Doxygen
comment of the header itself for why that is important at the rate of the DMA transfers.

| Field                | Type      | Meaning                                                                                    |
| -------------------- | --------- | ------------------------------------------------------------------------------------------ |
| `magic`              | `char[4]` | `"DAQ1"`                                                                                   |
| `version`            | `u16`     | `DAQ_PROTO_VERSION`                                                                        |
| `msg_type`           | `u8`      | `DAQ_MSG_WINDOW` / `DAQ_MSG_HEARTBEAT`                                                     |
| `frontend`           | `u8`      | `DAQ_FRONTEND_ADC_DMA` / `DAQ_FRONTEND_SCPI_SCOPE`                                         |
| `trace_id`           | `u32`     | monotonic capture sequence                                                                 |
| `n_samples`          | `u32`     | samples in the payload (per channel)                                                       |
| `pretrigger_samples` | `u16`     | how many precede the trigger instant                                                       |
| `sample_bytes`       | `u8`      | 1 or 2                                                                                     |
| `channel_count`      | `u8`      | 1, or 2 for an AD9238 dual capture                                                         |
| `x_increment_s`      | `f32`     | seconds/sample from the source (scope `:WAV:XINC?`); 0 if `sample_rate_hz` applies instead |
| `sample_rate_hz`     | `f32`     | the ADC/DMA front end's fixed rate; 0 if `x_increment_s` applies instead                   |
| `y_increment`        | `f32`     | volts/code                                                                                 |
| `y_origin`           | `f32`     | volts at code 0                                                                            |
| `windows_dropped`    | `u32`     | telemetry since link-up                                                                    |
| `assembly_ns`        | `u32`     | trigger-to-window latency (0 if not applicable)                                            |
| `wall_clock_us`      | `u64`     | Unix epoch microseconds this window's trigger landed at; 0 until a time source syncs       |
| `payload_len`        | `u16`     | bytes following the header                                                                 |
| `header_crc16`       | `u16`     | CRC16/CCITT-FALSE over the header (this field zeroed during calc)                          |

Each window describes itself fully: the sample width, the trigger split and the physical scale. Thus a
pull from a SCPI oscilloscope and a raw ADC/DMA capture look the same on the wire after the header.
`dpa_cpa_network_engine.py` never makes the assumptions of one front end.

On each corruption, `SideChannelStreamReceiver` (`dpa_cpa_network_engine.py`) finds the magic word again,
and does not close the link. It verifies the header CRC and the payload CRC separately.

There is **no plaintext field on the wire**. The firmware makes no claim about what the target did during
a window. An oscilloscope pull or a raw ADC burst alone cannot show that. When you have a real
correlation source, give a `plaintext_source(trace_id) -> bytes | None` callback to
`SideChannelStreamReceiver`. That source can be a diagnostic UART tap, a bus capture, or the fact that you drive
the input of the target yourself. TVLA and SNR need no plaintext at all.

### Time of day sync (`wall_clock_us`)

`trace_id` alone only puts the windows in order. `wall_clock_us` connects a window to a real Unix epoch
time stamp. `wall_clock_us_now()` of `main.cpp` connects `protocore_micros()` to the epoch second of the NTP
service, at the first sync. It does this again at each new epoch second. Thus the wrap of
`protocore_micros()` never makes it wrong. It then adds the `protocore_micros()` change within the second,
for a resolution of 1 µs on an NTP base of one second.

It reads `0` until the first sync. Thus a receiver can tell "no time source yet" from a real time stamp
(with only the accuracy of usual NTP). With it, you can match the captures of several DAQ nodes in
absolute time. For example, an EM probe node and a power rail node can capture the _same_ physical event
from two places. Or you can match a capture to the time of an external log entry. That needs no shared
trigger line between the nodes.

`services/timing_position/gnss/gnss_survey` in this library measures only the position. It is not a
GNSS-PPS time source, and thus it cannot give a sync better than NTP. Usual NTP is typically a few ms. That
is sufficient for this correlation use, but not for an alignment of several nodes below 1 µs.

## Analysis techniques (`dpa_cpa_engine.py`)

- **Trace alignment by cross correlation in a window** - compensation for clock jitter. It is reliable when a
  common deterministic waveform shape is stronger than the noise (each real captured execution trace). A
  synthetic trace of only noise and a leak cannot be an adversarial test of it. The code comments of the smoke
  tests explain why those tests do not use it.
- **Zero phase (`filtfilt`) Butterworth bandpass** - removes the DC bias and the RF harmonics. A causal
  filter adds a phase shift, which looks like jitter, and this filter does not.
- **TVLA** (fixed against random Welch `t-test`, `|t| > 4.5`) - the ISO/IEC 17825 standard for leakage
  detection that is not specific. It answers "does this implementation leak at all" with no AES Hamming
  model. Thus it is the correct first pass, before you use traces on a targeted CPA. Goodwill et al., _A
  testing methodology for side-channel resistance validation_ (NIST NIAT 2011).

    Recent work on TVLA for post-quantum targets shows clearly that a clean result is "no leakage **found**",
    and not "no leakage" (Keysight, _Rethinking TVLA for PQC_, 2025).

- **SNR** at each sample point - the standard metric for points of interest. It is also the step that
  selects samples before a deep learning SCA model in the current literature. CNN/Transformer attacks first
  select the few hundred samples with the highest SNR, and then train.
- **Streaming (incremental) CPA** - running sums of x, x², y, y² and xy, updated for each batch. The
  correlation matrix is a closed form read of those sums (Le Bouder et al., _Computational Aspects of
  Correlation Power Analysis_, IACR `ePrint` 2015/260). The engine never holds a full trace matrix. Thus it
  scales to each length of the DAQ link run. That is the actual constraint for a firmware that streams
  blocks from a high speed DAQ.
- **Full AES-128 key recovery** - a separate Hamming distance CPA for each SubBytes byte, all 16.
- **Second order CPA** (a centered product combiner over a pair of candidate points of interest), for
  targets with first order masks. Masking is the standard algorithmic countermeasure, and a first order CPA
  alone sees only noise against it. See the papers of Ledger Donjon on second order attacks against masked
  Kyber/ML-KEM (2025) for the modern context of the combiner. The version of this module targets a masked
  AES SubBytes, the classic DPA case.

## SPA on one trace (`spa_engine.py`)

Each technique above is _statistical_. It asks if a sample point has a correlation with a hypothesis (or is
different between two classes), with the mean of hundreds of traces. Simple Power Analysis asks a question of a
**single** trace, with a different structure. Does the shape of the trace (its sequence of active bursts
and idle gaps) give the secret directly?

The original DPA paper of Kocher (1996) describes this attack first, before the statistical part. That is
why constant-time code is necessary.

The control flow of a crypto implementation can depend on secret
data. The textbook case is RSA/ECC square and multiply, where a "multiply" step runs only for a 1-bit. Then
the presence or the **absence** of the burst of that step _is_ the secret bit, in one trace. It needs no
mean, and no key hypothesis. A quiet part of a trace can also give information: a quiet part _with a pattern_ is
data.

- **Segmentation by activity envelope** - a moving energy envelope, with a threshold from the method of
  Otsu. See Otsu, _A Threshold Selection Method from Gray-Level Histograms_ (IEEE SMC 1979). That is a 1-D
  image technique, applied here to a power or EM envelope in place of pixel intensities. It
  gives alternate runs of bursts and gaps, with no magic threshold that a person selects by hand.
- **Decode by periodic burst count** - the square and multiply case. Count the bursts in each period
  (from the correlation of the trace with itself, if you do not know the period). One burst is a 0 bit, and two or more are a 1
  bit. The decoder reads the _absence_ of the extra burst as directly as its presence.
- **Zero value scan** - marks each burst with an energy that is very low, compared to the other bursts.
  A multiply or an add with zero switches fewer bits than a random operand. Thus it is clear, with no
  knowledge of the operation. See Akishita & Takagi, _Zero-Value Point Attacks on Elliptic Curve
  Cryptosystem_ (ISC 2003), for the ECC case that this comes from.

`tests/simulate_pipeline.py` sends one synthetic square and multiply trace over the _same_ wire protocol
as the CPA batch. It reads the 12-bit pattern of that one window alone. See it run from end to end,
with the statistical techniques above.

## Template attacks (`template_attack_engine.py`)

CPA and TVLA both have _no profile_. They know a leakage model (Hamming distance), but nothing about the
leakage shape of the specific device. A **template attack** first characterizes that shape. After that,
the attack needs far fewer traces.

It is the standard SCA evaluation model for the worst case. The person who does the evaluation makes the
profile on a clone device with a known key. A real assessment does the same with a reference unit that it
gets. Chari, Rao, Rohatgi, _Template Attacks_ (CHES 2002).

This module uses a pooled covariance: one covariance matrix that all classes share, and only the mean of
each class is different. That follows Choudary & Kuhn, _Efficient Template Attacks_ (CARDIS 2013). It
stays numerically stable with a much smaller profile set than a full covariance for each class needs.

- **Profile** (`TemplateAttack.profile`) - builds a Gaussian template (mean + pooled covariance) for each
  Hamming weight class (0-8) of the intermediate value that leaks. It uses some points of interest that the
  SNR selects (`select_poi`, with `dpa_cpa_engine.signal_to_noise_ratio`).
- **Attack** (`TemplateAttack.attack_key_byte`) - scores an unknown trace against each class by the
  Mahalanobis distance. Then it adds up the log likelihood of the predicted class of each of the 256 key
  hypotheses, across some attack traces. The hypothesis that best explains the observed values wins.

    The demo makes the profile on 3000 traces with a known key from a clone device. Then it finds the own
    (unknown, different) key byte of the target from only 5-20 attack traces.

```sh
python template_attack_engine.py
```

## Timing side channel (`timing_engine.py`)

This is the least expensive way into this whole suite. It needs no probe, no amplifier, no ADC and no
scope: only a stopwatch and a TCP socket. A simple secret compare returns at the first byte that does not
match. Thus the time of the answer tells how much of the prefix of a guess was correct. That is the
original timing attack paper of Kocher (1996). Brumley & Boneh, _Remote Timing Attacks Are Practical_
(USENIX Security 2003), made it practical over a real network.

- **`VulnerableCompareServer`** - an early exit compare, one byte at a time. `recover_secret_via_timing`
  guesses one byte at a time. For each candidate, it measures the minimum response latency of N trials.
  Jitter only adds delay. Thus the minimum of the trials is the estimate of the true cost with the least
  bias. See Crosby, Wallach & Riedi, _Opportunities and Limits of Remote Timing Attacks_ (2009).

    It also takes the result that most of several separate scans of the full alphabet give, for each byte
    position. That gives more margin against a random delay of the scheduler.

- **`ConstantTimeCompareServer`** - the fix. It reads each byte, always, and combines the results with
  OR-of-XOR, and does not branch on the result. Thus the total time depends only on the length of the
  guess, and never on its content. The JWT verify of `services/security/jwt`, on the C side of this
  library, does the same, for exactly this reason.

    `position_latency_spread` gives one number for each position: the maximum latency minus the minimum
    latency across each candidate byte. It becomes ten or more times smaller after the fix. That is a clean
    before and after reading of the leak.

```sh
python timing_engine.py
```

## Weak against strong: countermeasures that change the result (`hardening_demo.py`)

Two before and after stories. They use only the analysis primitives above. That is the final purpose of
the set of tools. It does not only say "here is an attack". It says "here is what a specific implementation
choice actually does to it", and runs and asserts the two directions.

- **Masking against the order of the CPA.** A target with a first order Boolean mask (`intermediate =
share1 ^ mask`, with a new uniform random `mask` on each trace) stops a first order CPA completely.
  Alone, the Hamming weight of neither share has a correlation with the real intermediate. That IS the security
  property that masking gives.

    The centered product combiner of `compute_second_order_cpa`, over the two share positions, still finds
    the key (Messerges, _Using Second-Order Power Analysis to Attack DPA Resistant Software_, CHES 2000).
    Masking makes the attack more difficult, but it does not remove the leakage.

- **Random delay against alignment.** A leak with random time jitter (a hiding countermeasure, which costs
  less than masking) stops a simple CPA at a fixed sample position completely. The correlation spreads
  across each sample position that the jitter can move it to.

    A new alignment with windowed cross correlation (`align_trace_jitter`), against a strong shared
    reference feature, removes a simple jitter of one shift for each trace. It still finds the key. A real
    hiding countermeasure needs a jitter that is deep or irregular enough to resist this. That is the point
    of the story, and not that hiding has no value.

```sh
python hardening_demo.py
```

## Target firmware: weak and strong (`targets/leaky_target/`)

Each part above is capture and analysis tooling, and it needs a real target for the probe.
`targets/leaky_target/` is a target that you can probe physically. It runs one AES SubBytes step on real
silicon: `PROTOCORE_AES_SBOX[plaintext ^ KEY_BYTE] ^ plaintext`. That is the exact Hamming distance
intermediate that the CPA/TVLA/SPA/template code of this suite already targets. `TRIGGER_PIN` (default
GPIO4) changes state around it, and thus a capture front end has a clean edge to arm on. There are two
build environments, from one source file:

- **`vulnerable`** - the operation runs at a fixed time after the trigger edge, on each iteration. A CPA at
  that fixed sample offset finds `KEY_BYTE` cleanly.
- **`hardened`** - the same operation, after a random delay of `0`-`DESYNC_WINDOW_US`, new on each
  iteration. That is the random delay countermeasure of Story 2 of `hardening_demo.py`, on real hardware in
  place of a synthetic trace. It stops a simple CPA at a fixed position, unless the delay window is small
  enough for an alignment to remove it.

```sh
cd targets/leaky_target
pio run -e vulnerable -t upload --upload-port COM7   # or -e hardened
```

Read the serial log of the target (`PT <iteration> <plaintext_hex>`) beside the capture log of a DAQ node.
Thus you can match a captured `trace_id` to the plaintext that made it. That is the same
`plaintext_source(trace_id) -> bytes | None` hook that the wire protocol section above describes.

## Setup

```sh
pip install numpy scipy

# start the network engine (listens on :8080 by default)
python dpa_cpa_network_engine.py

# standalone single-trace SPA demo (no network, no firmware needed) - burst/gap segmentation,
# periodic bit decoding, and a zero-value scan against a synthetic square-and-multiply trace
python spa_engine.py

# standalone template attack demo - profile on a known-key clone, recover an unknown key
# byte from a handful of attack traces
python template_attack_engine.py

# standalone timing side-channel demo - recovers a secret over plain TCP timing alone, then
# shows the constant-time fix collapsing the measurable signal
python timing_engine.py

# standalone hardening demo - masking defeats CPA / 2nd-order CPA defeats masking;
# desync defeats CPA / realignment defeats desync
python hardening_demo.py

# end-to-end verification: synthesizes DaqPacketHeader-framed AES-128 traces AND a single SPA
# trace, ships them over a real loopback TCP socket, and runs alignment/filter/TVLA/SNR/
# streaming-CPA/full-key-recovery/SPA against the result - the wire protocol's framing/CRC/
# resync code paths included.
python -m tests.simulate_pipeline
```

## The library primitives that this suite uses (`src/`)

- **`server/signaling/trace_capture`** (`PROTOCORE_ENABLE_TRACE_CAPTURE`) - the window assembler for the
  pre-trigger and post-trigger samples. A pre-trigger ring runs all the time. `TraceCapture.trigger()`
  holds it as the pre-trigger half of the window. `TraceCapture.feed_in()` fills the post-trigger half, and
  calls the sink when the window is complete. It uses no heap, it fails closed (one capture at a time), and
  it is safe in an ISR. The host test `native_trace_capture` covers it.
- **`server/peripherals/ad9238`** (`PROTOCORE_ENABLE_AD9238`) - the frame format of the SPI configuration
  port of the AD9238. That is the 16-bit instruction word, and the shadow register transfer that this
  generation of ADI high speed ADCs shares. The host test `native_ad9238` covers it.

    The bit field constants of each register come from the data sheet. The project rule for hardware
    verification says that they need a check against physical silicon. Read the confidence note of
    `server/peripherals/ad9238/ad9238.h` before you write to a real part.

- **`server/clock/clock.h`: `protocore_cycles()` / `protocore_cycles_to_ns()`** - a time source from the CPU
  cycle counter, for jitter measurement below 1 µs, beside the ms and µs tiers. `protocore_micros()` cannot
  resolve one SPI-DMA transaction (one byte at 20 MHz SPI is 400 ns). `trace_capture` uses it to report
  `assembly_ns` (the latency from the trigger to the window).

## Known limitations

- The DAQ firmware (`src/main.cpp`) uses `protocore_client_*`, `protocore_dma_*`, `protocore_ntp_*` and
  `protocore_pq_*` functions, which the library does not have. It does not build until it uses the current
  API.
- The bulk sample input of `daq_adc_dma` runs on the DMA simulator, until a real SPI/UART backend behind the
  `mmgr_praet_hw_*` hooks has a verification on a bench. See `docs/KNOWN_LIMITATIONS.md`: this is a rule of
  the whole library, and not only of this firmware.
- The register bit fields of `server/peripherals/ad9238` need a check against the exact data sheet revision
  of your part, before a real SPI write. See the confidence note in `ad9238.h`.
- The `DAQ_ADC_GENERIC` profile of `adc_profiles.h` is a safe placeholder. Put in the real resolution, the
  maximum rate and the pipeline latency of your part. Do not send traces with the wrong scale.
- The SCPI command macros in `main.cpp` (`SCPI_WAVE_*`) match the `:WAVeform:...` subsystem names that
  Keysight/Rigol/Siglent instruments share. A Tektronix uses `WFMOutpre:` / `CURVe?` in their place. Change the
  macros for your instrument.
- The capture quality of `daq_adc_audio` depends on the built-in ADC of the ESP32. It has more noise and is
  less linear than a dedicated external ADC (AD9226/AD9238). It is good for the acoustic cryptanalysis
  lesson of this profile. It does not replace a real DAQ front end in a strict evaluation.
- `wall_clock_us` is only as accurate as the usual NTP sync of the NTP service (typically a few ms). It is
  not a clock that GNSS-PPS corrects. See "Time of day sync" above for what it is good for.
