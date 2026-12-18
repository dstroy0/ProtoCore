#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the numerics library: dsp, the float transforms and sources, and precision, the Decimal transform.

Usage: python tools/repotools/lib/numerics/test_numerics.py

The tests compare each transform with a direct DFT of the same data. The wave tests write small files in
build/test_numerics/.
"""

import cmath
import contextlib
import decimal
import math
import os
import shutil
import struct
import sys
import types
import unittest
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(HERE))

from numerics import dsp, precision  # noqa: E402

WORK = os.path.join(REPO, "build", "test_numerics")


def dft(values):
    n = len(values)
    return [sum(values[t] * cmath.exp(complex(0.0, -2.0 * math.pi * k * t / n)) for t in range(n)) for k in range(n)]


def wave_file(name, width, channels, frames):
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, name)
    with wave.open(path, "wb") as handle:
        handle.setnchannels(channels)
        handle.setsampwidth(width)
        handle.setframerate(8000)
        handle.writeframes(frames)
    return path


class TheFloatTransform(unittest.TestCase):
    def test_the_size_rounds_up_to_a_power_of_two(self):
        self.assertEqual([dsp.next_power(n) for n in (1, 2, 3, 9)], [1, 2, 4, 16])

    def test_the_transform_matches_a_direct_dft(self):
        data = [complex(math.sin(i * 0.7), math.cos(i * 0.3)) for i in range(16)]
        want = dft(list(data))
        got = dsp.fft(list(data))
        self.assertTrue(all(abs(a - b) < 1e-9 for a, b in zip(got, want)))

    def test_a_length_that_is_not_a_power_of_two_is_refused(self):
        with self.assertRaises(ValueError):
            dsp.fft([0j] * 6)

    def test_each_window(self):
        for kind in dsp.WINDOWS:
            weights = dsp.window(kind, 9)
            self.assertEqual(len(weights), 9)
            self.assertAlmostEqual(weights[0], weights[-1])
        self.assertEqual(dsp.window("hann", 1), [1.0])
        self.assertAlmostEqual(dsp.window("hann", 9)[4], 1.0)
        with self.assertRaises(ValueError):
            dsp.window("triangle", 9)

    def test_a_spectrum_pads_only_when_asked(self):
        chunk = [math.sin(2 * math.pi * 2 * i / 8) for i in range(8)]
        plain = dsp.spectrum(chunk, dsp.window("rect", 8), 8)
        self.assertEqual(len(plain), 4)
        self.assertEqual(max(range(4), key=lambda bin_: plain[bin_]), 2)
        self.assertEqual(len(dsp.spectrum(chunk, dsp.window("rect", 8), 32)), 16)

    def test_the_synth_is_the_same_for_one_seed(self):
        first = dsp.synth(64, 8000)
        second = dsp.synth(64, 8000)
        self.assertEqual(first, second)
        self.assertNotEqual(dsp.synth(64, 8000), dsp.synth(64, 8000, seed=8))


class TheWave(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def test_each_sample_width(self):
        values, rate = dsp.read_wave(wave_file("8.wav", 1, 1, bytes([128, 255, 0])), 0)
        self.assertEqual(rate, 8000)
        self.assertEqual(values, [0.0, 127 / 128.0, -1.0])
        values, _ = dsp.read_wave(wave_file("16.wav", 2, 1, struct.pack("<2h", 16384, -32768)), 0)
        self.assertEqual(values, [0.5, -1.0])
        values, _ = dsp.read_wave(wave_file("24.wav", 3, 1, bytes([0, 0, 0x40, 0, 0, 0x80])), 0)
        self.assertEqual(values, [0.5, -1.0])
        values, _ = dsp.read_wave(wave_file("32.wav", 4, 1, struct.pack("<2i", 1 << 30, -(1 << 31))), 0)
        self.assertEqual(values, [0.5, -1.0])

    def test_channels_average_and_a_limit_cuts_the_frames(self):
        frames = struct.pack("<6h", 16384, 0, -16384, -16384, 0, 0)
        values, _ = dsp.read_wave(wave_file("stereo.wav", 2, 2, frames), 2)
        self.assertEqual(values, [0.25, -0.5])
        values, _ = dsp.read_wave(wave_file("stereo.wav", 2, 2, frames), 9)
        self.assertEqual(len(values), 3)

    def test_an_unknown_width_is_refused(self):
        handle = types.SimpleNamespace(
            getnchannels=lambda: 1,
            getsampwidth=lambda: 5,
            getframerate=lambda: 8000,
            getnframes=lambda: 1,
            readframes=lambda count: bytes(5),
        )

        @contextlib.contextmanager
        def opened(path, mode):
            yield handle

        kept = dsp.wave.open
        dsp.wave.open = opened
        try:
            with self.assertRaises(ValueError):
                dsp.read_wave("five.wav", 0)
        finally:
            dsp.wave.open = kept


class TheDecimalTransform(unittest.TestCase):
    def test_digits_and_pi(self):
        self.assertEqual(precision.digits_for(64), 20 + precision.GUARD)
        self.assertEqual(str(precision.pi_at(30)), "3.14159265358979323846264338328")

    def test_each_octant_of_the_angle(self):
        prec = 30
        pi = precision.pi_at(prec)
        for angle in (0, 0.3, 1.2, 2.0, 3.0, 4.0, 5.5, -0.5, 20.0):
            c, s = precision.cos_sin(decimal.Decimal(angle), prec, pi)
            self.assertAlmostEqual(float(c), math.cos(angle), places=12)
            self.assertAlmostEqual(float(s), math.sin(angle), places=12)
        c, s = precision.turn(1, 4, prec, pi)
        self.assertAlmostEqual(float(c), 0.0, places=20)
        self.assertAlmostEqual(float(s), 1.0, places=20)

    def test_the_transform_matches_a_direct_dft(self):
        data = [0.5, -1.0, decimal.Decimal("0.25"), 2.0, 0.0, 1.5, -0.75, 0.125]
        re, im = precision.transform(data, 40)
        want = dft([float(one) for one in data])
        for r, i, one in zip(re, im, want):
            self.assertAlmostEqual(float(r), one.real, places=12)
            self.assertAlmostEqual(float(i), one.imag, places=12)
        with self.assertRaises(ValueError):
            precision.transform([0.0] * 3, 40)

    def test_magnitudes_and_the_floor(self):
        re, im = precision.transform([1.0, 0.0, -1.0, 0.0], 40)
        mags = precision.magnitudes(re, im, 40)
        self.assertEqual([float(one) for one in mags], [0.0, 2.0, 0.0, 2.0])
        self.assertEqual(precision.floor_db(mags, 40), 0.0)
        self.assertEqual(precision.floor_db([decimal.Decimal(0)] * 2, 40), 0.0)
        self.assertAlmostEqual(precision.floor_db([decimal.Decimal(1), decimal.Decimal("0.001")], 40), -60.0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
