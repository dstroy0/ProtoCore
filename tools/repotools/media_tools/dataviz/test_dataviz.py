#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the dataviz generators and for settings, the opening state that each of them passes to its page.

Usage: python tools/repotools/media_tools/dataviz/test_dataviz.py

Each test writes its input and its page in build/test_dataviz/, and reads the payload back out of the page. The
sound and sweep tests use small frames. Thus the pure Python transforms finish in a second.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import struct
import sys
import unittest
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
_at = HERE
while _at != os.path.dirname(_at) and not os.path.isdir(os.path.join(_at, "lib", "repotools")):
    _at = os.path.dirname(_at)
sys.path.insert(0, os.path.join(_at, "lib"))
sys.path.insert(0, HERE)

import build_blob_view  # noqa: E402
import build_chart_view  # noqa: E402
import build_field_view  # noqa: E402
import build_plot_view  # noqa: E402
import build_sound_view  # noqa: E402
import build_sweep_view  # noqa: E402
import settings  # noqa: E402
from numerics import precision  # noqa: E402

REPO = os.path.abspath(os.path.join(_at, "..", ".."))
WORK = os.path.join(REPO, "build", "test_dataviz")


def write(name, text):
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return path


def write_bytes(name, data):
    path = os.path.join(WORK, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def wave_file(name, samples, rate=8000):
    path = os.path.join(WORK, name)
    with wave.open(path, "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(rate)
        handle.writeframes(struct.pack("<%dh" % len(samples), *samples))
    return path


def tone(count, period=8):
    return [int(12000 * ((i % period) - period / 2) / period) for i in range(count)]


def run(module, *argv):
    """Runs module.main with argv, and gives the exit code, stdout and stderr."""
    old = sys.argv
    sys.argv = [module.__file__] + [str(one) for one in argv]
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                code = module.main()
            except SystemExit as stop:
                code = stop.code
    finally:
        sys.argv = old
    return code, out.getvalue(), err.getvalue()


def payload(path, marker="VOXEL"):
    """The JSON object that the generator put into the page in place of its marker."""
    with open(path, encoding="utf-8") as handle:
        page = handle.read()
    template = build_chart_view.TEMPLATE if marker == "CHART" else build_blob_view.TEMPLATE
    with open(template, encoding="utf-8") as handle:
        before = handle.read().split("/*%s_DATA*/ null" % marker)[0]
    return json.JSONDecoder().raw_decode(page[len(before) :])[0]


@contextlib.contextmanager
def truncated_template(module):
    path = write("truncated.html", "<html>/*VOXEL_DATA*/ null /*CHART_DATA*/ null")
    kept = module.TEMPLATE
    module.TEMPLATE = path
    try:
        yield
    finally:
        module.TEMPLATE = kept


class Work(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)


class TheTemplates(unittest.TestCase):
    def test_each_template_holds_the_marker_that_its_generators_replace(self):
        for module, marker in ((build_blob_view, "/*VOXEL_DATA*/ null"), (build_chart_view, "/*CHART_DATA*/ null")):
            with open(module.TEMPLATE, encoding="utf-8") as handle:
                self.assertEqual(handle.read().count(marker), 1, module.TEMPLATE)


class TheSettings(Work):
    def test_each_kind_converts_and_other_arguments_pass(self):
        found = settings.collect(["file", "--set", "step=3", "--x", "--set", " spin =0.5", "--set", "theme=dark"])
        self.assertEqual(found, {"step": 3, "spin": 0.5, "theme": "dark"})

    def test_each_refusal(self):
        for argv in (["--set"], ["--set", "step"], ["--set", "nope=1"], ["--set", "step=x"]):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    settings.collect(argv)
        self.assertIn("select_from", settings.usage())


class ThePlot(Work):
    def test_each_expression_is_one_step_and_a_bad_point_is_zero(self):
        out = os.path.join(WORK, "plot.html")
        code, said, _ = run(
            build_plot_view,
            "x*y",
            "log(x)",
            "1e308*10 - 1e308*10 + x",
            "--x",
            0,
            2,
            "--y",
            -1,
            1,
            "--n",
            3,
            "--title",
            "Grid",
            "--out",
            out,
            "--set",
            "spin=1",
        )
        self.assertEqual(code, 0)
        data = payload(out)
        self.assertEqual(data["title"], "Grid")
        self.assertEqual(data["settings"], {"spin": 1.0})
        self.assertEqual(data["fields"][0]["rows"], [[0.0, -1.0, -2.0], [0.0, 0.0, 0.0], [0.0, 1.0, 2.0]])
        self.assertIn("log(x)  (3 points undefined", said)
        self.assertIn("(9 points undefined", said)
        self.assertIn("3 expressions, 3 by 3 samples", said)

    def test_one_bad_point_and_one_expression(self):
        out = os.path.join(WORK, "one.html")
        code, said, _ = run(build_plot_view, "1/x", "--x", 0, 1, "--y", 0, 1, "--n", 2, "--out", out)
        self.assertEqual(code, 0)
        self.assertIn("(2 points undefined", said)
        code, said, _ = run(build_plot_view, "1/(x+y)", "--x", 0, 1, "--y", 0, 1, "--n", 2, "--out", out)
        self.assertIn("(1 point undefined", said)
        self.assertIn("1 expression, 2 by 2", said)
        self.assertEqual(payload(out)["title"], "1/(x+y)")

    def test_an_expression_with_no_option_writes_beside_the_script(self):
        kept = build_plot_view.HERE
        build_plot_view.HERE = WORK
        try:
            code, said, _ = run(build_plot_view, "x")
        finally:
            build_plot_view.HERE = kept
        self.assertEqual(code, 0)
        self.assertEqual(payload(os.path.join(WORK, "plot_view.html"))["depth"], 96)

    def test_refusals(self):
        self.assertEqual(run(build_plot_view)[0], 2)
        self.assertEqual(run(build_plot_view, "--n", 3)[0], 2)
        self.assertEqual(run(build_plot_view, "x", "--n", 1)[0], 1)
        with truncated_template(build_plot_view):
            code, _, _ = run(build_plot_view, "x", "--n", 2, "--out", os.path.join(WORK, "t.html"))
        self.assertIn("truncated", str(code))


class TheBlob(Work):
    def test_the_fields_of_a_blob(self):
        source = write_bytes("blob.bin", bytes([1, 1, 1, 2, 3, 3, 0xF0]))
        code, said, _ = run(build_blob_view, source, "--width", 3, "--window", 2, "--title", "B")
        self.assertEqual(code, 0)
        data = payload(os.path.join(WORK, "blob_view.html"))
        fields = {field["key"]: field["rows"] for field in data["fields"]}
        self.assertEqual(fields["byte"], [[1.0, 1.0, 1.0], [2.0, 3.0, 3.0], [240.0, 0.0, 0.0]])
        self.assertEqual(fields["run"][0], [3.0, 3.0, 3.0])
        self.assertEqual(fields["delta"][1], [1.0, 1.0, 0.0])
        self.assertEqual(fields["high"][2], [15.0, 0.0, 0.0])
        self.assertEqual(fields["distinct"][1], [2.0, 2.0, 1.0])
        self.assertEqual(data["title"], "B")
        self.assertIn("3 rows of 3", said)

    def test_an_offset_a_whole_file_and_an_output_path(self):
        source = write_bytes("whole.bin", bytes(range(10)))
        out = os.path.join(WORK, "whole.html")
        code, said, _ = run(build_blob_view, source, "--offset", 4, "--rows", 0, "--width", 4, "--out", out)
        self.assertEqual(code, 0)
        self.assertIn("6 bytes of 10, from offset 4", said)
        self.assertEqual(payload(out)["title"], "whole.bin")

    def test_a_heavy_page_gets_a_note(self):
        source = write_bytes("heavy.bin", bytes(200001))
        code, said, _ = run(build_blob_view, source, "--width", 200001, "--rows", 1, "--window", 2)
        self.assertEqual(code, 0)
        self.assertIn("heavy page", said)

    def test_refusals(self):
        source = write_bytes("r.bin", bytes(4))
        self.assertEqual(run(build_blob_view)[0], 2)
        self.assertEqual(run(build_blob_view, "--width")[0], 2)
        self.assertEqual(run(build_blob_view, os.path.join(WORK, "none.bin"))[0], 1)
        self.assertEqual(run(build_blob_view, source, "--width", 0)[0], 1)
        self.assertEqual(run(build_blob_view, source, "--window", 1)[0], 1)
        self.assertEqual(run(build_blob_view, source, "--offset", 9)[0], 1)
        with truncated_template(build_blob_view):
            self.assertIn("truncated", str(run(build_blob_view, source)[0]))


CHART = "time,a,b,group\n2,5,x,g1\n1,4,6,g2\nbad,1,1,g1\n3,,7,g1\n"


class TheChart(Work):
    def test_the_time_column_is_x_and_each_numeric_column_is_a_series(self):
        source = write("plain.csv", CHART)
        code, said, _ = run(build_chart_view, source)
        self.assertEqual(code, 0)
        data = payload(os.path.join(WORK, "plain_chart.html"), "CHART")
        self.assertEqual(data["xLabel"], "time")
        self.assertEqual(
            [(one["name"], one["xs"], one["ys"]) for one in data["series"]],
            [("a", [1.0, 2.0], [4.0, 5.0]), ("b", [1.0, 3.0], [6.0, 7.0])],
        )
        self.assertIn("dropped  1 row(s) whose time did not parse", said)

    def test_a_split_names_each_group_alone_or_with_its_column(self):
        source = write("split.csv", CHART)
        out = os.path.join(WORK, "split.html")
        code, _, _ = run(
            build_chart_view, source, "--split", "group", "--y", "a", "--kind", "bar", "--title", "T", "--out", out
        )
        self.assertEqual(code, 0)
        data = payload(out, "CHART")
        self.assertEqual([one["name"] for one in data["series"]], ["g1", "g2"])
        self.assertEqual((data["kind"], data["title"]), ("bar", "T"))
        run(build_chart_view, source, "--split", "group", "--y", "a", "b", "--out", out)
        self.assertEqual([one["name"] for one in payload(out, "CHART")["series"]], ["g1 a", "g1 b", "g2 a", "g2 b"])

    def test_x_falls_back_to_the_first_numeric_column_and_many_series_are_counted(self):
        names = ["c%d" % one for one in range(10)]
        source = write("wide.csv", "label," + ",".join(names) + "\nq," + ",".join("1" for _ in names) + "\n")
        code, said, _ = run(build_chart_view, source)
        self.assertEqual(code, 0)
        self.assertIn("x        c0", said)
        self.assertIn("and 1 more", said)

    def test_refusals(self):
        self.assertEqual(run(build_chart_view)[0], 2)
        self.assertEqual(run(build_chart_view, os.path.join(WORK, "none.csv"))[0], 1)
        empty = write("empty.csv", "time,a\n")
        self.assertEqual(run(build_chart_view, empty)[0], 1)
        words = write("words.csv", "name,label\nq,r\n")
        self.assertIn("no x column", run(build_chart_view, words)[2])
        source = write("c.csv", CHART)
        self.assertIn("no x column", run(build_chart_view, source, "--x", "nope")[2])
        self.assertIn("no column named", run(build_chart_view, source, "--split", "nope")[2])
        only_x = write("only_x.csv", "time,label\n1,q\n")
        self.assertIn("nothing numeric", run(build_chart_view, only_x)[2])
        self.assertIn("every row was dropped", run(build_chart_view, source, "--x", "group", "--y", "a")[2])
        self.assertIn("--kind must be", run(build_chart_view, source, "--kind", "pie")[2])
        with truncated_template(build_chart_view):
            self.assertIn("truncated", str(run(build_chart_view, source)[0]))


FIELD = "kind,a,round,value\nres,1,10,1.5\nres,1,2,2.5\nres,0,2,x\nerr,0,10,4\n"


class TheField(Work):
    def test_the_named_columns_and_the_series_keys(self):
        source = write("field.csv", FIELD)
        code, said, _ = run(build_field_view, source)
        self.assertEqual(code, 0)
        data = payload(os.path.join(WORK, "field_view.html"))
        self.assertEqual(data["depthLabel"], "round (2)")
        self.assertEqual(
            [(one["key"], one["axis"], one["rows"]) for one in data["fields"]],
            [("err", "a", [[0.0, 4.0]]), ("res", "a", [[0.0, 0.0], [2.5, 1.5]])],
        )
        self.assertIn("series keyed by a", said)

    def test_the_value_and_the_field_can_be_found_or_named(self):
        source = write("guess.csv", "t,amp\n1,0.5\n2,0.25\n")
        out = os.path.join(WORK, "guess.html")
        code, said, _ = run(build_field_view, source, "--title", "G", "--out", out)
        self.assertEqual(code, 0)
        data = payload(out)
        self.assertEqual((data["valueLabel"], data["title"], data["fields"][0]["key"]), ("amp", "G", "all"))
        self.assertEqual(data["fields"][0]["axis"], "series")
        self.assertNotIn("series keyed", said)
        named = write("named.csv", "when,sensor,reading\n1,s1,3\n")
        code, _, _ = run(build_field_view, named, "--value", "reading", "--depth", "when", "--field", "sensor")
        self.assertEqual(code, 0)

    def test_refusals(self):
        self.assertEqual(run(build_field_view)[0], 2)
        self.assertEqual(run(build_field_view, os.path.join(WORK, "none.csv"))[0], 1)
        self.assertEqual(run(build_field_view, write("empty.csv", "round,value\n"))[0], 1)
        self.assertIn("no value column", str(run(build_field_view, write("words.csv", "round,name\nx,q\n"))[0]))
        self.assertIn("no value column", str(run(build_field_view, write("f.csv", FIELD), "--value", "nope")[0]))
        self.assertIn("no depth column", str(run(build_field_view, write("nodepth.csv", "a,value\n1,2\n"))[0]))
        self.assertIn("no depth column", str(run(build_field_view, write("g.csv", FIELD), "--depth", "nope")[0]))
        self.assertIn("no column named", str(run(build_field_view, write("h.csv", FIELD), "--field", "nope")[0]))
        with truncated_template(build_field_view):
            self.assertIn("truncated", str(run(build_field_view, write("i.csv", FIELD))[0]))


class TheSound(Work):
    def test_a_wave_file_gives_four_readings(self):
        source = wave_file("tone.wav", tone(2048) + [0] * 64)
        out = os.path.join(WORK, "sound.html")
        code, said, err = run(
            build_sound_view,
            source,
            "--fft",
            16,
            "--pad",
            1,
            "--hop",
            8,
            "--frames",
            40,
            "--top",
            4000,
            "--window",
            "rect",
            "--out",
            out,
        )
        self.assertEqual(code, 0)
        data = payload(out)
        self.assertEqual([one["key"] for one in data["fields"]], ["level", "linear", "flux", "slope"])
        self.assertEqual(data["depth"], 40)
        self.assertIn("32 of 40 frames", err)
        self.assertIn("40 frames of 16", said)

    def test_silence_and_the_generated_signal(self):
        out = os.path.join(WORK, "quiet.html")
        source = wave_file("quiet.wav", [0] * 64)
        self.assertEqual(run(build_sound_view, source, "--fft", 16, "--out", out)[0], 0)
        self.assertEqual(payload(out)["fields"][0]["rows"][0][0], -90.0)
        code, _, _ = run(
            build_sound_view, "--synth", "--seconds", 1, "--fft", 32, "--pad", 1, "--frames", 2, "--out", out
        )
        self.assertEqual(code, 0)
        self.assertEqual(payload(out)["title"], "generated signal")

    def test_refusals(self):
        self.assertEqual(run(build_sound_view)[0], 2)
        self.assertEqual(run(build_sound_view, "--synth", "--window", "triangle")[0], 1)
        self.assertEqual(run(build_sound_view, os.path.join(WORK, "none.wav"))[0], 1)
        self.assertIn("could not read", run(build_sound_view, write("text.wav", "not a wave"))[2])
        self.assertIn("only 8 samples", run(build_sound_view, wave_file("short.wav", [1] * 8), "--fft", 16)[2])
        with truncated_template(build_sound_view):
            source = wave_file("t.wav", tone(64))
            self.assertIn(
                "truncated", str(run(build_sound_view, source, "--fft", 16, "--out", os.path.join(WORK, "t.html"))[0])
            )


class TheSweep(Work):
    def sweep(self, *argv):
        out = os.path.join(WORK, "sweep.html")
        code, said, err = run(build_sweep_view, *(list(argv) + ["--out", out]))
        return code, said, err, (payload(out) if code == 0 else None)

    def test_a_sweep_of_frame_size_has_one_row_per_size(self):
        source = wave_file("sweep.wav", tone(300))
        code, said, _, data = self.sweep(source, "--grid", 8, "--top", 4000, "--average", 2, "--pad", 1)
        self.assertEqual(code, 0)
        self.assertEqual(data["swept"], ["64", "128", "256"])
        self.assertEqual(len(data["fields"][2]["rows"]), 3)
        self.assertIn("swept fft over 64, 128, 256", said)

    def test_an_even_count_of_settings_takes_the_mean_of_the_middle_two(self):
        source = wave_file("even.wav", tone(200))
        code, _, _, data = self.sweep(source, "--grid", 4, "--average", 1, "--pad", 1)
        self.assertEqual(data["swept"], ["64", "128"])
        level = data["fields"][0]["rows"]
        departure = data["fields"][2]["rows"]
        self.assertAlmostEqual(departure[0][1], level[0][1] - (level[0][1] + level[1][1]) / 2.0, places=3)

    def test_pad_and_window_sweeps_of_the_generated_signal(self):
        code, _, _, data = self.sweep("--synth", "--sweep", "pad", "--fft", 32, "--grid", 4, "--average", 1)
        self.assertEqual((code, data["swept"][0]), (0, "1x"))
        code, _, _, data = self.sweep(
            "--synth", "--sweep", "window", "--fft", 32, "--pad", 1, "--grid", 4, "--average", 1
        )
        self.assertEqual((code, data["swept"]), (0, ["rect", "hann", "hamming", "blackman", "flattop"]))

    def test_silence_floors_each_cell(self):
        source = wave_file("silent.wav", [0] * 64)
        code, _, _, data = self.sweep(source, "--grid", 4, "--average", 1, "--pad", 1)
        self.assertEqual(data["fields"][0]["rows"][0], [-120.0] * 4)

    def test_extended_precision_measures_its_floor(self):
        source = wave_file("exact.wav", tone(64))
        code, said, _, data = self.sweep(source, "--grid", 4, "--average", 1, "--pad", 1, "--exact", 64)
        self.assertEqual(code, 0)
        self.assertIn("Measured rather than claimed: a 64-point transform", data["note"])
        self.assertIn("Measured rather than claimed", said)
        code, _, _, data = self.sweep(
            "--synth", "--sweep", "window", "--fft", 16, "--pad", 1, "--grid", 4, "--average", 1, "--exact", 32
        )
        self.assertIn("a 16-point transform", data["note"])

    def test_an_exact_floor_of_zero_is_minus_infinity(self):
        kept = precision.magnitudes
        precision.magnitudes = lambda re, im, prec: [
            precision.Decimal(1 if at == len(re) // 8 else 0) for at in range(len(re))
        ]
        try:
            source = wave_file("zero.wav", tone(64))
            code, _, _, data = self.sweep(source, "--grid", 4, "--average", 1, "--pad", 1, "--exact", 32)
        finally:
            precision.magnitudes = kept
        self.assertIn("-inf dB down", data["note"])

    def test_the_grid_and_the_average_at_their_edges(self):
        self.assertEqual(build_sweep_view.sample_grid([1.0, 2.0, 3.0], 1.0, [-1.0, 0.5, 5.0]), [1.0, 1.5, 3.0])
        spectrum = build_sweep_view.average_spectrum([0.5] * 4, 8, 8, "rect", 0)
        self.assertEqual(len(spectrum), 4)

    def test_refusals(self):
        self.assertEqual(run(build_sweep_view)[0], 2)
        self.assertEqual(run(build_sweep_view, "--synth", "--sweep", "phase")[0], 1)
        self.assertEqual(run(build_sweep_view, os.path.join(WORK, "none.wav"))[0], 1)
        self.assertIn("too short", run(build_sweep_view, wave_file("tiny.wav", [1] * 8))[2])
        with truncated_template(build_sweep_view):
            source = wave_file("t.wav", tone(64))
            code = run(
                build_sweep_view, source, "--grid", 4, "--average", 1, "--pad", 1, "--out", os.path.join(WORK, "t.html")
            )[0]
        self.assertIn("truncated", str(code))


class ThePrograms(Work):
    def test_each_generator_runs_as_a_program(self):
        for module in (
            build_blob_view,
            build_chart_view,
            build_field_view,
            build_plot_view,
            build_sound_view,
            build_sweep_view,
        ):
            old = sys.argv
            sys.argv = [module.__file__]
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as stop:
                        runpy.run_path(module.__file__, run_name="__main__")
            finally:
                sys.argv = old
            self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
