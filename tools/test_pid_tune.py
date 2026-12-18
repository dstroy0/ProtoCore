#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for pid_tune.py, the offline PID tuner.
#
#   Usage:  python tools/test_pid_tune.py
#
# Each test writes a log of a known plant under build/ and runs one part of the tuner on it. Small stand-in modules
# take the place of scipy and matplotlib. Thus the test does not need them, and each arm of each import runs.

import contextlib
import io
import math
import os
import shutil
import struct
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import pid_tune  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_pid_tune")


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def plant_log(count=60, dt=0.1):
    """(setpoint, measurement, output) of a first order plant under a PID, with a step at sample 5."""
    pid = pid_tune.Pid(1.0, 0.5, 0.0, out_min=-10.0, out_max=10.0)
    measurement = 0.0
    rows = []
    for at in range(count):
        setpoint = 1.0 if at >= 5 else 0.0
        output = pid.update(setpoint, measurement, dt)
        rows.append((setpoint, measurement, output))
        measurement = 0.9 * measurement + 0.1 * output
    return rows


def write_csv(path, rows, dt=0.1, header=None, with_dt=True):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        if header is not None:
            handle.write(header + "\n")
        handle.write("t_s,setpoint,measurement,output,dt_s\n\n")
        for at, (setpoint, measurement, output) in enumerate(rows):
            fields = [at * dt, setpoint, measurement, output] + ([dt] if with_dt else [])
            handle.write(",".join("%.6f" % one for one in fields) + "\n")


def write_binary(path, rows, dt=0.1):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<4sBBH7f", b"DPID", 1, 0, 0, dt, 1.0, 0.5, 0.0, 0.0, -10.0, 10.0))
        for at, (setpoint, measurement, output) in enumerate(rows):
            handle.write(struct.pack("<3fI", setpoint, measurement, output, 1 if at % 4 == 0 else 0))


class Axis(object):
    """A stand-in for one matplotlib axis. Each call does nothing."""

    def __getattr__(self, name):
        return lambda *args, **values: None


class Figure(Axis):
    def __init__(self):
        self.saved = []

    def savefig(self, path, **values):
        self.saved.append(path)


def fake_pyplot(shown):
    figure = Figure()
    pyplot = types.ModuleType("matplotlib.pyplot")
    pyplot.subplots = lambda *args, **values: (figure, (Axis(), Axis()))
    pyplot.show = lambda: shown.append(True)
    top = types.ModuleType("matplotlib")
    top.pyplot = pyplot
    return {"matplotlib": top, "matplotlib.pyplot": pyplot}, figure


def fake_scipy():
    optimize = types.ModuleType("scipy.optimize")
    optimize.minimize = lambda objective, start, **values: types.SimpleNamespace(x=start * 1.1 - 5.0)
    top = types.ModuleType("scipy")
    top.optimize = optimize
    return {"scipy": top, "scipy.optimize": optimize}


@contextlib.contextmanager
def modules(values):
    """Puts the given entries in sys.modules for the life of the block. A value of None blocks an import."""
    kept = {name: sys.modules.get(name, KeyError) for name in values}
    sys.modules.update(values)
    try:
        yield
    finally:
        for name, value in kept.items():
            if value is KeyError:
                del sys.modules[name]
            else:
                sys.modules[name] = value


def run_main(argv):
    """(the exit value, what main printed) for main() with sys.argv set to argv."""
    out = io.StringIO()
    kept = sys.argv
    sys.argv = ["pid_tune.py"] + list(argv)
    try:
        with contextlib.redirect_stdout(out):
            try:
                value = pid_tune.main()
            except SystemExit as stop:
                value = stop.code
    finally:
        sys.argv = kept
    return value, out.getvalue()


class ThePid(unittest.TestCase):
    def test_each_arm_of_the_law(self):
        pid = pid_tune.Pid(2.0, 1.0, 0.5, out_min=-1.0, out_max=1.0, d_alpha=0.5)
        self.assertEqual(0.0, pid.update(1.0, 0.0, 0.0))
        self.assertEqual(1.0, pid.update(1.0, 0.0, 0.1))
        self.assertEqual(0.0, pid.integ)
        self.assertEqual(-1.0, pid.update(-1.0, 0.0, 0.1))
        self.assertEqual(0.0, pid.integ)
        pid = pid_tune.Pid(1.0, 1.0, 1.0)
        pid.update(1.0, 0.0, 0.1)
        value = pid.update(1.0, 0.5, 0.1)
        self.assertAlmostEqual(-5.0 + 0.5 + 0.1 + 0.05, value)
        self.assertEqual(3, pid_tune.Pid._clamp(3, 1, 5))


class ThePlant(unittest.TestCase):
    def test_the_identification_and_the_steps(self):
        rows = plant_log()
        measurement = [one[1] for one in rows]
        output = [one[2] for one in rows]
        plant = pid_tune.ArxPlant.identify(measurement, output, na=1, nb=1)
        self.assertAlmostEqual(-0.9, plant.a[0], places=4)
        self.assertAlmostEqual(0.1, plant.b[0], places=4)
        self.assertGreater(plant.fit_quality(measurement, output), 0.99)
        empty = pid_tune.ArxPlant([0.5, 0.0], [1.0], 1, [], [])
        self.assertEqual(0.0, empty.step(1.0))
        self.assertEqual(0.0, empty.step(1.0))
        self.assertEqual(1.0, empty.step(1.0))
        seeded = pid_tune.ArxPlant([0.5, 0.0], [1.0], 1, [2.0], [])
        self.assertEqual(2.0, seeded.step(0.0))

    def test_the_simulation_and_the_cost(self):
        setpoint = pid_tune.np.ones(20)
        y, u = pid_tune.simulate(
            lambda: pid_tune.ArxPlant([-0.9], [0.1], 1, [], []), pid_tune.Pid(1.0, 1.0, 0.0), setpoint, 0.1
        )
        self.assertEqual(20, len(y))
        self.assertEqual(0.0, y[0])
        self.assertGreater(pid_tune.cost(y, u, setpoint, 0.1), 0.0)
        down = -setpoint
        self.assertGreater(pid_tune.cost(-y * 1.5, u, down, 0.1), 0.0)


class TheLogs(unittest.TestCase):
    def test_a_csv_and_a_binary_log(self):
        tree = fresh("logs")
        rows = plant_log(12)
        page = os.path.join(tree, "run.csv")
        write_csv(page, rows, header="# pid kp=2 ki=x flag dt=0.1")
        t, sp, meas, out, dts, meta, sat = pid_tune.load_log(page)
        self.assertEqual(12, len(t))
        self.assertEqual({"kp": 2.0, "dt": 0.1}, meta)
        self.assertIsNone(sat)
        short = os.path.join(tree, "short.csv")
        write_csv(short, rows, with_dt=False)
        self.assertEqual(0.0, pid_tune.load_log(short)[4][0])
        binary = os.path.join(tree, "run.bin")
        write_binary(binary, rows)
        t, sp, meas, out, dts, meta, sat = pid_tune.load_log(binary)
        self.assertEqual(12, len(t))
        self.assertEqual(-10.0, meta["out_min"])
        self.assertEqual(3, int(sat.sum()))


class TheTuning(unittest.TestCase):
    def test_both_searches(self):
        def plant():
            return pid_tune.ArxPlant([-0.9], [0.1], 1, [0.0], [0.0])

        setpoint = pid_tune.np.concatenate([pid_tune.np.zeros(3), pid_tune.np.ones(17)])
        with modules(fake_scipy()):
            gains = pid_tune.autotune(plant, setpoint, 0.1, (1.0, 0.5, 0.1), -10.0, 10.0)
        self.assertEqual((1.1 - 5.0 < 0, True), (gains[0] == 0.0, gains[0] >= 0.0))
        with modules({"scipy": None, "scipy.optimize": None}):
            gains = pid_tune.autotune(plant, setpoint, 0.1, (1.0, 0.5, 0.1), -10.0, 10.0)
        self.assertEqual(3, len(gains))


class TheProgram(unittest.TestCase):
    def test_each_path_through_main(self):
        tree = fresh("main")
        rows = plant_log()
        page = os.path.join(tree, "run.csv")
        write_csv(page, rows, header="# pid kp=1 ki=0.5 kd=0 out_min=-10 out_max=10 dt=0.1")
        binary = os.path.join(tree, "run.bin")
        write_binary(binary, rows)
        plain = os.path.join(tree, "plain.csv")
        write_csv(plain, rows)
        no_dt = os.path.join(tree, "no_dt.csv")
        write_csv(no_dt, rows, header="# pid dt=0", with_dt=False)
        noise = os.path.join(tree, "noise.csv")
        write_csv(noise, [(1.0, math.sin(at * 1.7) * (at % 3), 0.0) for at in range(30)])
        short = os.path.join(tree, "short.csv")
        write_csv(short, rows[:5])
        shown = []
        plots, figure = fake_pyplot(shown)

        value, text = run_main([short])
        self.assertEqual("log too short to identify a plant (need >= 10 rows)", value)
        with modules({"matplotlib": None, "matplotlib.pyplot": None}):
            value, text = run_main([page])
            self.assertIn("log header: kp=1", text)
            self.assertIn("matplotlib not installed", text)
            value, text = run_main(
                [binary, "--sweep", "--kp", "1", "--ki", "0.5", "--kd", "0", "--out-min", "-10", "--out-max", "10"]
            )
            self.assertIn("saturated output", text)
            self.assertEqual(3, text.count("cost="))
            value, text = run_main([plain])
            self.assertNotIn("log header", text)
            value, text = run_main([no_dt])
            self.assertIn("dt=0.1s", text)
            value, text = run_main([noise])
            self.assertIn("low fit quality", text)
        with modules(dict(plots, **fake_scipy())):
            value, text = run_main([page, "--autotune", "--png", os.path.join(tree, "tune.png")])
            self.assertIn("autotuned gains", text)
            self.assertEqual([os.path.join(tree, "tune.png")], figure.saved)
            value, text = run_main([page])
            self.assertEqual([True], shown)

    def test_the_program_and_a_missing_numpy(self):
        tree = fresh("program")
        page = os.path.join(tree, "run.csv")
        write_csv(page, plant_log())
        # The run writes a PNG, and opens no window. A window waits for a person to close it.
        png = os.path.join(tree, "tune.png")
        done = subprocess.run(
            [sys.executable, os.path.join(HERE, "pid_tune.py"), page, "--png", png],
            capture_output=True,
            text=True,
            env=dict(os.environ, MPLBACKEND="Agg"),
        )
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        with modules({"numpy": None}):
            del sys.modules["pid_tune"]
            try:
                with self.assertRaises(SystemExit) as stop:
                    import pid_tune as again  # noqa: F401
            finally:
                sys.modules["pid_tune"] = pid_tune
        self.assertIn("needs numpy", str(stop.exception.code))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
