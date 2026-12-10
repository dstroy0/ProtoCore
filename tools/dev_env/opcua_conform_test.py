"""Tests for opcua_conform.py and nodeset.py, the checks of a companion model against its NodeSets.

Usage: python tools/dev_env/opcua_conform_test.py

The tests write a core NodeSet, a model NodeSet and a module with a Browse switch in build/test_opcua_conform/. Each
edge of the module gets one verdict of the check.
"""

import contextlib
import io
import os
import runpy
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import nodeset  # noqa: E402
import opcua_conform  # noqa: E402
from uaspace import Space  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_opcua_conform")

CORE = """<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <UAObjectType NodeId="i=58" BrowseName="BaseObjectType" />
  <UAVariableType NodeId="i=63" BrowseName="BaseDataVariableType" />
  <UAVariableType NodeId="i=68" BrowseName="PropertyType" />
</UANodeSet>
"""


def child(ref, number):
    return '<Reference ReferenceType="%s">ns=1;i=%d</Reference>' % (ref, number)


def node(cls, number, name, typedef=None, *references):
    refs = list(references)
    if typedef:
        refs.append('<Reference ReferenceType="i=40">%s</Reference>' % typedef)
    return '<%s NodeId="ns=1;i=%d" BrowseName="1:%s"><References>%s</References></%s>' % (
        cls,
        number,
        name,
        "".join(refs),
        cls,
    )


MODEL = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">'
    "<NamespaceUris><Uri>urn:test:model</Uri><Uri /></NamespaceUris>"
    + node(
        "UAObject",
        100,
        "Machine",
        None,
        child("i=47", 101),
        child("i=46", 102),
        child("i=47", 103),
        child("i=17604", 104),
    )
    + node("UAVariable", 101, "Speed", "i=63")
    + node("UAVariable", 102, "Serial", "i=68")
    + node("UAObject", 103, "Door", "i=58")
    + node("UAObject", 104, "Ident", "ns=1;i=300")
    + node("UAObjectType", 300, "IdentType")
    + node("UAObject", 200, "Other", None, child("i=47", 201))
    + node("UAVariable", 201, "Elsewhere", "i=63")
    + node("UAVariable", 202, "Orphan", "i=63")
    + node("UAObject", 400, "MotionDevice", None, child("i=47", 401))
    + node("UAVariable", 401, "Axis", "i=63")
    + node("UAObjectType", 500, "GaugeType", None, child("i=47", 501))
    + node("UAVariable", 501, "Needle", "i=63")
    + node("UAObject", 600, "Motore", None, child("i=47", 601))
    + node("UAVariable", 601, "Rotor", "i=63")
    + "</UANodeSet>\n"
)

MODULE = """static void browse(int id, Out *out)
{
    switch (id)
    {
    case NODE_ROOT:
        add_obj(out, a, b, NODE_MACHINE, "Machine");
        break;
    case NODE_MACHINE:
        add_var(out, a, b, NODE_SPEED, "Speed");
        add_prop(out, a, b, NODE_SERIAL, "Serial");
        add_var(out, a, b, NODE_SERIAL_AGAIN, "Serial");
        add_var(out, a, b, NODE_DOOR, "Door");
        add_addin(context, out, a, b, NODE_IDENT, "Ident");
        add_gt_obj(out, a, b, NODE_IDENT_AGAIN, "Ident");
        add_var(out, a, b, NODE_ELSEWHERE, "Elsewhere");
        add_var(out, a, b, NODE_ORPHAN, "Orphan");
        add_var(out, a, b, NODE_GHOST_HERE, "Ghost");
        add_unknown(out, a, b, NODE_UNKNOWN, "Unknown");
        add_obj(out, f, add_var(q), NODE_NEST, "Nest");
        add_obj(not_a_call);
        break;
    case NODE_NOWHERE:
        add_var(out, a, b, NODE_GHOST, "Ghost");
        break;
    case MOTION_DEVICE:
        add_var(out, a, b, NODE_AXIS, "Axis");
        break;
    case GAUGE:
        add_var(out, a, b, NODE_NEEDLE, "Needle");
        break;
    case MOTOR:
        add_var(out, a, b, NODE_ROTOR, "Rotor");
    }
}
"""


def write(name, text):
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def files():
    return write("module.c", MODULE), [write("core.xml", CORE), write("model.xml", MODEL)]


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


class TheModuleTree(unittest.TestCase):
    def test_a_nested_call_and_a_call_with_no_arguments_are_skipped(self):
        calls = opcua_conform.add_calls('add_obj(out, f, add_var(q), N, "Nest"); add_obj(x);')
        self.assertEqual(calls, [("obj", " N", "Nest")])

    def test_each_case_takes_the_name_of_the_call_that_targets_it(self):
        module, _ = files()
        edges = opcua_conform.module_tree(module)
        self.assertEqual(edges[0], ("NODE_ROOT", "Machine", "obj"))
        self.assertEqual(edges[1], ("Machine", "Speed", "var"))
        self.assertEqual(edges[-1], ("MOTOR", "Rotor", "var"))


class TheVerdicts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        module, sets = files()
        cls.space = Space(sets)
        cls.verdicts = [(edge, opcua_conform.verdict(cls.space, edge)) for edge in opcua_conform.module_tree(module)]

    def tag(self, parent, child, kind):
        for edge, result in self.verdicts:
            if edge == (parent, child, kind):
                return result
        raise AssertionError("no edge %s/%s %s" % (parent, child, kind))

    def test_ok(self):
        self.assertEqual(self.tag("Machine", "Speed", "var"), ("OK", ""))
        self.assertEqual(self.tag("Machine", "Serial", "prop"), ("OK", ""))

    def test_ref(self):
        tag, why = self.tag("Machine", "Serial", "var")
        self.assertEqual(tag, "REF")
        self.assertIn("published HasProperty -> PropertyType", why)
        self.assertEqual(self.tag("Machine", "Ident", "gt_obj"), ("REF", "published HasAddIn, served HasComponent"))

    def test_class(self):
        self.assertEqual(self.tag("Machine", "Door", "var")[0], "CLASS")

    def test_typed(self):
        tag, why = self.tag("Machine", "Ident", "addin")
        self.assertEqual(tag, "TYPED")
        self.assertIn("HasAddIn -> IdentType", why)

    def test_parent(self):
        self.assertEqual(self.tag("Machine", "Elsewhere", "var"), ("PARENT", "published under Other"))

    def test_absent(self):
        self.assertEqual(self.tag("NODE_NOWHERE", "Ghost", "var"), ("ABSENT", ""))
        self.assertEqual(self.tag("Machine", "Ghost", "var"), ("ABSENT", ""))
        self.assertEqual(self.tag("Machine", "Orphan", "var"), ("ABSENT", ""))
        self.assertEqual(self.tag("NODE_ROOT", "Machine", "obj"), ("ABSENT", ""))

    def test_helper(self):
        self.assertEqual(self.tag("Machine", "Unknown", "unknown")[0], "HELPER")

    def test_a_label_is_read_as_a_published_name(self):
        self.assertEqual(self.tag("MOTION_DEVICE", "Axis", "var"), ("OK", "[parent read as MotionDevice]"))
        self.assertEqual(self.tag("GAUGE", "Needle", "var"), ("OK", "[parent read as GaugeType]"))
        self.assertEqual(self.tag("MOTOR", "Rotor", "var"), ("OK", "[parent read as Motore]"))


class TheCommandLine(unittest.TestCase):
    def test_too_few_arguments_print_the_usage(self):
        result, out = said(opcua_conform.main, ["module.c"])
        self.assertEqual(result, 2)
        self.assertIn("opcua_conform.py", out)

    def test_a_run_counts_each_verdict(self):
        module, sets = files()
        result, out = said(opcua_conform.main, [module] + sets)
        self.assertEqual(result, 0)
        self.assertIn("module.c: ABSENT 5, CLASS 1, HELPER 1, OK 5, PARENT 1, REF 2, TYPED 1", out)
        self.assertIn("OK      Machine/Speed\n", out)

    def test_the_script_runs_as_a_program(self):
        module, sets = files()
        old = sys.argv
        sys.argv = ["opcua_conform.py", module] + sets
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "opcua_conform.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


NODESET = """<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:model</Uri><Uri /></NamespaceUris>
  <Aliases />
  <UAObject BrowseName="1:NoId" />
  <UAObject NodeId="s=text" BrowseName="1:TextId" />
  <UAObject NodeId="ns=9;i=1" BrowseName="1:FarAway" />
  <UAObjectType NodeId="ns=1;i=1" BrowseName="1:MachineType" />
  <UAObject NodeId="ns=1;i=10" BrowseName="1:Machine" ParentNodeId="i=85">
    <References>
      <Reference ReferenceType="HasTypeDefinition">ns=1;i=1</Reference>
      <Reference ReferenceType="i=35" IsForward="false">i=85</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=11" BrowseName="1:Serial" ParentNodeId="ns=1;i=10">
    <References>
      <Reference ReferenceType="i=40">i=68</Reference>
      <Reference ReferenceType="i=46" IsForward="false">ns=1;i=10</Reference>
      <Reference ReferenceType="i=47">ns=1;i=12</Reference>
    </References>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=12" BrowseName="Plain">
    <References>
      <Reference ReferenceType="i=40" />
    </References>
  </UAVariable>
</UANodeSet>
"""


class TheNodeSet(unittest.TestCase):
    def test_the_ids_of_the_file_are_keyed_by_uri(self):
        path = write("nodeset.xml", NODESET)
        by_id = nodeset.nodes_by_id(path)
        self.assertEqual(by_id[("urn:test:model", 10)], "Machine")
        self.assertEqual(by_id[("urn:test:model", 12)], "Plain")
        self.assertNotIn("FarAway", by_id.values())
        self.assertNotIn("TextId", by_id.values())
        self.assertEqual(nodeset.namespaces(path), [nodeset.CORE_NS, "urn:test:model", ""])

    def test_each_object_and_variable_gives_one_row(self):
        path = write("nodeset.xml", NODESET)
        rows = nodeset.rows(path, set())
        self.assertIn(("Machine", "UAObject", "i=85", "Organizes", "ns=1;i=1"), rows)
        self.assertIn(("Serial", "UAVariable", "Machine", "HasProperty", "PropertyType"), rows)
        self.assertIn(("Plain", "UAVariable", "", "?", "?"), rows)
        self.assertEqual(len(rows), 6)

    def test_names_pick_the_rows(self):
        path = write("nodeset.xml", NODESET)
        self.assertEqual([row[0] for row in nodeset.rows(path, {"Serial"})], ["Serial"])

    def test_the_command_line(self):
        path = write("nodeset.xml", NODESET)
        result, out = said(nodeset.main, [])
        self.assertEqual(result, 2)
        self.assertIn("nodeset.py", out)
        result, out = said(nodeset.main, [path, "Serial"])
        self.assertEqual(result, 0)
        self.assertIn("ref=HasProperty", out)
        old = sys.argv
        sys.argv = ["nodeset.py", path]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "nodeset.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
