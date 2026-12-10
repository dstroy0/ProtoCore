"""Tests for uaspace.py and uatree.py, the address space of a set of NodeSet2 files and its tree.

Usage: python tools/dev_env/uaspace_test.py

The tests write two small NodeSet2 files in build/test_uaspace/. The first file stands for the core namespace. The
second file is a model, and its nodes point into the first.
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

import uaspace  # noqa: E402
import uatree  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_uaspace")
MODEL_URI = "urn:test:model"

CORE = """<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri></Uri></NamespaceUris>
  <UAObjectType NodeId="i=58" BrowseName="BaseObjectType">
    <References>
      <Reference ReferenceType="HasProperty">i=900</Reference>
    </References>
  </UAObjectType>
  <UAVariable NodeId="i=900" BrowseName="BaseNote" />
  <UAObjectType NodeId="i=61" BrowseName="FolderType" />
</UANodeSet>
"""

MODEL = """<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri> urn:test:model </Uri></NamespaceUris>
  <Aliases />
  <UAModelChangeEvent NodeId="ns=1;i=9" BrowseName="1:Ignored" />
  <UAObject NodeId="bad id" BrowseName="1:NoKey" />
  <UAObjectType NodeId="ns=1;i=1000" BrowseName="1:MachineType">
    <References>
      <Reference ReferenceType="HasSubtype" IsForward="false">i=58</Reference>
      <Reference ReferenceType="HasSubtype">ns=1;i=1999</Reference>
      <Reference ReferenceType="i=47">ns=1;i=1001</Reference>
      <Reference ReferenceType="i=47">ns=1;i=1001</Reference>
      <Reference ReferenceType="i=17604">ns=1;i=1002</Reference>
      <Reference ReferenceType="i=47">ns=1;i=4040</Reference>
      <Reference ReferenceType="HasComponent">not a node id</Reference>
    </References>
  </UAObjectType>
  <UAVariable NodeId="ns=1;i=1001" BrowseName="1:Speed" />
  <UAObject NodeId="ns=1;i=1002" BrowseName="1:Identification">
    <References>
      <Reference ReferenceType="i=40">ns=1;i=1003</Reference>
      <Reference ReferenceType="i=47" IsForward="false">ns=1;i=1000</Reference>
      <Reference ReferenceType="i=48">ns=1;i=1001</Reference>
    </References>
  </UAObject>
  <UAObjectType NodeId="ns=1;i=1003" BrowseName="1:IdentificationType">
    <References>
      <Reference ReferenceType="i=46">ns=1;i=1004</Reference>
    </References>
  </UAObjectType>
  <UAVariable NodeId="ns=1;i=1004" BrowseName="1:Serial" />
  <UAObject NodeId="ns=1;i=2000" BrowseName="1:Machine">
    <References>
      <Reference ReferenceType="HasTypeDefinition">ns=1;i=1000</Reference>
      <Reference ReferenceType="Organizes">ns=1;i=2000</Reference>
      <Reference ReferenceType="i=47">ns=1;i=1001</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=2001" BrowseName="1:Loose">
    <References>
      <Reference ReferenceType="i=40">ns=7;i=5</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=2002" BrowseName="Machine" />
  <UAObject NodeId="i=85" BrowseName="Objects" />
</UANodeSet>
"""


def write(name, text):
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def files():
    os.makedirs(WORK, exist_ok=True)
    return [write("core.xml", CORE), write("model.xml", MODEL)]


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


class TheSpace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.space = uaspace.Space(files())

    def key(self, number):
        return (MODEL_URI, number)

    def test_the_model_nodes_are_keyed_by_their_uri(self):
        node = self.space.by_key[self.key(1000)]
        self.assertEqual((node.name, node.cls), ("MachineType", "UAObjectType"))
        self.assertEqual(node.supertype, (uaspace.CORE_NS, 58))

    def test_a_skipped_element_makes_no_node(self):
        names = {node.name for node in self.space.by_key.values()}
        self.assertNotIn("Ignored", names)
        self.assertNotIn("NoKey", names)

    def test_the_children_follow_the_type_and_its_supertype_once_each(self):
        children = [(ref, child.name) for ref, child in self.space.effective_children(self.key(2000))]
        self.assertEqual(
            children,
            [
                ("Organizes", "Machine"),
                ("HasComponent", "Speed"),
                ("HasAddIn", "Identification"),
                ("HasProperty", "BaseNote"),
            ],
        )

    def test_a_reverse_or_unknown_reference_adds_no_child(self):
        children = [child.name for _, child in self.space.effective_children(self.key(1002))]
        self.assertEqual(children, ["Serial"])

    def test_a_missing_or_absent_key_has_no_child(self):
        self.assertEqual(self.space.effective_children(None), [])
        self.assertEqual(self.space.effective_children(("urn:none", 1)), [])
        self.assertEqual(self.space.effective_children(self.key(2001)), [])

    def test_a_name_comes_from_the_node_or_from_the_key(self):
        self.assertEqual(self.space.name_of(self.key(1000)), "MachineType")
        self.assertEqual(self.space.name_of(("?7", 5)), "?7:5")
        self.assertEqual(self.space.name_of(None), "?")
        self.assertEqual(self.space.by_key[self.key(2001)].typedef, ("?7", 5))

    def test_the_candidates_are_every_node_of_the_name(self):
        self.assertEqual(len(self.space.candidates("Machine")), 2)
        self.assertEqual(self.space.candidates("Nothing"), [])

    def test_a_second_file_that_restates_a_node_keeps_one_node(self):
        space = uaspace.Space(files() + [os.path.join(WORK, "model.xml")])
        self.assertEqual(len(space.candidates("MachineType")), 1)


class TheTree(unittest.TestCase):
    def test_too_few_arguments_print_the_usage(self):
        result, out = said(uatree.main, ["Machine", "2"])
        self.assertEqual(result, 2)
        self.assertIn("uatree.py", out)

    def test_a_name_with_no_node_fails(self):
        result, out = said(uatree.main, ["Nothing", "2"] + files())
        self.assertEqual(result, 1)
        self.assertIn("no node published", out)

    def test_the_tree_stops_at_its_depth_and_at_a_loop(self):
        result, out = said(uatree.main, ["MachineType", "2"] + files())
        self.assertEqual(result, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0], "== MachineType (UAObjectType, type ?) ==")
        self.assertIn("    HasProperty    Serial", out)
        loop, _ = said(uatree.main, ["Machine", "5"] + files())
        self.assertEqual(loop, 0)

    def test_the_script_runs_as_a_program(self):
        old = sys.argv
        sys.argv = ["uatree.py", "Machine", "1"] + files()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "uatree.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
