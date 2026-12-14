#!/usr/bin/env python3
"""Hermetic tests for angr_taint.py's definition dependency walk.

`definitions_reach` decides whether a source definition is an ancestor of a
sink-argument definition. angr itself is stubbed: the cases below pin both graph
shapes the helper must accept — the DepGraph wrapper current releases return and
the bare networkx DiGraph older releases expose — because a DiGraph's `graph`
attribute is its attribute dict, not a graph.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest


REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "crates" / "fat_taint" / "scripts" / "angr_taint.py"


def load_angr_taint():
    """Import the script with `angr` stubbed out."""
    sys.modules.setdefault("angr", types.ModuleType("angr"))
    spec = importlib.util.spec_from_file_location("angr_taint_definition_reach", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeGraph:
    def __init__(self, edges):
        self._edges = edges

    def has_node(self, node):
        return node in self._edges or any(node in preds for preds in self._edges.values())

    def predecessors(self, node):
        return iter(self._edges.get(node, ()))


class BareDiGraph(FakeGraph):
    """A networkx-like DiGraph: `.graph` is its attributes dict, not a graph."""

    def __init__(self, edges):
        super().__init__(edges)
        self.graph = {}


class DepGraphWrapper:
    """The wrapper current angr releases return from ReachingDefinitions."""

    def __init__(self, graph):
        self.graph = graph


class DefinitionReachTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_angr_taint()

    def reach(self, dep_graph, sources, sinks):
        rd = types.SimpleNamespace(dep_graph=dep_graph)
        return self.module.definitions_reach(rd, sources, sinks)

    def test_overlapping_definitions_confirm(self) -> None:
        self.assertTrue(self.reach(FakeGraph({}), {"sink"}, {"sink"}))

    def test_wrapped_dep_graph_walks_ancestors(self) -> None:
        graph = FakeGraph({"sink": ("spill",), "spill": ("source",)})
        self.assertTrue(self.reach(DepGraphWrapper(graph), {"source"}, {"sink"}))

    def test_bare_digraph_is_walked_not_its_attribute_dict(self) -> None:
        graph = BareDiGraph({"sink": ("spill",), "spill": ("source",)})
        self.assertTrue(self.reach(graph, {"source"}, {"sink"}))

    def test_unreachable_definitions_do_not_confirm(self) -> None:
        graph = FakeGraph({"sink": ("other",), "other": ()})
        self.assertFalse(self.reach(DepGraphWrapper(graph), {"source"}, {"sink"}))

    def test_cyclic_graph_terminates_without_confirming(self) -> None:
        graph = FakeGraph({"sink": ("a",), "a": ("b",), "b": ("a",)})
        self.assertFalse(self.reach(DepGraphWrapper(graph), {"source"}, {"sink"}))

    def test_missing_dependency_graph_does_not_confirm(self) -> None:
        rd = types.SimpleNamespace()
        self.assertFalse(self.module.definitions_reach(rd, {"source"}, {"sink"}))

    def test_wrapper_without_graph_does_not_confirm(self) -> None:
        self.assertFalse(self.reach(types.SimpleNamespace(graph=None), {"source"}, {"sink"}))


if __name__ == "__main__":
    unittest.main()
