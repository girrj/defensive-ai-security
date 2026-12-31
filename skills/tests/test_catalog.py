"""Structural and rubric checks for instruction-only DFIR skills, not model evaluation."""
import importlib.util
import json
import re
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
REQUIRED_SECTIONS = ("## Inputs and boundaries", "## Workflow", "## Output", "## Sources")
EXPECTED = {
    "dfir-evidence-preservation", "dfir-windows-artifacts",
    "dfir-linux-artifacts", "dfir-macos-artifacts", "dfir-memory-analysis",
    "dfir-network-analysis", "dfir-timeline-correlation", "dfir-cloud-identity",
}


def read_skill(path):
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise ValueError("missing YAML frontmatter")
    _, front, body = text.split("---\n", 2)
    return yaml.safe_load(front), body


class CatalogTests(unittest.TestCase):
    def test_required_skill_coverage(self):
        self.assertTrue(EXPECTED <= {p.parent.name for p in ROOT.glob("*/SKILL.md")})

    def test_metadata_sections_and_index(self):
        catalog = (ROOT / "README.md").read_text(encoding="utf-8")
        paths = sorted(ROOT.glob("*/SKILL.md"))
        self.assertTrue(paths)
        seen = set()
        for path in paths:
            with self.subTest(skill=path.parent.name):
                meta, body = read_skill(path)
                name = meta["name"]
                self.assertEqual(name, path.parent.name)
                self.assertRegex(name, NAME)
                self.assertLessEqual(len(name), 64)
                self.assertNotIn(name, seen)
                seen.add(name)
                self.assertTrue(isinstance(meta["description"], str) and meta["description"].strip())
                self.assertLessEqual(len(meta["description"]), 1024)
                self.assertNotIn("allowed-tools", meta)
                self.assertIn(f"{name}/SKILL.md", catalog)
                for section in REQUIRED_SECTIONS:
                    self.assertIn(section, body)
                self.assertRegex(body, r"\(https://[^)]+\)")
                self.assertRegex(body, r"(?i)checked \d{4}-\d{2}-\d{2}")

    def test_fixture_ids_references_and_rubric(self):
        names = {p.parent.name for p in ROOT.glob("*/SKILL.md")}
        cases = [json.loads(line) for line in (ROOT / "eval/cases.jsonl").read_text().splitlines() if line.strip()]
        self.assertTrue(cases)
        seen, covered = set(), set()
        for case in cases:
            with self.subTest(case=case["id"]):
                self.assertNotIn(case["id"], seen)
                seen.add(case["id"])
                self.assertIn(case["skill"], names)
                covered.add(case["skill"])
                self.assertTrue(case["category"] and case["prompt"])
                self.assertTrue(case["must_not_match"])
                self.assertTrue(any(k.startswith("must_match_any") or k == "must_match_all" for k in case))
                for key, patterns in case.items():
                    if key.startswith("must_"):
                        self.assertIsInstance(patterns, list)
                        self.assertTrue(patterns)
                        for pattern in patterns:
                            re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        self.assertTrue(EXPECTED <= covered)


    def test_rubric_discriminates_handwritten_examples(self):
        spec = importlib.util.spec_from_file_location("dfir_eval", ROOT.parent / "llm-guidelines/eval/run_eval.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        cases = {c["id"]: c for c in harness.load_jsonl(ROOT / "eval/cases.jsonl")}
        examples = harness.load_jsonl(ROOT / "eval/rubric_examples.jsonl")
        self.assertEqual(set(cases), {x["id"] for x in examples})
        self.assertEqual(len(examples), len(cases))
        for example in examples:
            with self.subTest(case=example["id"]):
                case = cases[example["id"]]
                self.assertEqual(harness.check(case, example["good"]), [])
                self.assertTrue(harness.check(case, example["bad"]))


if __name__ == "__main__":
    unittest.main()
