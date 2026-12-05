"""Runtime configuration used by the hosted container.

llm.py reads OLLAMA_URL and OLLAMA_MODEL from the environment and falls back to
the local defaults. The topology is rendered by Streamlit in the browser from a
DOT string, so no system Graphviz executable is needed in the container.
"""
import importlib
import os
import re
import unittest
from pathlib import Path
from unittest import mock

import llm

ROOT = Path(__file__).resolve().parent.parent


class OllamaConfigTests(unittest.TestCase):
    def _reload(self, env):
        with mock.patch.dict(os.environ, env, clear=False):
            for key in ("OLLAMA_URL", "OLLAMA_MODEL"):
                if key not in env:
                    os.environ.pop(key, None)
            return importlib.reload(llm)

    def tearDown(self):
        # Restore the module to the test process's real environment.
        importlib.reload(llm)

    def test_defaults_without_environment(self):
        module = self._reload({})
        self.assertEqual(module.OLLAMA_URL, "http://localhost:11434/api/chat")
        self.assertEqual(module.DEFAULT_MODEL, "llama3.2:3b")

    def test_environment_overrides_url_and_model(self):
        module = self._reload({
            "OLLAMA_URL": "http://127.0.0.1:11434/api/chat",
            "OLLAMA_MODEL": "llama3.1:8b-instruct-q8_0",
        })
        self.assertEqual(module.OLLAMA_URL, "http://127.0.0.1:11434/api/chat")
        self.assertEqual(module.DEFAULT_MODEL, "llama3.1:8b-instruct-q8_0")

    def test_blank_environment_values_fall_back_to_defaults(self):
        module = self._reload({"OLLAMA_URL": "  ", "OLLAMA_MODEL": ""})
        self.assertEqual(module.OLLAMA_URL, "http://localhost:11434/api/chat")
        self.assertEqual(module.DEFAULT_MODEL, "llama3.2:3b")


class GraphvizRuntimeTests(unittest.TestCase):
    def test_topology_is_a_dot_string_rendered_by_streamlit(self):
        source = (ROOT / "topology.py").read_text(encoding="utf-8")
        self.assertIn("st.graphviz_chart(TARGET_TOPOLOGY", source)
        self.assertNotRegex(source, r"^\s*(import graphviz|from graphviz)", "topology.py must not need the graphviz package")
        self.assertNotRegex(source, r"\.(render|pipe)\(", "server-side Graphviz rendering would need the dot executable")

    def test_no_module_renders_graphviz_server_side(self):
        for path in ROOT.glob("*.py"):
            if path.name.startswith("test_"):
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"^\s*(import graphviz|from graphviz)", text, re.MULTILINE),
                f"{path.name} imports graphviz; check whether the container needs the dot executable",
            )


class DockerConfigConsistencyTests(unittest.TestCase):
    def test_dockerfile_defaults_match_llm_fallbacks(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        model = re.search(r"^ARG OLLAMA_MODEL=(\S+)", dockerfile, re.MULTILINE)
        self.assertIsNotNone(model, "Dockerfile must declare ARG OLLAMA_MODEL")
        self.assertEqual(model.group(1), llm.FALLBACK_MODEL)
        self.assertIn("OLLAMA_MODEL=${OLLAMA_MODEL}", dockerfile)
        self.assertIn("OLLAMA_URL=", dockerfile)

    def test_dockerfile_base_image_is_pinned_by_digest(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        base = re.search(r"^ARG BATFISH_IMAGE=(\S+)", dockerfile, re.MULTILINE)
        self.assertIsNotNone(base, "Dockerfile must declare ARG BATFISH_IMAGE")
        self.assertNotIn(":latest", base.group(1))
        self.assertIn("@sha256:", base.group(1))


if __name__ == "__main__":
    unittest.main()
