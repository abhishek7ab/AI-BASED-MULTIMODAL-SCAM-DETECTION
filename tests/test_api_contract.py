"""HTTP boundary regressions, isolated from model artifacts and external services.

Run with: python -m unittest discover -s tests -p test_api_contract.py
"""
import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient


def load_api():
    """Load a separate API module with a stub for the heavyweight inference package."""
    fusion = types.ModuleType("fusion")
    fusion.analyze_multimodal = Mock()
    spec = importlib.util.spec_from_file_location(
        "_isolated_scam_api", Path(__file__).resolve().parents[1] / "api.py"
    )
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"fusion": fusion, spec.name: module}):
        spec.loader.exec_module(module)
    return module, fusion.analyze_multimodal


class ApiContractTests(unittest.TestCase):
    def setUp(self):
        self.api, self.predict = load_api()
        self.predict.return_value.to_dict.return_value = {"verdict": "SUSPICIOUS"}
        self.client = TestClient(self.api.app)
        self.addCleanup(self.client.close)

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_json_trims_text_and_url(self):
        response = self.client.post("/api/analyze/json", json={
            "text": "  hello  ", "url": "  https://example.invalid  ",
            "explainer_provider": "deterministic",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"verdict": "SUSPICIOUS"})
        self.predict.assert_called_once_with(
            url="https://example.invalid", text="hello",
            include_domain_intelligence=False, explainer_provider="deterministic",
        )

    def test_empty_inputs_rejected(self):
        for endpoint, kwargs in [
            ("/api/analyze/json", {"json": {"text": "  "}}),
            ("/api/analyze", {"data": {"url": "  "}}),
        ]:
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.client.post(endpoint, **kwargs).status_code, 400)
        self.predict.assert_not_called()

    def test_upload_uses_server_path_and_cleans_up_on_success(self):
        paths = []

        def infer(**kwargs):
            path = Path(kwargs["audio_path"])
            paths.append(path)
            self.assertEqual(path.name, "audio.wav")
            self.assertEqual(path.read_bytes(), b"sample")
            return Mock(to_dict=Mock(return_value={"verdict": "SUSPICIOUS"}))

        self.predict.side_effect = infer
        response = self.client.post("/api/analyze", files={
            "audio": ("../../user.wav", b"sample", "audio/wav"),
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].parent.exists())

    def test_oversize_upload_rejected_and_cleaned_up(self):
        original = self.api.tempfile.TemporaryDirectory
        with tempfile.TemporaryDirectory() as root:
            def temporary(**kwargs):
                return original(dir=root, **kwargs)
            with patch.object(self.api.tempfile, "TemporaryDirectory", side_effect=temporary):
                with patch.object(self.api, "MAX_AUDIO_BYTES", 4):
                    response = self.client.post("/api/analyze", files={
                        "audio": ("audio.wav", b"12345", "audio/wav"),
                    })
            self.assertEqual(response.status_code, 413)
            self.assertEqual(list(Path(root).iterdir()), [])
        self.predict.assert_not_called()

    def test_empty_upload_rejected(self):
        response = self.client.post("/api/analyze", files={
            "screenshot": ("image.png", b"", "image/png"),
        })
        self.assertEqual(response.status_code, 400)
        self.predict.assert_not_called()

    def test_inference_error_is_generic_and_upload_removed(self):
        paths = []

        def fail(**kwargs):
            if kwargs.get("screenshot_path"):
                paths.append(Path(kwargs["screenshot_path"]))
            raise RuntimeError("private internal path")

        self.predict.side_effect = fail
        with self.assertLogs("scam_detection_api", level="ERROR"):
            responses = [
                self.client.post("/api/analyze/json", json={"text": "hello"}),
                self.client.post("/api/analyze", files={
                    "screenshot": ("image.png", b"sample", "image/png"),
                }),
            ]
        for response in responses:
            self.assertEqual(response.status_code, 500)
            self.assertNotIn("private internal path", response.text)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].parent.exists())


if __name__ == "__main__":
    unittest.main()
