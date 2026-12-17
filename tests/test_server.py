import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cipherx.server import _Handler


class DashboardServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_dashboard_and_health_endpoint(self):
        with urlopen(self.base_url) as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"Threat triage", response.read())
        with urlopen(f"{self.base_url}/api/health") as response:
            self.assertEqual(json.load(response), {"status": "ok"})

    def test_analysis_endpoint_and_invalid_payload(self):
        request = Request(
            f"{self.base_url}/api/analyze",
            data=json.dumps({"type": "url", "input": "http://192.0.2.10/login"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request) as response:
            result = json.load(response)
            self.assertEqual(result["type"], "url")
            self.assertGreater(result["score"], 0)

        invalid = Request(
            f"{self.base_url}/api/analyze",
            data=b'{"type":',
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(invalid)
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
