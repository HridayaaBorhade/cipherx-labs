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
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")
            self.assertIn(
                "default-src 'self'",
                response.headers["Content-Security-Policy"],
            )
        with urlopen(f"{self.base_url}/api/health") as response:
            self.assertEqual(json.load(response), {"status": "ok"})

    def _post(self, body, content_type="application/json", headers=None):
        request_headers = {"Content-Type": content_type}
        if headers:
            request_headers.update(headers)
        request = Request(
            f"{self.base_url}/api/analyze",
            data=body,
            headers=request_headers,
            method="POST",
        )
        return urlopen(request)

    def test_analysis_endpoint_and_invalid_payload(self):
        with self._post(
            json.dumps({"type": "url", "input": "http://192.0.2.10/login"}).encode()
        ) as response:
            result = json.load(response)
            self.assertEqual(result["type"], "url")
            self.assertGreater(result["score"], 0)

        with self.assertRaises(HTTPError) as error:
            self._post(b'{"type":')
        self.assertEqual(error.exception.code, 400)

    def test_api_rejects_cross_origin_wrong_content_type_and_invalid_types(self):
        body = json.dumps({"type": "url", "input": "example.com"}).encode()
        requests = (
            (body, "application/json", {"Origin": "https://attacker.example"}, 403),
            (body, "text/plain", {}, 415),
            (b'{"type":"url","input":null}', "application/json", {}, 400),
        )
        for request_body, content_type, headers, expected_status in requests:
            with self.subTest(expected_status=expected_status):
                with self.assertRaises(HTTPError) as error:
                    self._post(request_body, content_type, headers)
                self.assertEqual(error.exception.code, expected_status)

    def test_api_rejects_oversized_request_body(self):
        body = b" " * (64 * 1024 + 1)
        with self.assertRaises(HTTPError) as error:
            self._post(body)
        self.assertEqual(error.exception.code, 413)


if __name__ == "__main__":
    unittest.main()
