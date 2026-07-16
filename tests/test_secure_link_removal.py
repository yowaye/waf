import importlib
import os
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from tests import integration_test


ROOT = Path(__file__).resolve().parents[1]


class SecureLinkRemovalTests(unittest.TestCase):
    def read(self, relative_path):
        return (ROOT / relative_path).read_text(encoding="utf-8")

    def test_runtime_uses_only_lua_hmac_sha256(self):
        runtime_files = (
            "nginx/site.conf",
            "nginx/engine.conf",
            "bin/ywaf",
            "install.sh",
            "lua/waf/cookie.lua",
            "lua/waf/crypto.lua",
            "lua/waf/handlers.lua",
            "lua/waf/secret.lua",
            "lua/waf/verifier.lua",
        )
        for relative_path in runtime_files:
            with self.subTest(path=relative_path):
                self.assertNotIn("secure_link", self.read(relative_path).lower())

        cookie = self.read("lua/waf/cookie.lua")
        self.assertNotIn("ngx.md5", cookie)
        self.assertRegex(cookie, r'require\s+["\']waf\.crypto["\']')

        site = self.read("nginx/site.conf")
        verifier = self.read("lua/waf/verifier.lua")
        crypto = self.read("lua/waf/crypto.lua")
        self.assertRegex(
            site,
            r'set_by_lua_block\s+\$waf_verified\s*\{[^}]*require\(["\']waf\.verifier["\']\)',
        )
        self.assertRegex(verifier, r'require\s+["\']waf\.cookie["\']')
        self.assertRegex(crypto, r"function\s+_M\.hmac_sha256_hex\s*\(")
        self.assertRegex(crypto, r"function\s+_M\.constant_time_equal\s*\(")

    def test_active_docs_require_lua_only_hmac_sha256(self):
        active_docs = ("README.md", "README_CN.md", "docs/deploy.md", "SECURITY.md")
        for relative_path in active_docs:
            text = self.read(relative_path)
            with self.subTest(path=relative_path):
                self.assertNotRegex(
                    text,
                    r"(?is)(?:requires?|requirement|needed|必须|需要).{0,100}secure_link",
                )
                self.assertIn("HMAC-SHA256", text)
                self.assertRegex(text, r"(?i)lua")

        for relative_path in ("README.md", "README_CN.md", "docs/deploy.md"):
            text = self.read(relative_path)
            with self.subTest(path=relative_path):
                for library in ("resty.sha256", "resty.string", "resty.random", "bit"):
                    self.assertIn(library, text)
                self.assertRegex(text, r"(?i)no\s+luarocks/opm|无需任何\s+luarocks/opm")
                self.assertIn("YWAF_ASSUME_LUA=1", text)

    def test_lua_only_nginx_can_init_and_detect_cookie_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            runtime = temp / "runtime"
            main_conf = temp / "nginx.conf"
            main_conf.write_text("events {}\nhttp {}\n", encoding="utf-8")

            fake_nginx = temp / "nginx"
            fake_nginx.write_text(
                textwrap.dedent(
                    f"""
                    #!/bin/sh
                    case "${{1:-}}" in
                      -V)
                        printf '%s\\n' 'nginx version: nginx/1.27.1' >&2
                        printf '%s\\n' 'configure arguments: --conf-path={main_conf} --add-dynamic-module=/build/lua-nginx-module-0.10.28' >&2
                        ;;
                      -t) exit 0 ;;
                      *) exit 0 ;;
                    esac
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            fake_nginx.chmod(0o755)

            env = os.environ.copy()
            env.update(
                {
                    "NGINX_BIN": str(fake_nginx),
                    "YWAF_DIR": str(runtime),
                    "YWAF_SECRET_FILE": str(runtime / "secret.conf"),
                }
            )

            init = subprocess.run(
                [str(ROOT / "bin/ywaf"), "init"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(init.returncode, 0, init.stdout + init.stderr)
            self.assertTrue((runtime / "engine.conf").is_file())
            self.assertTrue((runtime / "site.conf").is_file())
            secret = (runtime / "secret.conf").read_text(encoding="utf-8")
            self.assertRegex(secret, r'\Aset \$waf_secret "[0-9a-f]{64}";\n\Z')
            self.assertEqual(stat.S_IMODE((runtime / "secret.conf").stat().st_mode), 0o640)
            self.assertNotRegex(init.stdout + init.stderr, r"(?i)secure.link")

            detect = subprocess.run(
                [str(ROOT / "bin/ywaf"), "detect"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(detect.returncode, 0, detect.stdout + detect.stderr)
            self.assertIn("cookie verify : Lua HMAC-SHA256", detect.stdout)
            self.assertRegex(detect.stdout, r"(?i)advisory[^\n]*ywaf test")
            self.assertNotRegex(detect.stdout + detect.stderr, r"(?i)secure.link.*required")

    def test_nginx_without_openresty_or_lua_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            main_conf = temp / "nginx.conf"
            main_conf.write_text("events {}\nhttp {}\n", encoding="utf-8")
            fake_nginx = temp / "nginx"
            fake_nginx.write_text(
                textwrap.dedent(
                    f"""
                    #!/bin/sh
                    if [ "${{1:-}}" = "-V" ]; then
                      printf '%s\\n' 'nginx version: nginx/1.27.1' >&2
                      printf '%s\\n' 'configure arguments: --conf-path={main_conf} --with-http_ssl_module' >&2
                    fi
                    exit 0
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            fake_nginx.chmod(0o755)
            env = os.environ.copy()
            env.update(
                {
                    "NGINX_BIN": str(fake_nginx),
                    "YWAF_DIR": str(temp / "runtime"),
                    "YWAF_SECRET_FILE": str(temp / "runtime/secret.conf"),
                }
            )

            init = subprocess.run(
                [str(ROOT / "bin/ywaf"), "init"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(init.returncode, 0)
            self.assertRegex(init.stdout + init.stderr, r"(?i)lacks the Lua module")
            self.assertFalse((temp / "runtime/engine.conf").exists())

            env["YWAF_ASSUME_LUA"] = "1"
            assumed_init = subprocess.run(
                [str(ROOT / "bin/ywaf"), "init"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(
                assumed_init.returncode,
                0,
                assumed_init.stdout + assumed_init.stderr,
            )
            self.assertTrue((temp / "runtime/engine.conf").is_file())

            assumed_detect = subprocess.run(
                [str(ROOT / "bin/ywaf"), "detect"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(
                assumed_detect.returncode,
                0,
                assumed_detect.stdout + assumed_detect.stderr,
            )
            self.assertRegex(
                assumed_detect.stdout,
                r"(?i)lua module\s+: ASSUMED \(YWAF_ASSUME_LUA=1 override\)",
            )

    def test_openresty_version_signature_remains_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            fake_nginx = temp / "openresty"
            fake_nginx.write_text(
                textwrap.dedent(
                    """
                    #!/bin/sh
                    if [ "${1:-}" = "-V" ]; then
                      printf '%s\\n' 'nginx version: openresty/1.27.1.1' >&2
                    fi
                    exit 0
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            fake_nginx.chmod(0o755)
            env = os.environ.copy()
            env.update({"NGINX_BIN": str(fake_nginx), "YWAF_DIR": str(temp / "runtime")})

            detect = subprocess.run(
                [str(ROOT / "bin/ywaf"), "detect"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(detect.returncode, 0, detect.stdout + detect.stderr)
            self.assertRegex(detect.stdout, r"lua module\s+: yes")
            self.assertIn("cookie verify : Lua HMAC-SHA256", detect.stdout)

    def test_public_docs_are_self_contained(self):
        forbidden = ("placeholder", "GITHUB-SEO.md", "planning repo")
        for relative_path in ("docs/index.md", "docs/publish-checklist.md"):
            text = self.read(relative_path).casefold()
            with self.subTest(path=relative_path):
                for phrase in forbidden:
                    self.assertNotIn(phrase.casefold(), text)

        security = self.read("SECURITY.md")
        self.assertIn(
            "https://github.com/yowaye/waf/security/advisories/new",
            security,
        )

    def test_ci_runs_real_validation(self):
        workflow = self.read(".github/workflows/ci.yml")
        for forbidden in ("TODO", "|| true", "tests/test_delivery.py"):
            self.assertNotIn(forbidden, workflow)

        required_commands = (
            "python3 -m unittest -v tests.test_secure_link_removal",
            "bash -n bin/ywaf install.sh tests/harness/run-fault-tests.sh",
            "python3 -m py_compile tests/integration_test.py tests/test_secure_link_removal.py",
            "docker compose -f tests/harness/docker-compose.yml up --build -d",
            "docker compose -f tests/harness/docker-compose.yml exec -T ywaf "
            "resty -I /opt/ywaf-src/lua "
            "/opt/ywaf-src/tests/lua/crypto_cookie_test.lua",
            "docker compose -f tests/harness/docker-compose.yml exec -T ywaf "
            "openresty -c /etc/nginx/ywaf/tests/harness/nginx.conf -t",
            "docker compose -f tests/harness/docker-compose.yml exec -T ywaf "
            "bash /opt/ywaf-src/tests/harness/run-fault-tests.sh",
            "python3 tests/integration_test.py http://127.0.0.1:8080",
            "if: always()",
            "docker compose -f tests/harness/docker-compose.yml down "
            "--volumes --remove-orphans",
        )
        for command in required_commands:
            with self.subTest(command=command):
                self.assertIn(command, workflow)

    def test_integration_harness_bypasses_system_proxy_for_loopback_hosts(self):
        for base in (
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ):
            response = mock.Mock(status=204, headers={})
            response.read.return_value = b""
            with self.subTest(base=base):
                with (
                    mock.patch.object(
                        integration_test.DIRECT_OPENER,
                        "open",
                        return_value=response,
                    ) as direct_open,
                    mock.patch.object(
                        integration_test.urllib.request,
                        "urlopen",
                    ) as urlopen,
                ):
                    self.assertEqual(
                        integration_test.req(base, "/__waf/status"),
                        (204, {}, b""),
                    )
                    direct_open.assert_called_once()
                    urlopen.assert_not_called()

    def test_direct_opener_is_built_with_empty_proxy_and_no_redirect_handlers(self):
        with mock.patch.object(
            integration_test.urllib.request,
            "build_opener",
            wraps=integration_test.urllib.request.build_opener,
        ) as build_opener:
            importlib.reload(integration_test)

        configured_handlers = build_opener.call_args.args
        proxy_handlers = [
            handler
            for handler in configured_handlers
            if isinstance(handler, integration_test.urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies, {})

        redirect_handlers = [
            handler
            for handler in integration_test.DIRECT_OPENER.handlers
            if isinstance(
                handler,
                integration_test.urllib.request.HTTPRedirectHandler,
            )
        ]
        self.assertEqual(len(redirect_handlers), 1)
        self.assertIsNot(
            type(redirect_handlers[0]),
            integration_test.urllib.request.HTTPRedirectHandler,
        )
        self.assertIsNone(
            redirect_handlers[0].redirect_request(
                None,
                None,
                302,
                "Found",
                {},
                "https://example.com",
            )
        )

    def test_integration_harness_uses_normal_proxy_handling_for_remote_hosts(self):
        response = mock.Mock(status=204, headers={})
        response.read.return_value = b""
        with (
            mock.patch.object(integration_test.DIRECT_OPENER, "open") as direct_open,
            mock.patch.object(
                integration_test.urllib.request,
                "urlopen",
                return_value=response,
            ) as urlopen,
        ):
            self.assertEqual(
                integration_test.req("https://example.com", "/__waf/status"),
                (204, {}, b""),
            )
            urlopen.assert_called_once()
            direct_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
