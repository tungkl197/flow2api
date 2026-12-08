"""Tests for interactive browser login account addition and extension callback."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import FastAPI
import httpx

from src.api import admin
from src.core.database import Database
from src.core.i18n import I18nMiddleware
from src.core.models import Token
from src.services.browser_login_service import (
    BrowserLoginService,
    LOGIN_EXTENSION_SOURCE_DIR,
)
from src.services.concurrency_manager import ConcurrencyManager
from src.services.token_manager import TokenManager


SAMPLE_J2TEAM_COOKIES = json.dumps(
    {
        "url": "https://flow.google.com",
        "cookies": [
            {
                "name": "OSID",
                "value": "flow-session-osid",
                "domain": "flow.google.com",
                "hostOnly": True,
                "path": "/",
                "secure": True,
                "httpOnly": True,
            },
            {
                "name": "SAPISID",
                "value": "google-account-sapisid",
                "domain": ".google.com",
                "hostOnly": False,
                "path": "/",
                "secure": True,
                "httpOnly": False,
            },
            {
                "name": "SID",
                "value": "google-account-sid",
                "domain": ".google.com",
                "hostOnly": False,
                "path": "/",
                "secure": True,
                "httpOnly": True,
            },
        ],
    }
)


class FakePopen:
    def __init__(self, args, **_kwargs):
        self.args = list(args)
        self.pid = 43210
        self.returncode = None
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = 0
        self.killed = True

    def kill(self):
        self.returncode = -9
        self.killed = True

    def wait(self, timeout=None):
        _ = timeout
        self.returncode = 0
        return 0


class BrowserLoginTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        workspace_tmp = Path(__file__).resolve().parents[1] / "tmp"
        workspace_tmp.mkdir(exist_ok=True)
        self.temp_dir = tempfile.TemporaryDirectory(dir=str(workspace_tmp))
        self.db = Database(str(Path(self.temp_dir.name) / "flow_test.db"))
        await self.db.init_db()

        self.flow = MagicMock()
        self.flow.FRONTEND_ACCESS_TOKEN = "frontend-static-token"
        self.flow.get_updated_flow_cookies = MagicMock(side_effect=lambda c: c)
        self.flow.st_to_at = AsyncMock(
            return_value={
                "access_token": "frontend-static-token",
                "expires": "2027-01-01T00:00:00Z",
                "google_cookies": SAMPLE_J2TEAM_COOKIES,
            }
        )
        self.flow.get_credits = AsyncMock(
            return_value={
                "credits": 1500,
                "userPaygateTier": "PAYGATE_TIER_ONE",
            }
        )
        project_counter = 0

        async def fake_create_project(*_args, **_kwargs):
            nonlocal project_counter
            project_counter += 1
            return f"proj-uuid-{project_counter}"

        self.flow.create_project = AsyncMock(side_effect=fake_create_project)

        self.token_manager = TokenManager(self.db, self.flow)
        self.concurrency_manager = ConcurrencyManager()
        await self.concurrency_manager.initialize([])

        self.login_service = BrowserLoginService()
        self.created_procs: list[FakePopen] = []

        def spawn_fake_proc(args, **kwargs):
            proc = FakePopen(args, **kwargs)
            self.created_procs.append(proc)
            return proc

        self.patches = [
            patch.object(admin, "db", self.db),
            patch.object(admin, "token_manager", self.token_manager),
            patch.object(admin, "concurrency_manager", self.concurrency_manager),
            patch.object(admin, "browser_login_service", self.login_service),
            patch(
                "src.services.browser_login_service. TMP_ROOT_DIR".replace(" ", ""),
                Path(self.temp_dir.name) / "tmp",
            ),
            patch(
                "src.services.browser_login_service.resolve_login_browser_executable",
                return_value="C:/fake/chromium/chrome.exe",
            ),
            patch(
                "src.services.browser_login_service._is_headless_docker_blocked",
                return_value=False,
            ),
            patch(
                "src.services.browser_login_service.subprocess.Popen",
                side_effect=spawn_fake_proc,
            ),
            patch.object(
                BrowserLoginService,
                "_terminate_process_sync",
                side_effect=lambda proc: proc.terminate() if proc else None,
            ),
        ]
        for p in self.patches:
            p.start()

        app = FastAPI()
        app.add_middleware(I18nMiddleware)
        app.include_router(admin.router)
        app.dependency_overrides[admin.verify_admin_token] = lambda: "test-admin-token"

        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        )

    async def asyncTearDown(self):
        await self.login_service.shutdown()
        await self.client.aclose()
        for p in reversed(self.patches):
            p.stop()
        self.temp_dir.cleanup()

    async def test_container_login_starts_remote_viewer_and_returns_novnc_url(self):
        with patch(
            "src.services.browser_login_service._use_remote_viewer",
            return_value=True,
        ), patch(
            "src.services.browser_login_service._remote_viewer_unavailable_reason",
            return_value="",
        ), patch(
            "src.services.browser_login_service.find_novnc_web_dir",
            return_value="/usr/share/novnc",
        ), patch.object(admin, "_is_in_container", return_value=True):
            resp = await self.client.post("/api/tokens/browser-login/start", json={})
            self.assertEqual(resp.status_code, 200, resp.text)
            data = resp.json()
            url = data["remote_viewer_url"]
            self.assertTrue(url.startswith("http://127.0.0.1:6080/vnc.html?"))
            self.assertIn("autoconnect=1", url)
            self.assertIn("password=", url)
            self.assertNotIn("remote_viewer", data)

            # x11vnc + websockify + browser were spawned.
            names = [Path(p.args[0]).name for p in self.created_procs]
            self.assertEqual(names[:2], ["x11vnc", "websockify"])
            browser_args = self.created_procs[2].args
            self.assertIn("--disable-dev-shm-usage", browser_args)

            status_resp = await self.client.get(
                f"/api/tokens/browser-login/status/{data['session_id']}"
            )
            self.assertIn("remote_viewer_url", status_resp.json())

            cancel_resp = await self.client.post(
                f"/api/tokens/browser-login/cancel/{data['session_id']}", json={}
            )
            self.assertEqual(cancel_resp.status_code, 200)
            await asyncio.sleep(0.1)
            self.assertTrue(all(p.killed for p in self.created_procs))

    async def test_container_without_viewer_components_returns_actionable_error(self):
        with patch(
            "src.services.browser_login_service._use_remote_viewer",
            return_value=True,
        ), patch(
            "src.services.browser_login_service._remote_viewer_unavailable_reason",
            return_value="missing x11vnc",
        ):
            resp = await self.client.post("/api/tokens/browser-login/start", json={})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.created_procs, [])

    def test_extension_manifest_and_files_exist(self):
        manifest_path = LOGIN_EXTENSION_SOURCE_DIR / "manifest.json"
        bg_path = LOGIN_EXTENSION_SOURCE_DIR / "background.js"
        self.assertTrue(manifest_path.is_file())
        self.assertTrue(bg_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertIn("cookies", manifest["permissions"])
        self.assertIn("scripting", manifest["permissions"])
        self.assertIn("http://*/*", manifest["host_permissions"])
        self.assertIn("https://*/*", manifest["host_permissions"])
        self.assertEqual(manifest["background"]["service_worker"], "background.js")

    async def test_browser_login_adds_new_account_with_defaults_and_closes_browser(self):
        start_resp = await self.client.post("/api/tokens/browser-login/start", json={})
        self.assertEqual(start_resp.status_code, 200)
        start_data = start_resp.json()
        self.assertTrue(start_data["success"])
        self.assertEqual(start_data["status"], "waiting_login")
        session_id = start_data["session_id"]

        self.assertEqual(len(self.created_procs), 1)
        launched_args = self.created_procs[0].args
        self.assertTrue(any(arg.startswith("--load-extension=") for arg in launched_args))
        self.assertEqual(launched_args[-1], "https://flow.google.com/projects")

        session_obj = self.login_service._sessions[session_id]
        cfg_file = session_obj.workspace_dir / "ext" / "session_config.json"
        self.assertTrue(cfg_file.is_file())
        ext_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(ext_cfg["sessionId"], session_id)
        self.assertEqual(ext_cfg["apiBaseUrl"], "http://127.0.0.1:8000")

        # Wrong secret must be rejected with 403
        bad_cb = await self.client.post(
            "/api/tokens/browser-login/callback",
            json={
                "session_id": session_id,
                "secret": "wrong-secret",
                "email": "newuser@gmail.com",
                "google_cookies": SAMPLE_J2TEAM_COOKIES,
            },
        )
        self.assertEqual(bad_cb.status_code, 403)

        # Valid extension callback
        cb_resp = await self.client.post(
            "/api/tokens/browser-login/callback",
            json={
                "session_id": session_id,
                "secret": ext_cfg["secret"],
                "email": "NewUser@Gmail.com",
                "google_cookies": SAMPLE_J2TEAM_COOKIES,
            },
        )
        self.assertEqual(cb_resp.status_code, 200)
        cb_data = cb_resp.json()
        self.assertTrue(cb_data["success"])
        self.assertEqual(cb_data["action"], "added")
        self.assertEqual(cb_data["email"], "newuser@gmail.com")

        # Poll status from admin UI
        status_resp = await self.client.get(
            f"/api/tokens/browser-login/status/{session_id}",
            headers={"Accept-Language": "en"},
        )
        self.assertEqual(status_resp.status_code, 200)
        status_data = status_resp.json()
        self.assertEqual(status_data["status"], "succeeded")
        self.assertEqual(status_data["email"], "newuser@gmail.com")

        # Verify default token settings in database
        tokens = await self.db.get_all_tokens()
        self.assertEqual(len(tokens), 1)
        saved = tokens[0]
        self.assertEqual(saved.email, "newuser@gmail.com")
        self.assertEqual(saved.login_account, "newuser@gmail.com")
        self.assertTrue(saved.is_active)
        self.assertEqual(saved.protocol_mode, "protocol")
        self.assertTrue(saved.auto_refresh_enabled)
        self.assertEqual(saved.refresh_interval_minutes, 120)
        self.assertTrue(saved.image_enabled)
        self.assertTrue(saved.video_enabled)
        self.assertEqual(saved.image_concurrency, -1)
        self.assertEqual(saved.video_concurrency, -1)
        self.assertEqual(saved.credits, 1500)

        # Wait for delayed browser termination & temp workspace cleanup
        await asyncio.sleep(1.5)
        self.assertTrue(self.created_procs[0].killed)
        self.assertFalse(session_obj.workspace_dir.exists())

    async def test_browser_login_updates_existing_disabled_account(self):
        existing_id = await self.db.add_token(
            Token(
                st="old-st",
                at="old-at",
                email="existing@gmail.com",
                login_account="existing@gmail.com",
                google_cookies="OSID=old; SID=old",
                is_active=False,
                protocol_mode="protocol",
            )
        )

        start_resp = await self.client.post("/api/tokens/browser-login/start", json={})
        session_id = start_resp.json()["session_id"]
        secret = self.login_service._sessions[session_id].secret

        cb_resp = await self.client.post(
            "/api/tokens/browser-login/callback",
            json={
                "session_id": session_id,
                "secret": secret,
                "email": "existing@gmail.com",
                "google_cookies": SAMPLE_J2TEAM_COOKIES,
            },
        )
        self.assertEqual(cb_resp.status_code, 200)
        self.assertEqual(cb_resp.json()["action"], "updated")
        self.assertEqual(cb_resp.json()["token_id"], existing_id)

        all_tokens = await self.db.get_all_tokens()
        self.assertEqual(len(all_tokens), 1)
        updated = await self.db.get_token(existing_id)
        self.assertTrue(updated.is_active)
        self.assertEqual(updated.google_cookies, SAMPLE_J2TEAM_COOKIES)

    async def test_browser_login_failure_reports_error_and_cleans_up(self):
        self.flow.st_to_at.side_effect = RuntimeError("Flow access denied for account")

        start_resp = await self.client.post("/api/tokens/browser-login/start", json={})
        session_id = start_resp.json()["session_id"]
        session_obj = self.login_service._sessions[session_id]

        cb_resp = await self.client.post(
            "/api/tokens/browser-login/callback",
            json={
                "session_id": session_id,
                "secret": session_obj.secret,
                "email": "blocked@gmail.com",
                "google_cookies": SAMPLE_J2TEAM_COOKIES,
            },
        )
        self.assertEqual(cb_resp.status_code, 400)
        self.assertFalse(cb_resp.json()["success"])

        status_resp = await self.client.get(
            f"/api/tokens/browser-login/status/{session_id}"
        )
        self.assertEqual(status_resp.json()["status"], "failed")
        self.assertIn("Flow access denied", status_resp.json()["error"])

        await asyncio.sleep(1.5)
        self.assertTrue(self.created_procs[0].killed)
        self.assertFalse(session_obj.workspace_dir.exists())

    async def test_manual_browser_close_marks_session_failed(self):
        start_resp = await self.client.post("/api/tokens/browser-login/start", json={})
        session_id = start_resp.json()["session_id"]

        # Simulate user manually closing the Chromium window
        self.created_procs[0].returncode = 0

        # First poll starts grace timer
        first_poll = await self.client.get(
            f"/api/tokens/browser-login/status/{session_id}"
        )
        self.assertEqual(first_poll.json()["status"], "waiting_login")

        await asyncio.sleep(1.1)
        second_poll = await self.client.get(
            f"/api/tokens/browser-login/status/{session_id}"
        )
        self.assertEqual(second_poll.json()["status"], "failed")
        self.assertEqual(second_poll.json()["error"], "浏览器已关闭，未完成账号登录")


if __name__ == "__main__":
    unittest.main()
