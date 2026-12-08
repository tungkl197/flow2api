"""Browser-based interactive Google Flow account login service."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from ..core.logger import debug_logger


PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOGIN_EXTENSION_SOURCE_DIR = PROJECT_ROOT / "extension" / "login_helper"
TMP_ROOT_DIR = PROJECT_ROOT / "tmp"

DEFAULT_LOGIN_URL = "https://flow.google.com/projects"
DEFAULT_LOGIN_TIMEOUT_SECONDS = 300
DEFAULT_REFRESH_INTERVAL_MINUTES = 120


def _is_in_container() -> bool:
    return (
        os.path.exists("/.dockerenv")
        or bool(os.environ.get("DOCKER_CONTAINER"))
        or bool(os.environ.get("KUBERNETES_SERVICE_HOST"))
    )


def _use_remote_viewer() -> bool:
    return _is_in_container() and os.name != "nt"


def _is_headless_docker_blocked() -> bool:
    if not _is_in_container():
        return False
    if os.name != "nt" and os.environ.get("DISPLAY"):
        return False
    allow_flag = os.environ.get("ALLOW_DOCKER_HEADED_CAPTCHA", "") or os.environ.get(
        "ALLOW_DOCKER_BROWSER_CAPTCHA", ""
    )
    return allow_flag.strip().lower() not in {"1", "true", "yes", "on"}


_NOVNC_WEB_DIR_CANDIDATES = (
    "/usr/share/novnc",
    "/opt/novnc",
)


def find_novnc_web_dir() -> str:
    configured = os.environ.get("NOVNC_WEB_DIR", "").strip()
    candidates = ([configured] if configured else []) + list(_NOVNC_WEB_DIR_CANDIDATES)
    for path in candidates:
        if path and (Path(path) / "vnc.html").is_file():
            return str(Path(path))
    return ""


def get_remote_viewer_ws_port() -> int:
    try:
        return int(os.environ.get("LOGIN_NOVNC_PORT", "6080"))
    except ValueError:
        return 6080


def get_remote_viewer_public_port() -> int:
    try:
        return int(os.environ.get("LOGIN_NOVNC_PUBLIC_PORT", "") or get_remote_viewer_ws_port())
    except ValueError:
        return get_remote_viewer_ws_port()


def _remote_viewer_unavailable_reason() -> str:
    """Return an empty string when the in-container remote login viewer can run."""
    if not os.environ.get("DISPLAY"):
        return "容器内没有可用的虚拟显示器，请使用 docker-compose.headed.yml 重新构建并启动容器"
    if not shutil.which("x11vnc") or not shutil.which("websockify") or not find_novnc_web_dir():
        return "容器镜像缺少远程登录组件 (x11vnc / noVNC)，请使用 docker-compose.headed.yml 重新构建镜像"
    return ""

def _candidate_playwright_roots() -> List[Path]:
    roots: List[Path] = []
    env_path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    try:
        import playwright

        pkg_dir = Path(playwright.__file__).resolve().parent
        local_browsers = pkg_dir / "driver" / "package" / ".local-browsers"
        if env_path == "0":
            roots.append(local_browsers)
        elif env_path:
            roots.append(Path(env_path))
        roots.append(local_browsers)
    except Exception:
        if env_path and env_path != "0":
            roots.append(Path(env_path))

    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(
            Path.home() / "AppData" / "Local"
        )
        roots.append(Path(local_app) / "ms-playwright")
    elif sys.platform == "darwin":
        roots.append(Path.home() / "Library" / "Caches" / "ms-playwright")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        roots.append(Path(xdg) / "ms-playwright")

    unique_roots: List[Path] = []
    seen = set()
    for r in roots:
        norm = os.path.normcase(os.path.normpath(str(r)))
        if norm not in seen and r.is_dir():
            seen.add(norm)
            unique_roots.append(r)
    return unique_roots


def find_playwright_chromium() -> str:
    rel_bins = [
        Path("chrome-win64") / "chrome.exe",
        Path("chrome-win") / "chrome.exe",
        Path("chrome-linux64") / "chrome",
        Path("chrome-linux") / "chrome",
        Path("chrome-mac-arm64")
        / "Google Chrome for Testing.app"
        / "Contents"
        / "MacOS"
        / "Google Chrome for Testing",
        Path("chrome-mac")
        / "Google Chrome for Testing.app"
        / "Contents"
        / "MacOS"
        / "Google Chrome for Testing",
        Path("chrome-mac") / "Chromium.app" / "Contents" / "MacOS" / "Chromium",
    ]
    for root in _candidate_playwright_roots():
        chromium_dirs = sorted(root.glob("chromium-*"), reverse=True)
        for cdir in chromium_dirs:
            if not cdir.is_dir():
                continue
            for rel in rel_bins:
                exe = cdir / rel
                if exe.is_file():
                    return str(exe)
    return ""


def find_system_extension_browser() -> str:
    # Prefer Chromium / Edge builds that support --load-extension reliably.
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/microsoft-edge",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
    ]
    for path in candidates:
        if Path(path).is_file():
            return path
    return ""


def resolve_login_browser_executable() -> str:
    for env_key in ("BROWSER_LOGIN_CHROME_PATH", "BROWSER_EXECUTABLE_PATH"):
        configured = os.environ.get(env_key, "").strip()
        if configured and Path(configured).is_file():
            return configured

    pw_chromium = find_playwright_chromium()
    if pw_chromium:
        return pw_chromium

    return find_system_extension_browser()


@dataclass
class BrowserLoginSession:
    session_id: str
    secret: str
    api_base_url: str
    workspace_dir: Path
    status: str = "waiting_login"
    email: str = ""
    action: str = ""
    token_id: Optional[int] = None
    credits: Optional[int] = None
    message: str = ""
    error: str = ""
    created_at: float = field(default_factory=time.time)
    timeout_seconds: int = DEFAULT_LOGIN_TIMEOUT_SECONDS
    process: Optional[subprocess.Popen] = None
    browser_closed_detected_at: Optional[float] = None
    viewer_processes: List[subprocess.Popen] = field(default_factory=list)
    viewer_password: str = ""
    viewer_ws_port: int = 0


class BrowserLoginService:
    """Manages interactive browser login sessions for adding/updating Flow tokens."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._sessions: Dict[str, BrowserLoginSession] = {}

    def _prepare_workspace(
        self,
        session_id: str,
        secret: str,
        api_base_url: str,
    ) -> tuple[Path, Path, Path]:
        if not LOGIN_EXTENSION_SOURCE_DIR.is_dir():
            raise RuntimeError(
                f"未找到登录扩展目录: {LOGIN_EXTENSION_SOURCE_DIR}"
            )
        TMP_ROOT_DIR.mkdir(parents=True, exist_ok=True)
        workspace_dir = TMP_ROOT_DIR / f"browser_login_{session_id}"
        user_data_dir = workspace_dir / "user_data"
        ext_dir = workspace_dir / "ext"
        user_data_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(LOGIN_EXTENSION_SOURCE_DIR, ext_dir, dirs_exist_ok=True)

        session_cfg = {
            "apiBaseUrl": api_base_url.rstrip("/"),
            "sessionId": session_id,
            "secret": secret,
        }
        (ext_dir / "session_config.json").write_text(
            json.dumps(session_cfg, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return workspace_dir, user_data_dir, ext_dir

    @staticmethod
    def _terminate_process_sync(proc: Optional[subprocess.Popen]) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is not None:
                return
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5,
                )
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    @staticmethod
    def _remove_dir_with_retries_sync(path: Path) -> None:
        for _ in range(5):
            if not path.exists():
                return
            try:
                shutil.rmtree(path)
                return
            except Exception:
                time.sleep(0.35)
        shutil.rmtree(path, ignore_errors=True)

    async def _cleanup_session_resources(
        self, session: BrowserLoginSession, wait_grace: float = 0.0
    ) -> None:
        if wait_grace > 0:
            await asyncio.sleep(wait_grace)
        proc = session.process
        session.process = None
        if proc is not None:
            await asyncio.to_thread(self._terminate_process_sync, proc)
        viewer_procs = list(session.viewer_processes)
        session.viewer_processes = []
        for viewer_proc in viewer_procs:
            await asyncio.to_thread(self._terminate_process_sync, viewer_proc)
        if session.workspace_dir:
            await asyncio.to_thread(
                self._remove_dir_with_retries_sync, session.workspace_dir
            )

    def _prune_old_sessions(self) -> None:
        now = time.time()
        expired_ids = [
            sid
            for sid, s in self._sessions.items()
            if s.status in {"succeeded", "failed", "cancelled"}
            and (now - s.created_at) > 600
        ]
        for sid in expired_ids:
            self._sessions.pop(sid, None)

    async def start_session(
        self,
        *,
        api_base_url: str,
        proxy_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        # In a container the login browser is rendered on a virtual display and
        # streamed to the user's own browser through noVNC (no local setup needed).
        remote_mode = _use_remote_viewer()
        if remote_mode:
            reason = _remote_viewer_unavailable_reason()
            if reason:
                raise RuntimeError(reason)
        elif _is_headless_docker_blocked():
            raise RuntimeError(
                "当前运行在无界面的容器环境中，无法打开本地登录浏览器"
            )

        chrome_exe = await asyncio.to_thread(resolve_login_browser_executable)
        if not chrome_exe:
            raise RuntimeError(
                "未找到可用的 Chromium 浏览器，请先运行 python -m playwright install chromium"
            )

        async with self._lock:
            self._prune_old_sessions()
            # Cancel any previous in-progress login sessions so windows do not stack up.
            stale_sessions = [
                s
                for s in self._sessions.values()
                if s.status in {"waiting_login"}
            ]
            for stale in stale_sessions:
                stale.status = "cancelled"
                stale.error = "已开启新的登录窗口"
                if remote_mode:
                    # Free the viewer ports before starting the new session.
                    await self._cleanup_session_resources(stale)
                else:
                    asyncio.create_task(self._cleanup_session_resources(stale))

            session_id = secrets.token_urlsafe(18)
            secret = secrets.token_urlsafe(32)
            workspace_dir, user_data_dir, ext_dir = await asyncio.to_thread(
                self._prepare_workspace,
                session_id,
                secret,
                api_base_url,
            )

            args = [
                chrome_exe,
                f"--user-data-dir={user_data_dir}",
                f"--disable-extensions-except={ext_dir}",
                f"--load-extension={ext_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--window-size=1180,820",
                "--disable-blink-features=AutomationControlled",
                "--disable-features=LocalNetworkAccessChecks,LocalNetworkAccessForWorkers",
                "--proxy-bypass-list=127.0.0.1;localhost;<local>",
            ]

            clean_proxy = str(proxy_url or "").strip()
            if clean_proxy and "@" not in clean_proxy:
                args.append(f"--proxy-server={clean_proxy}")

            if remote_mode:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    args.append("--no-sandbox")
                args.extend(
                    [
                        "--disable-dev-shm-usage",
                        "--window-position=0,0",
                        "--start-maximized",
                    ]
                )

            args.append(DEFAULT_LOGIN_URL)

            viewer_procs: List[subprocess.Popen] = []
            viewer_password = ""
            viewer_ws_port = 0
            if remote_mode:
                try:
                    viewer_procs, viewer_password, viewer_ws_port = (
                        await self._start_remote_viewer()
                    )
                except Exception:
                    await asyncio.to_thread(
                        self._remove_dir_with_retries_sync, workspace_dir
                    )
                    raise

            try:
                proc = subprocess.Popen(
                    args,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception as exc:
                for viewer_proc in viewer_procs:
                    await asyncio.to_thread(self._terminate_process_sync, viewer_proc)
                await asyncio.to_thread(
                    self._remove_dir_with_retries_sync, workspace_dir
                )
                raise RuntimeError(f"无法启动浏览器: {exc}") from exc

            await asyncio.sleep(0.35)
            if proc.poll() is not None:
                for viewer_proc in viewer_procs:
                    await asyncio.to_thread(self._terminate_process_sync, viewer_proc)
                await asyncio.to_thread(
                    self._remove_dir_with_retries_sync, workspace_dir
                )
                raise RuntimeError(
                    f"浏览器启动后立即退出 (code={proc.returncode})"
                )

            session = BrowserLoginSession(
                session_id=session_id,
                secret=secret,
                api_base_url=api_base_url,
                workspace_dir=workspace_dir,
                process=proc,
                viewer_processes=viewer_procs,
                viewer_password=viewer_password,
                viewer_ws_port=viewer_ws_port,
            )
            self._sessions[session_id] = session
            print(
                f"[BrowserLogin] Started login browser session {session_id} ({chrome_exe})"
            )
            debug_logger.log_info(
                f"[BROWSER_LOGIN] Started browser login session {session_id} using {chrome_exe}"
            )

            return self._serialize_session(session)

    async def _start_remote_viewer(self) -> tuple[List[subprocess.Popen], str, int]:
        """Expose the container's virtual display through x11vnc + noVNC."""
        alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        # The classic VNC password is limited to 8 characters.
        password = "".join(secrets.choice(alphabet) for _ in range(8))
        display = os.environ.get("DISPLAY", ":99")
        ws_port = get_remote_viewer_ws_port()
        vnc_port = int(os.environ.get("LOGIN_VNC_PORT", "5900") or 5900)
        web_dir = find_novnc_web_dir()

        procs: List[subprocess.Popen] = []
        try:
            procs.append(
                subprocess.Popen(
                    [
                        "x11vnc",
                        "-display",
                        display,
                        "-rfbport",
                        str(vnc_port),
                        "-localhost",
                        "-passwd",
                        password,
                        "-forever",
                        "-shared",
                        "-noxdamage",
                        "-quiet",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            procs.append(
                subprocess.Popen(
                    [
                        "websockify",
                        "--web",
                        web_dir,
                        str(ws_port),
                        f"127.0.0.1:{vnc_port}",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            await asyncio.sleep(0.8)
            for viewer_proc in procs:
                if viewer_proc.poll() is not None:
                    raise RuntimeError(
                        f"远程登录组件启动失败 (code={viewer_proc.returncode})，请检查端口 {ws_port}/{vnc_port} 是否被占用"
                    )
        except Exception:
            for viewer_proc in procs:
                await asyncio.to_thread(self._terminate_process_sync, viewer_proc)
            raise
        return procs, password, ws_port

    def _serialize_session(self, session: BrowserLoginSession) -> Dict[str, Any]:
        remote_viewer = None
        if session.viewer_ws_port and session.status in {"waiting_login", "saving"}:
            remote_viewer = {
                "port": get_remote_viewer_public_port(),
                "password": session.viewer_password,
            }
        return {
            "remote_viewer": remote_viewer,
            "success": True,
            "session_id": session.session_id,
            "status": session.status,
            "email": session.email,
            "action": session.action,
            "token_id": session.token_id,
            "credits": session.credits,
            "message": session.message,
            "error": session.error,
        }

    async def get_session_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None

            now = time.time()
            if session.status == "waiting_login":
                if (now - session.created_at) > session.timeout_seconds:
                    session.status = "failed"
                    session.error = "登录超时，请重新点击登录重试"
                    asyncio.create_task(self._cleanup_session_resources(session))
                elif session.process is not None and session.process.poll() is not None:
                    # Allow a short grace period in case callback is in flight.
                    if session.browser_closed_detected_at is None:
                        session.browser_closed_detected_at = now
                    elif (now - session.browser_closed_detected_at) >= 1.0:
                        session.status = "failed"
                        session.error = "浏览器已关闭，未完成账号登录"
                        asyncio.create_task(self._cleanup_session_resources(session))

            return self._serialize_session(session)

    async def cancel_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.status == "waiting_login":
                session.status = "cancelled"
                session.error = "已取消浏览器登录"
                asyncio.create_task(self._cleanup_session_resources(session))
            return self._serialize_session(session)

    async def handle_callback(
        self,
        *,
        session_id: str,
        secret: str,
        email: Optional[str],
        google_cookies: str,
        token_manager: Any,
        db: Any,
        concurrency_manager: Any = None,
    ) -> Dict[str, Any]:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return {"success": False, "error": "登录会话不存在或已过期", "status_code": 404}
            if not secret or not secrets.compare_digest(secret, session.secret):
                return {"success": False, "error": "无效的登录会话凭证", "status_code": 403}
            if session.status != "waiting_login":
                return {
                    "success": session.status == "succeeded",
                    "status": session.status,
                    "email": session.email,
                    "message": session.message,
                    "error": session.error,
                    "status_code": 200,
                }
            session.status = "saving"

        try:
            cookies_text = str(google_cookies or "").strip()
            if not cookies_text:
                raise ValueError("未获取到有效的 Google Cookies")

            normalized_email = str(email or "").strip().lower()
            if not normalized_email or "@" not in normalized_email:
                identity = await token_manager.detect_account_identity(cookies_text)
                normalized_email = str(identity.get("email") or "").strip().lower()
                cookies_text = str(identity.get("google_cookies") or cookies_text).strip()

            if not normalized_email:
                raise ValueError("未能识别登录的 Google 账号邮箱")

            existing_token = await db.get_token_by_email(normalized_email)
            if existing_token is not None:
                st_result = await token_manager.flow_client.st_to_at(
                    "",
                    google_cookies=cookies_text,
                    token_id=existing_token.id,
                )
                cookies_text = str(
                    st_result.get("google_cookies") or cookies_text
                ).strip()
                at = st_result["access_token"]
                expires = st_result.get("expires")
                at_expires = None
                if expires:
                    try:
                        at_expires = datetime.fromisoformat(
                            str(expires).replace("Z", "+00:00")
                        )
                    except Exception:
                        at_expires = None

                cookie_hash = hashlib.sha256(
                    cookies_text.encode("utf-8")
                ).hexdigest()[:32]
                st_value = f"frontend-{cookie_hash}"

                await token_manager.update_token(
                    token_id=existing_token.id,
                    st=st_value,
                    at=at,
                    at_expires=at_expires,
                    email=normalized_email,
                    protocol_mode="protocol",
                    google_cookies=cookies_text,
                    login_account=normalized_email,
                    auto_enable_on_update=True,
                )
                await token_manager.enable_token(existing_token.id)
                await token_manager.mark_cookie_validated(
                    existing_token.id, normalized_email
                )
                try:
                    credits = await token_manager.refresh_credits(existing_token.id)
                except Exception:
                    credits = existing_token.credits

                if concurrency_manager is not None:
                    refreshed_obj = await token_manager.get_token(existing_token.id)
                    if refreshed_obj is not None:
                        await concurrency_manager.reset_token(
                            existing_token.id,
                            image_concurrency=refreshed_obj.image_concurrency,
                            video_concurrency=refreshed_obj.video_concurrency,
                        )

                action = "updated"
                token_id = existing_token.id
                final_email = normalized_email
            else:
                new_token = await token_manager.add_token(
                    st="",
                    project_id=None,
                    project_name=None,
                    remark=None,
                    captcha_proxy_url=None,
                    extension_route_key=None,
                    image_enabled=True,
                    video_enabled=True,
                    image_concurrency=-1,
                    video_concurrency=-1,
                    protocol_mode="protocol",
                    google_cookies=cookies_text,
                    login_account=normalized_email,
                    login_password=None,
                    proxy_url=None,
                    auto_refresh_enabled=True,
                    refresh_interval_minutes=DEFAULT_REFRESH_INTERVAL_MINUTES,
                )
                if concurrency_manager is not None:
                    await concurrency_manager.reset_token(
                        new_token.id,
                        image_concurrency=new_token.image_concurrency,
                        video_concurrency=new_token.video_concurrency,
                    )
                action = "added"
                token_id = new_token.id
                final_email = new_token.email
                credits = new_token.credits

            async with self._lock:
                session.status = "succeeded"
                session.email = final_email
                session.action = action
                session.token_id = token_id
                session.credits = credits
                session.message = (
                    f"账号添加成功: {final_email}"
                    if action == "added"
                    else f"账号已更新: {final_email}"
                )

            print(
                f"[BrowserLogin] Session {session_id} {action} account {final_email} (token_id={token_id})"
            )
            debug_logger.log_info(
                f"[BROWSER_LOGIN] Session {session_id} {action} account {final_email} (token_id={token_id})"
            )
            asyncio.create_task(
                self._cleanup_session_resources(session, wait_grace=1.2)
            )
            return {
                "success": True,
                "action": action,
                "email": final_email,
                "token_id": token_id,
                "credits": credits,
                "message": session.message,
                "status_code": 200,
            }
        except Exception as exc:
            err_msg = str(exc) or type(exc).__name__
            print(f"[BrowserLogin] Session {session_id} failed: {err_msg}")
            debug_logger.log_error(
                f"[BROWSER_LOGIN] Session {session_id} failed: {err_msg}"
            )
            async with self._lock:
                session.status = "failed"
                session.error = err_msg
            asyncio.create_task(
                self._cleanup_session_resources(session, wait_grace=1.2)
            )
            return {
                "success": False,
                "error": err_msg,
                "detail": err_msg,
                "status_code": 400,
            }

    async def shutdown(self) -> None:
        async with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            await self._cleanup_session_resources(session)


browser_login_service = BrowserLoginService()
