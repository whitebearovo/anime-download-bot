"""
Cloudreve v4 API 客戶端（適配社群版 Community Edition）
支持：
- 賬號密碼登錄（POST /api/v4/session/token）與 JWT 令牌自動刷新（POST /api/v4/session/token/refresh）
- cloudreve:// 虛擬路徑規範化（自動將 cloudreve://anime 轉換為標準 cloudreve://my/anime）
- 自動確保目標目錄存在（POST /api/v4/file/create）
- 創建離線下載任務（POST /api/v4/workflow/download，支持磁力鏈接 / HTTP URL）
- 查詢離線下載任務列表、狀態與實時進度（GET /api/v4/workflow, GET /api/v4/workflow/progress/{id}）
- 取消離線下載（DELETE /api/v4/workflow/download/{id}）
- 任務完成後自動定位下載結果並建立分享鏈接（PUT /api/v4/share）
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import threading
import time
from typing import Any
from urllib.parse import quote, urlparse

import requests

LOG = logging.getLogger("cloudreve")

KNOWN_URI_HOSTS = {"my", "shared_with_me", "trash"}


def normalize_cloudreve_uri(uri: str) -> str:
    """將簡寫 URI（如 cloudreve://anime）規範化為標準 Cloudreve v4 URI（cloudreve://my/anime）。"""
    raw = (uri or "").strip()
    if not raw:
        return "cloudreve://my"
    if not raw.startswith("cloudreve://"):
        cleaned = raw.lstrip("/")
        return f"cloudreve://my/{cleaned}" if cleaned else "cloudreve://my"

    parsed = urlparse(raw)
    host = parsed.hostname or ""
    # 若沒有 userinfo 且 host 不是 my / shared_with_me / trash，視為用戶簡寫了 my 下的目錄名
    if not parsed.username and host and host not in KNOWN_URI_HOSTS:
        rest = parsed.path.lstrip("/")
        path = f"{host}/{rest}" if rest else host
        result = f"cloudreve://my/{path}"
        if parsed.query:
            result += f"?{parsed.query}"
        return result.rstrip("/")
    return raw.rstrip("/")


def join_cloudreve_uri(base_uri: str, *segments: str) -> str:
    """安全拼接 Cloudreve 虛擬文件系統 URI，對每段路徑名稱進行 URL 編碼。"""
    base = normalize_cloudreve_uri(base_uri).rstrip("/")
    parts: list[str] = []
    for seg in segments:
        for sub in (seg or "").strip("/").split("/"):
            if sub:
                parts.append(quote(sub, safe=""))
    return f"{base}/{'/'.join(parts)}" if parts else base


def sanitize_magnet_url(url: str) -> str:
    """移除磁力鏈接中的 tr= Tracker 參數，避免失效或被 DNS 污染至私網 IP 的 Tracker 觸發 Cloudreve SSRF 攔截。"""
    raw = (url or "").strip()
    if not raw.lower().startswith("magnet:?"):
        return raw
    query = raw[8:]
    kept = [p for p in query.split("&") if p and not p.lower().startswith("tr=")]
    return f"magnet:?{'&'.join(kept)}" if kept else raw


def _parse_iso_ts(val: str | None) -> float:
    if not val:
        return 0.0
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


@dataclass
class CloudreveConfig:
    enabled: bool = False
    base_url: str = ""
    email: str = ""
    password: str = ""
    dst_uri: str = "cloudreve://my/anime"
    share_is_private: bool = False
    share_password: str = ""
    share_expire: int = 0       # 秒，0 表示永久有效
    share_downloads: int = 0    # 下載次數上限，0 表示不限制
    share_view: bool = True
    poll_interval: int = 10     # 輪詢任務狀態間隔（秒）
    watch_timeout: int = 3300   # 單次自動跟蹤最長時間（秒，默認 55 分鐘以內保證 QQ 60 分鐘被動回覆有效）

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> CloudreveConfig:
        d = data or {}
        base_url = str(d.get("base_url", "")).strip().rstrip("/")
        email = str(d.get("email", "")).strip()
        password = str(d.get("password", ""))
        enabled = bool(d.get("enabled", bool(base_url and email and password)))
        return cls(
            enabled=enabled,
            base_url=base_url,
            email=email,
            password=password,
            dst_uri=normalize_cloudreve_uri(str(d.get("dst_uri", "cloudreve://my/anime"))),
            share_is_private=bool(d.get("share_is_private", False)),
            share_password=str(d.get("share_password", "")).strip(),
            share_expire=max(0, int(d.get("share_expire", 0) or 0)),
            share_downloads=max(0, int(d.get("share_downloads", 0) or 0)),
            share_view=bool(d.get("share_view", True)),
            poll_interval=max(5, int(d.get("poll_interval", 10) or 10)),
            watch_timeout=max(60, min(3500, int(d.get("watch_timeout", 3300) or 3300))),
        )


class CloudreveAPIError(RuntimeError):
    def __init__(self, code: int, msg: str, correlation_id: str = "", aggregated_error: dict | None = None):
        detail = f"Cloudreve API 錯誤 code={code}: {msg}"
        if aggregated_error:
            detail += f" | aggregated_error={aggregated_error}"
        if correlation_id:
            detail += f" (correlation_id={correlation_id})"
        super().__init__(detail)
        self.code = code
        self.api_msg = msg
        self.correlation_id = correlation_id
        self.aggregated_error = aggregated_error


class CloudreveClient:
    """線程安全的 Cloudreve v4 API 客戶端。"""

    def __init__(self, config: CloudreveConfig, timeout: int = 20):
        if not config.base_url:
            raise ValueError("Cloudreve base_url 不能為空")
        self.config = config
        self.base_url = config.base_url.rstrip("/")
        self.api_base = f"{self.base_url}/api/v4"
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json"})

        self._lock = threading.Lock()
        self._access_token: str = ""
        self._refresh_token: str = ""
        self._access_expire_at: float = 0.0
        self._refresh_expire_at: float = 0.0

    # ------------------------------------------------------------------ 認證
    def _login_unlocked(self) -> str:
        if not self.config.email or not self.config.password:
            raise ValueError("Cloudreve 未配置 email 或 password")
        resp = self.session.post(
            f"{self.api_base}/session/token",
            json={"email": self.config.email, "password": self.config.password},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        body = resp.json()
        code = int(body.get("code", 0) or 0)
        if code == 203:
            raise CloudreveAPIError(code, "該賬號開啟了 2FA 兩步驗證，暫不支持自動密碼登錄")
        if code != 0:
            raise CloudreveAPIError(code, str(body.get("msg", "登錄失敗")), str(body.get("correlation_id", "")))

        data = body.get("data") or {}
        tok = data.get("token") or data
        self._store_token_unlocked(tok)
        LOG.info("Cloudreve 密碼登錄成功 (email=%s)", self.config.email)
        return self._access_token

    def _refresh_unlocked(self) -> str:
        resp = self.session.post(
            f"{self.api_base}/session/token/refresh",
            json={"refresh_token": self._refresh_token},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        body = resp.json()
        code = int(body.get("code", 0) or 0)
        if code != 0:
            raise CloudreveAPIError(code, str(body.get("msg", "刷新令牌失敗")), str(body.get("correlation_id", "")))
        self._store_token_unlocked(body.get("data") or {})
        LOG.info("Cloudreve access_token 刷新成功")
        return self._access_token

    def _store_token_unlocked(self, tok: dict[str, Any]) -> None:
        access = str(tok.get("access_token", ""))
        if not access:
            raise RuntimeError(f"Cloudreve 返回中缺少 access_token: {tok}")
        self._access_token = access
        if tok.get("refresh_token"):
            self._refresh_token = str(tok["refresh_token"])
        now = time.time()
        acc_exp = _parse_iso_ts(tok.get("access_expires"))
        ref_exp = _parse_iso_ts(tok.get("refresh_expires"))
        self._access_expire_at = (acc_exp - 60) if acc_exp > now else (now + 3000)
        if ref_exp > now:
            self._refresh_expire_at = ref_exp - 300

    def get_access_token(self, force_refresh: bool = False) -> str:
        now = time.time()
        if not force_refresh and self._access_token and now < self._access_expire_at:
            return self._access_token

        with self._lock:
            now = time.time()
            if not force_refresh and self._access_token and now < self._access_expire_at:
                return self._access_token

            if self._refresh_token and (self._refresh_expire_at == 0.0 or now < self._refresh_expire_at):
                try:
                    return self._refresh_unlocked()
                except Exception as exc:
                    LOG.warning("Refresh token 失效，回退至密碼重新登錄: %s", exc)
                    self._refresh_token = ""

            return self._login_unlocked()

    # -------------------------------------------------------------- 通用請求
    def _request(self, method: str, path: str, *,
                 params: dict[str, Any] | None = None,
                 json_body: dict[str, Any] | None = None,
                 auth: bool = True) -> Any:
        url = f"{self.api_base}/{path.lstrip('/')}"
        for attempt in range(2):
            headers: dict[str, str] = {}
            if auth:
                token = self.get_access_token(force_refresh=(attempt > 0))
                headers["Authorization"] = f"Bearer {token}"

            resp = self.session.request(
                method,
                url,
                headers=headers,
                params=params,
                json=json_body,
                timeout=self.timeout,
            )
            if resp.status_code == 401 and auth and attempt == 0:
                LOG.warning("Cloudreve 返回 HTTP 401，強制刷新令牌重試")
                continue

            resp.raise_for_status()
            body = resp.json() if resp.content else {}
            code = int(body.get("code", 0) or 0)
            if code == 0:
                return body.get("data")

            # 401 / 40001 等未登錄或令牌過期錯誤碼時重試一次
            if auth and attempt == 0 and code in (401, 40100, 40101, 40008):
                LOG.warning("Cloudreve 返回鑒權錯誤 code=%d，強制刷新令牌重試", code)
                continue

            raise CloudreveAPIError(
                code,
                str(body.get("msg", "")),
                str(body.get("correlation_id", "")),
                body.get("aggregated_error"),
            )
        raise RuntimeError("Cloudreve API 請求重試耗盡")

    # -------------------------------------------------------------- 站點/文件
    def ping(self) -> str:
        data = self._request("GET", "/site/ping", auth=False)
        return str(data or "")

    def ensure_folder(self, uri: str | None = None) -> str:
        """確保目標目錄存在（不存在則自動遞歸創建），返回規範化後的 URI。"""
        target = normalize_cloudreve_uri(uri or self.config.dst_uri)
        if target in ("cloudreve://my", "cloudreve://shared_with_me", "cloudreve://trash"):
            return target
        try:
            self._request("GET", "/file/info", params={"uri": target})
            return target
        except CloudreveAPIError:
            pass
        self._request(
            "POST",
            "/file/create",
            json_body={"type": "folder", "uri": target, "err_on_conflict": False},
        )
        LOG.info("已自動建立 Cloudreve 目錄: %s", target)
        return target

    def get_file_info(self, uri: str) -> dict[str, Any] | None:
        try:
            data = self._request("GET", "/file/info", params={"uri": uri})
            return data if isinstance(data, dict) else None
        except CloudreveAPIError:
            return None

    def list_files(self, uri: str, page: int = 0, page_size: int = 50,
                   order_by: str = "created_at", order_direction: str = "desc") -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            "/file",
            params={
                "uri": normalize_cloudreve_uri(uri),
                "page": page,
                "page_size": page_size,
                "order_by": order_by,
                "order_direction": order_direction,
            },
        )
        if isinstance(data, dict):
            return list(data.get("files") or [])
        return []

    # ---------------------------------------------------------- 離線下載工作流
    def create_remote_download(self, magnet_or_url: str, dst_uri: str | None = None) -> dict[str, Any]:
        """提交離線下載任務（自動確保目標目錄存在並清理磁力 tr 參數），返回首個 TaskResponse 字典。"""
        dst = self.ensure_folder(dst_uri or self.config.dst_uri)
        clean_src = sanitize_magnet_url(magnet_or_url)
        data = self._request(
            "POST",
            "/workflow/download",
            json_body={"dst": dst, "src": [clean_src]},
        )
        if isinstance(data, list) and data:
            return data[0]
        if isinstance(data, dict):
            return data
        raise RuntimeError(f"創建離線下載任務返回格式異常: {data}")

    def list_tasks(self, category: str = "downloading", page_size: int = 20,
                   next_page_token: str = "") -> list[dict[str, Any]]:
        """查詢離線任務列表。注意 Cloudreve v4 要求 page_size 在 10~100 之間。"""
        params: dict[str, Any] = {
            "category": category,
            "page_size": max(10, min(100, page_size)),
        }
        if next_page_token:
            params["next_page_token"] = next_page_token
        data = self._request("GET", "/workflow", params=params)
        if isinstance(data, dict):
            return list(data.get("tasks") or [])
        return []

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """在 downloading 與 downloaded 兩類列表中查找指定 task_id。"""
        for cat in ("downloading", "downloaded"):
            for t in self.list_tasks(category=cat, page_size=50):
                if str(t.get("id", "")) == task_id:
                    return t
        return None

    def get_task_progress(self, task_id: str) -> dict[str, Any]:
        data = self._request("GET", f"/workflow/progress/{task_id}")
        return data if isinstance(data, dict) else {}

    def cancel_download(self, task_id: str) -> None:
        self._request("DELETE", f"/workflow/download/{task_id}")

    # -------------------------------------------------------- 結果定位與分享
    def resolve_task_target_uri(self, task: dict[str, Any]) -> tuple[str, str]:
        """從已完成的 remote_download 任務解析出網盤中的目標文件/目錄 URI 與顯示名稱。"""
        summary = task.get("summary") or {}
        props = summary.get("props") or {}
        dst = normalize_cloudreve_uri(str(props.get("dst") or self.config.dst_uri))
        dl = props.get("download") or {}

        candidates: list[str] = []
        dl_name = str(dl.get("name") or "").strip()
        files = dl.get("files") or []
        selected_roots: list[str] = []
        for f in files:
            if not isinstance(f, dict):
                continue
            if f.get("selected", True):
                fname = str(f.get("name") or "").strip("/")
                if fname:
                    root = fname.split("/")[0]
                    if root and root not in selected_roots:
                        selected_roots.append(root)

        if len(selected_roots) == 1:
            candidates.append(selected_roots[0])
        if dl_name and dl_name not in candidates:
            candidates.append(dl_name)
        for r in selected_roots:
            if r not in candidates:
                candidates.append(r)

        # 先在任務原始 dst 查找，若文件已移至配置的默認目錄（如 cloudreve://my/anime）也嘗試匹配
        search_dirs = [dst]
        cfg_dst = normalize_cloudreve_uri(self.config.dst_uri)
        if cfg_dst and cfg_dst not in search_dirs:
            search_dirs.append(cfg_dst)

        for base_dir in search_dirs:
            for name in candidates:
                uri = join_cloudreve_uri(base_dir, name)
                if self.get_file_info(uri) is not None:
                    return uri, name

        # 若無法精確匹配（例如多根文件種子），僅允許回退分享非根目錄的目標文件夾，絕不意外分享整個 cloudreve://my 根目錄
        if dst != "cloudreve://my" and self.get_file_info(dst) is not None:
            LOG.warning("未能從任務 %s 精確匹配單一目標文件 (candidates=%s)，回退分享目錄 %s",
                        task.get("id"), candidates, dst)
            return dst, dl_name or dst.rsplit("/", 1)[-1]

        raise RuntimeError(f"無法在網盤中定位任務 {task.get('id')} 的已下載文件（候選：{candidates}，可能已被移動或刪除）")

    def create_share_link(self, uri: str, *,
                          is_private: bool | None = None,
                          password: str | None = None,
                          expire: int | None = None,
                          downloads: int | None = None,
                          share_view: bool | None = None) -> str:
        """建立 Cloudreve 社群版分享鏈接，返回完整分享 URL（{siteURL}/s/{ShareID}[/{Password}]）。"""
        priv = self.config.share_is_private if is_private is None else is_private
        pwd = self.config.share_password if password is None else password
        exp = self.config.share_expire if expire is None else expire
        dl_limit = self.config.share_downloads if downloads is None else downloads
        s_view = self.config.share_view if share_view is None else share_view

        payload: dict[str, Any] = {
            "uri": normalize_cloudreve_uri(uri),
            "is_private": priv,
            "share_view": s_view,
            "show_readme": False,
        }
        if priv and pwd:
            payload["password"] = pwd
        if exp > 0:
            payload["expire"] = exp
        if dl_limit > 0:
            payload["downloads"] = dl_limit

        data = self._request("PUT", "/share", json_body=payload)
        if isinstance(data, str) and data:
            return data
        raise RuntimeError(f"創建分享鏈接返回異常: {data}")


def format_size(num_bytes: int | float) -> str:
    n = float(max(0, num_bytes or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"
