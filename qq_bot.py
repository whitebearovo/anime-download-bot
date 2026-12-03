"""
QQ 官方機器人 (API v2 WebSocket / Webhook 雙模式) 番劇搜索服務
整合 mikan_spider.py，實現群聊 @機器人 / 私聊搜索番劇並回覆磁力鏈接。

支持能力：
1. 官方 WebSocket 網關模式（默認）：無需公網 IP / 域名 / HTTPS，自動獲取 Gateway、Identify 鑑權、心跳保活與斷線 Resume
2. 官方 Webhook 回調模式（可選 `--mode webhook`）：支持 OpCode 13 地址驗證、Ed25519 驗簽與 OpCode 12 ACK
3. Access Token 自動獲取、緩存與過期刷新 (https://api.bot.qq.com/app/getAppAccessToken)
4. 消息去重、同 msg_id 自動遞增 msg_seq、URL 未報備 (304003) 自動降級重試
5. 群聊 @機器人搜索、+包含/-排除關鍵詞過濾、分頁瀏覽、番劇 ID / 字幕組查詢、單條詳情提取
"""
from __future__ import annotations

import argparse
import asyncio
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import ssl
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import requests

from cloudreve_client import CloudreveClient, CloudreveConfig, format_size, normalize_cloudreve_uri
from mikan_spider import Bangumi, MikanSpider, Torrent, filter_torrents

LOG = logging.getLogger("qq_bot")

API_BASE_URL = "https://api.bot.qq.com"
TOKEN_URL = f"{API_BASE_URL}/app/getAppAccessToken"

INTENT_GUILDS = 1 << 0
INTENT_GUILD_MEMBERS = 1 << 1
INTENT_DIRECT_MESSAGE = 1 << 12
INTENT_GROUP_AND_C2C = 1 << 25
INTENT_INTERACTION = 1 << 26
INTENT_PUBLIC_GUILD_MESSAGES = 1 << 30
DEFAULT_INTENTS = INTENT_GROUP_AND_C2C | INTENT_PUBLIC_GUILD_MESSAGES

MENTION_TAG_RE = re.compile(r"<@![^>]+>|<@[^>]+>")
URL_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
@dataclass
class BotConfig:
    app_id: str = ""
    app_secret: str = ""
    mode: str = "websocket"  # "websocket" 或 "webhook"
    intents: int = DEFAULT_INTENTS
    shard: list[int] = field(default_factory=lambda: [0, 1])
    host: str = "0.0.0.0"
    port: int = 8080
    webhook_path: str = "/webhook"
    proxy: str | None = None
    mikan_base_url: str = "https://mikanani.me"
    page_size: int = 5
    workers: int = 8
    ssl_cert: str | None = None
    ssl_key: str | None = None
    skip_verify: bool = False  # 僅供本地調試使用
    cloudreve: CloudreveConfig = field(default_factory=CloudreveConfig)

    @classmethod
    def load(cls, config_path: str | None = None) -> BotConfig:
        data: dict[str, Any] = {}
        path = Path(config_path) if config_path else Path("config.json")
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))

        raw_shard = data.get("shard", [0, 1])
        shard = [int(raw_shard[0]), int(raw_shard[1])] if isinstance(raw_shard, list) and len(raw_shard) == 2 else [0, 1]

        cr_raw = dict(data.get("cloudreve") or {})
        if os.getenv("CLOUDREVE_URL"):
            cr_raw["base_url"] = os.getenv("CLOUDREVE_URL")
        if os.getenv("CLOUDREVE_EMAIL"):
            cr_raw["email"] = os.getenv("CLOUDREVE_EMAIL")
        if os.getenv("CLOUDREVE_PASSWORD"):
            cr_raw["password"] = os.getenv("CLOUDREVE_PASSWORD")
        if os.getenv("CLOUDREVE_DST"):
            cr_raw["dst_uri"] = os.getenv("CLOUDREVE_DST")

        return cls(
            app_id=str(os.getenv("QQ_BOT_APP_ID", data.get("app_id", ""))).strip(),
            app_secret=str(os.getenv("QQ_BOT_SECRET", data.get("app_secret", ""))).strip(),
            mode=str(os.getenv("QQ_BOT_MODE", data.get("mode", "websocket"))).strip().lower(),
            intents=int(os.getenv("QQ_BOT_INTENTS", data.get("intents", DEFAULT_INTENTS))),
            shard=shard,
            host=str(os.getenv("QQ_BOT_HOST", data.get("host", "0.0.0.0"))),
            port=int(os.getenv("QQ_BOT_PORT", data.get("port", 8080))),
            webhook_path=str(os.getenv("QQ_BOT_PATH", data.get("webhook_path", "/webhook"))),
            proxy=os.getenv("MIKAN_PROXY", data.get("proxy")) or None,
            mikan_base_url=str(os.getenv("MIKAN_BASE_URL", data.get("mikan_base_url", "https://mikanani.me"))),
            page_size=max(1, min(10, int(os.getenv("PAGE_SIZE", data.get("page_size", 5))))),
            workers=max(2, int(os.getenv("QQ_BOT_WORKERS", data.get("workers", 8)))),
            ssl_cert=os.getenv("SSL_CERT", data.get("ssl_cert")) or None,
            ssl_key=os.getenv("SSL_KEY", data.get("ssl_key")) or None,
            cloudreve=CloudreveConfig.from_dict(cr_raw),
        )


# ---------------------------------------------------------------------------
# Ed25519 簽名與校驗（符合 QQ 開放平台規範）
# ---------------------------------------------------------------------------
class QQBotSigner:
    """基於 Bot AppSecret 派生 Ed25519 密鑰對，用於 OpCode 13 驗證與請求驗簽。"""

    def __init__(self, app_secret: str):
        if not app_secret:
            raise ValueError("app_secret 不能為空")
        seed = app_secret.encode("utf-8")
        while len(seed) < 32:
            seed = seed * 2
        seed = seed[:32]
        self._priv = Ed25519PrivateKey.from_private_bytes(seed)
        self._pub = self._priv.public_key()

    @property
    def public_key_bytes(self) -> bytes:
        return self._pub.public_bytes_raw()

    def sign_callback_validation(self, event_ts: str, plain_token: str) -> dict[str, str]:
        msg = (event_ts + plain_token).encode("utf-8")
        sig = self._priv.sign(msg).hex()
        return {"plain_token": plain_token, "signature": sig}

    def sign_body(self, timestamp: str, raw_body: bytes) -> str:
        """供本地測試構造合法 X-Signature-Ed25519 使用。"""
        return self._priv.sign(timestamp.encode("utf-8") + raw_body).hex()

    def verify_request(self, timestamp: str, raw_body: bytes, signature_hex: str) -> bool:
        if not timestamp or not signature_hex:
            return False
        try:
            sig = bytes.fromhex(signature_hex)
        except ValueError:
            return False
        if len(sig) != 64 or (sig[63] & 224) != 0:
            return False
        try:
            self._pub.verify(sig, timestamp.encode("utf-8") + raw_body)
            return True
        except InvalidSignature:
            return False


# ---------------------------------------------------------------------------
# 帶過期時間的線程安全緩存（用於消息去重、msg_seq 計數、搜索分頁會話）
# ---------------------------------------------------------------------------
class TTLCache:
    def __init__(self, maxsize: int = 2048, ttl: float = 3600.0):
        self.maxsize = maxsize
        self.ttl = ttl
        self._data: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def _purge_unlocked(self, now: float) -> None:
        while self._data:
            k, (exp, _) = next(iter(self._data.items()))
            if exp <= now or len(self._data) > self.maxsize:
                self._data.popitem(last=False)
            else:
                break

    def get(self, key: str, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return default
            exp, val = item
            if exp <= now:
                del self._data[key]
                return default
            self._data.move_to_end(key)
            return val

    def set(self, key: str, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            self._data[key] = (now + self.ttl, value)
            self._data.move_to_end(key)
            self._purge_unlocked(now)

    def add_if_absent(self, key: str) -> bool:
        """若 key 不存在或已過期則寫入並返回 True；若已存在則返回 False（用於去重）。"""
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if item is not None and item[0] > now:
                return False
            self._data[key] = (now + self.ttl, True)
            self._data.move_to_end(key)
            self._purge_unlocked(now)
            return True

    def next_seq(self, key: str) -> int:
        """針對同一 msg_id 自增返回 msg_seq (1, 2, 3...)。"""
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            seq = (item[1] + 1) if (item is not None and item[0] > now) else 1
            self._data[key] = (now + self.ttl, seq)
            self._data.move_to_end(key)
            self._purge_unlocked(now)
            return seq


# ---------------------------------------------------------------------------
# QQ 官方 OpenAPI v2 客戶端
# ---------------------------------------------------------------------------
class QQAPIError(RuntimeError):
    def __init__(self, status_code: int, err_code: int, message: str, trace_id: str = ""):
        super().__init__(f"QQ OpenAPI 錯誤 HTTP={status_code} err_code={err_code}: {message} (trace_id={trace_id})")
        self.status_code = status_code
        self.err_code = err_code
        self.api_message = message
        self.trace_id = trace_id


class QQBotClient:
    def __init__(self, app_id: str, app_secret: str,
                 api_base: str = API_BASE_URL, token_url: str = TOKEN_URL,
                 timeout: int = 15):
        self.app_id = app_id
        self.app_secret = app_secret
        self.api_base = api_base.rstrip("/")
        self.token_url = token_url
        self.timeout = timeout
        self.session = requests.Session()
        self._token: str = ""
        self._token_expire_at: float = 0.0
        self._token_lock = threading.Lock()
        self._seq_cache = TTLCache(maxsize=4096, ttl=3700.0)

    def get_access_token(self, force_refresh: bool = False) -> str:
        now = time.monotonic()
        if not force_refresh and self._token and now < self._token_expire_at:
            return self._token

        with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self._token and now < self._token_expire_at:
                return self._token

            resp = self.session.post(
                self.token_url,
                json={"appId": self.app_id, "clientSecret": self.app_secret},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            # 官方文檔：業務錯誤通過 code 返回，HTTP 狀態碼仍為 200
            if "access_token" not in data or data.get("code", 0) not in (0, None):
                raise RuntimeError(
                    f"獲取 access_token 失敗: code={data.get('code')} message={data.get('message')}"
                )
            self._token = str(data["access_token"])
            expires_in = int(data.get("expires_in", 7200))
            # 提前 90 秒刷新
            self._token_expire_at = time.monotonic() + max(60, expires_in - 90)
            LOG.info("成功刷新 QQ Bot access_token，有效期 %ds", expires_in)
            return self._token

    def _request_openapi(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.api_base}/{path.lstrip('/')}"
        for attempt in range(2):
            token = self.get_access_token(force_refresh=(attempt > 0))
            resp = self.session.request(
                method,
                url,
                headers={"Authorization": f"QQBot {token}"},
                json=payload,
                timeout=self.timeout,
            )
            trace_id = resp.headers.get("X-Tps-trace-ID", "")
            try:
                body = resp.json() if resp.content else {}
            except ValueError:
                body = {}

            err_code = int(body.get("err_code", body.get("code", 0)) or 0)
            if resp.status_code in (200, 201, 202, 204) and err_code == 0:
                return body

            # Token 失效時強制刷新並重試一次
            if attempt == 0 and (resp.status_code == 401 or err_code in (11241, 11242, 11243)):
                LOG.warning("access_token 校驗未通過 (HTTP=%s, err=%s)，嘗試刷新重試", resp.status_code, err_code)
                continue

            raise QQAPIError(
                resp.status_code,
                err_code,
                str(body.get("message", resp.text)),
                str(body.get("trace_id", trace_id)),
            )
        raise RuntimeError("OpenAPI 調用重試耗盡")

    def _post_openapi(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request_openapi("POST", path, payload)

    def get_gateway_url(self) -> str:
        data = self._request_openapi("GET", "/gateway")
        url = str(data.get("url", "")).strip()
        if not url:
            raise RuntimeError(f"獲取 WebSocket Gateway 地址失敗: {data}")
        return url

    @staticmethod
    def sanitize_links_for_qq(text: str) -> str:
        """當觸發 QQ 官方 304003 (URL 未報備) 或連結攔截時，自動降級磁力/URL 格式確保消息可送達。"""
        had_http_url = bool(URL_SCHEME_RE.search(text))
        out = re.sub(
            r"magnet:\?xt=urn:btih:([0-9a-fA-F]{32,40})(?:&\S*)?",
            r"BTIH: \1",
            text,
        )
        out = URL_SCHEME_RE.sub("", out)
        if "BTIH: " in out and "magnet:?xt=urn:btih:" not in out:
            out += "\n(提示: 複製 BTIH 後加上前綴 magnet:?xt=urn:btih: 即可下載)"
        elif had_http_url:
            out += "\n(提示: 網盤域名尚未加入 QQ 開放平台 URL 白名單，請手動補上 https:// 訪問)"
        return out

    def _send_with_fallback(self, endpoint: str, content: str,
                            msg_id: str | None = None,
                            event_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"msg_type": 0, "content": content}
        if msg_id:
            payload["msg_id"] = msg_id
            payload["msg_seq"] = self._seq_cache.next_seq(msg_id)
        elif event_id:
            payload["event_id"] = event_id

        try:
            return self._post_openapi(endpoint, payload)
        except QQAPIError as exc:
            # 304003: URL_NOT_ALLOWED (url 未報備)；1100101: 內容安全攔截
            if exc.err_code in (304003, 1100101):
                sanitized = self.sanitize_links_for_qq(content)
                if sanitized != content:
                    LOG.warning("觸發 URL/內容限制 (err_code=%d)，自動降級為 BTIH 特徵碼重試", exc.err_code)
                    payload["content"] = sanitized
                    if msg_id:
                        payload["msg_seq"] = self._seq_cache.next_seq(msg_id)
                    return self._post_openapi(endpoint, payload)
            raise

    def reply_group(self, group_openid: str, content: str,
                    msg_id: str | None = None, event_id: str | None = None) -> dict[str, Any]:
        return self._send_with_fallback(
            f"/v2/groups/{group_openid}/messages", content, msg_id=msg_id, event_id=event_id
        )

    def reply_c2c(self, user_openid: str, content: str,
                  msg_id: str | None = None, event_id: str | None = None) -> dict[str, Any]:
        return self._send_with_fallback(
            f"/v2/users/{user_openid}/messages", content, msg_id=msg_id, event_id=event_id
        )

    def reply_channel(self, channel_id: str, content: str,
                      msg_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"content": content}
        if msg_id:
            payload["msg_id"] = msg_id
        try:
            return self._post_openapi(f"/channels/{channel_id}/messages", payload)
        except QQAPIError as exc:
            if exc.err_code in (304003, 1100101):
                payload["content"] = self.sanitize_links_for_qq(content)
                return self._post_openapi(f"/channels/{channel_id}/messages", payload)
            raise


# ---------------------------------------------------------------------------
# 番劇搜索指令解析與回覆生成
# ---------------------------------------------------------------------------
@dataclass
class SearchSession:
    label: str
    bangumis: list[Bangumi] = field(default_factory=list)
    torrents: list[Torrent] = field(default_factory=list)
    page: int = 1


HELP_TEXT = (
    "【番劇搜索與離線下載機器人指令說明】\n"
    "1. 搜索番劇：直接發送番名，或「搜 關鍵詞」\n"
    "   例：@機器人 葬送的芙莉蓮\n"
    "   例：@機器人 搜 芙莉蓮 +1080 +简 -合集\n"
    "2. 分頁瀏覽：發送「下一頁」「上一頁」或「p2」\n"
    "3. 查看單條詳情/磁力：發送「#序號」或「磁力 序號」\n"
    "   例：@機器人 #1\n"
    "4. 離線下載到網盤（完成後自動回傳分享鏈接）：\n"
    "   例：@機器人 下載 #1\n"
    "   例：@機器人 下載 magnet:?xt=urn:btih:...\n"
    "5. 離線任務管理：\n"
    "   @機器人 任務 — 查看下載中／已完成任務與進度\n"
    "   @機器人 分享 <任務ID> — 為已完成任務生成分享鏈接\n"
    "   @機器人 取消 <任務ID> — 取消進行中的離線下載\n"
    "6. 番劇與字幕組查詢：\n"
    "   @機器人 字幕組 3821 ｜ @機器人 番劇 3821 233"
)


class AnimeBotHandler:
    def __init__(self, spider: MikanSpider, page_size: int = 5,
                 cloudreve: CloudreveClient | None = None):
        self.spider = spider
        self.page_size = page_size
        self.cloudreve = cloudreve
        self.sessions = TTLCache(maxsize=1024, ttl=1800.0)
        self._stop_event = threading.Event()
        self._watch_lock = threading.Lock()
        self._watching_tasks: set[str] = set()

    def shutdown(self) -> None:
        self._stop_event.set()

    @staticmethod
    def short_magnet(t: Torrent) -> str:
        """提取精簡磁力鏈接（去掉冗長 http tracker，避免字數超限與 URL 未報備攔截）。"""
        if t.info_hash:
            return f"magnet:?xt=urn:btih:{t.info_hash.lower()}"
        if t.magnet:
            return t.magnet.split("&")[0]
        return "（無磁力鏈接）"

    @staticmethod
    def clean_query_text(raw: str) -> str:
        text = MENTION_TAG_RE.sub("", raw or "").strip()
        # 去除常見指令前綴斜槓的空白，如 " /搜 xxx" -> "/搜 xxx"
        return text

    @staticmethod
    def split_filters(tokens: list[str]) -> tuple[list[str], list[str], list[str]]:
        keywords: list[str] = []
        include: list[str] = []
        exclude: list[str] = []
        for tok in tokens:
            if len(tok) > 1 and tok.startswith("+"):
                include.append(tok[1:])
            elif len(tok) > 1 and tok.startswith("-"):
                exclude.append(tok[1:])
            else:
                keywords.append(tok)
        return keywords, include, exclude

    def format_page(self, sess: SearchSession, page: int) -> str:
        total = len(sess.torrents)
        if total == 0:
            lines = [f"未找到與「{sess.label}」匹配的資源。"]
            if sess.bangumis:
                lines.append("\n匹配到的番劇條目：")
                for b in sess.bangumis[:5]:
                    lines.append(f"  [{b.id}] {b.title}")
                lines.append("可發送「番劇 <ID>」嘗試按番劇 RSS 獲取。")
            return "\n".join(lines)

        total_pages = (total + self.page_size - 1) // self.page_size
        page = max(1, min(page, total_pages))
        sess.page = page

        start = (page - 1) * self.page_size
        end = min(start + self.page_size, total)

        lines: list[str] = [f"🔍 {sess.label}（共 {total} 條，第 {page}/{total_pages} 頁）"]
        if page == 1 and sess.bangumis:
            bgm_str = " | ".join(f"[{b.id}]{b.title}" for b in sess.bangumis[:4])
            lines.append(f"📺 番劇ID：{bgm_str}")

        for idx in range(start, end):
            t = sess.torrents[idx]
            meta = " · ".join(x for x in (t.size, t.pub_date) if x)
            lines.append(f"\n[{idx + 1}] {t.title}")
            if meta:
                lines.append(f"    {meta}")
            lines.append(f"    {self.short_magnet(t)}")

        if total_pages > 1:
            lines.append("\n💡 回覆「下一頁」/「p頁碼」翻頁，回覆「#序號」看詳情，回覆「下載 #序號」推送網盤離線下載。")
        elif self.cloudreve:
            lines.append("\n💡 回覆「下載 #序號」可推送到 Cloudreve 離線下載並自動回傳分享鏈接。")
        return "\n".join(lines)

    def format_item_detail(self, sess: SearchSession, indices: list[int]) -> str:
        if not sess.torrents:
            return "當前沒有搜索記錄，請先發送番劇名稱進行搜索。"
        blocks: list[str] = []
        for idx in indices[:5]:
            if idx < 1 or idx > len(sess.torrents):
                blocks.append(f"序號 #{idx} 超出範圍（1~{len(sess.torrents)}）。")
                continue
            t = sess.torrents[idx - 1]
            part = [
                f"[{idx}] {t.title}",
                f"大小：{t.size or '未知'} | 發佈：{t.pub_date or '未知'}",
                f"BTIH：{t.info_hash or '未知'}",
                f"磁力：{self.short_magnet(t)}",
            ]
            blocks.append("\n".join(part))
        return "\n\n".join(blocks)

    def _start_download_watcher(self, task_id: str, display_title: str,
                                reply_fn: Callable[[str], Any] | None) -> None:
        if not self.cloudreve or not reply_fn or not task_id:
            return
        with self._watch_lock:
            if task_id in self._watching_tasks:
                return
            self._watching_tasks.add(task_id)

        def _watch() -> None:
            assert self.cloudreve is not None
            poll = self.cloudreve.config.poll_interval
            deadline = time.monotonic() + self.cloudreve.config.watch_timeout
            try:
                while not self._stop_event.is_set() and time.monotonic() < deadline:
                    if self._stop_event.wait(poll):
                        return
                    try:
                        task = self.cloudreve.get_task(task_id)
                    except Exception as exc:
                        LOG.warning("輪詢 Cloudreve 任務 [%s] 失敗: %s", task_id, exc)
                        continue
                    if not task:
                        continue

                    status = str(task.get("status", "")).lower()
                    if status == "completed":
                        try:
                            target_uri, target_name = self.cloudreve.resolve_task_target_uri(task)
                            share_url = self.cloudreve.create_share_link(target_uri)
                            dl = ((task.get("summary") or {}).get("props") or {}).get("download") or {}
                            total_size = format_size(dl.get("total", 0)) if dl.get("total") else ""
                            lines = [
                                "🎉 離線下載完成！",
                                f"名稱：{target_name or display_title}",
                            ]
                            if total_size:
                                lines.append(f"大小：{total_size}")
                            lines.append(f"位置：{target_uri}")
                            lines.append(f"分享鏈接：{share_url}")
                            reply_fn("\n".join(lines))
                        except Exception as exc:
                            LOG.exception("任務 [%s] 完成後建立分享鏈接失敗", task_id)
                            reply_fn(
                                f"✅ 離線下載完成（任務 ID: {task_id}），但自動創建分享鏈接失敗：{exc}\n"
                                f"可稍後發送「分享 {task_id}」重試。"
                            )
                        return

                    if status in ("error", "canceled"):
                        err_msg = str(task.get("error") or "未知錯誤")
                        reply_fn(
                            f"❌ 離線下載失敗（狀態：{status}）\n"
                            f"任務 ID：{task_id}\n"
                            f"名稱：{display_title}\n"
                            f"原因：{err_msg}"
                        )
                        return

                if not self._stop_event.is_set():
                    reply_fn(
                        f"⏳ 離線任務 [{task_id}] 仍在下載中（已超過自動跟蹤時長）。\n"
                        f"稍後可發送「任務」查看進度，完成後發送「分享 {task_id}」獲取分享鏈接。"
                    )
            except Exception:
                LOG.exception("離線下載任務跟蹤線程異常: task_id=%s", task_id)
            finally:
                with self._watch_lock:
                    self._watching_tasks.discard(task_id)

        t = threading.Thread(target=_watch, name=f"cr-watch-{task_id}", daemon=True)
        t.start()

    def _format_task_line(self, task: dict[str, Any]) -> str:
        tid = str(task.get("id", ""))
        status = str(task.get("status", ""))
        summary = task.get("summary") or {}
        props = summary.get("props") or {}
        dl = props.get("download") or {}
        name = str(dl.get("name") or props.get("src_str") or props.get("src") or "未命名任務")
        if len(name) > 55:
            name = name[:52] + "..."
        total = int(dl.get("total") or 0)
        done = int(dl.get("downloaded") or 0)
        speed = int(dl.get("download_speed") or 0)
        if total > 0:
            pct = min(100.0, done * 100.0 / total)
            extra = f"{pct:.1f}% ({format_size(done)}/{format_size(total)})"
            if speed > 0:
                extra += f" · {format_size(speed)}/s"
        else:
            extra = status
        if status == "error" and task.get("error"):
            extra += f" · {str(task['error'])[:60]}"
        return f"  [{tid}] ({status}) {name}\n      {extra}"

    def _handle_download_command(self, session_key: str, arg: str,
                                 reply_fn: Callable[[str], Any] | None) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤，請先在 config.json 填寫 cloudreve 節點（base_url / email / password）。"

        target_arg = arg.strip()
        magnet_or_url = ""
        title = ""

        # 支援「下載 #1」或「下載 1」從上次搜索結果提取
        m_num = re.fullmatch(r"#?(\d+)", target_arg)
        if m_num:
            idx = int(m_num.group(1))
            sess: SearchSession | None = self.sessions.get(session_key)
            if not sess or not sess.torrents:
                return "暫無搜索記錄，請先搜索番劇後再發送「下載 #序號」，或直接發送「下載 magnet:?xt=...」。"
            if idx < 1 or idx > len(sess.torrents):
                return f"序號 #{idx} 超出範圍（1~{len(sess.torrents)}）。"
            item = sess.torrents[idx - 1]
            magnet_or_url = self.short_magnet(item)
            title = item.title
        elif target_arg.lower().startswith(("magnet:", "http://", "https://")):
            magnet_or_url = target_arg
            title = target_arg[:60]
        else:
            return "用法：下載 #序號（從上次搜索結果選擇）或 下載 magnet:?xt=urn:btih:..."

        try:
            task = self.cloudreve.create_remote_download(magnet_or_url)
        except Exception as exc:
            LOG.exception("提交 Cloudreve 離線下載失敗")
            return f"提交離線下載失敗：{exc}"

        task_id = str(task.get("id", ""))
        dst = normalize_cloudreve_uri(self.cloudreve.config.dst_uri)
        self._start_download_watcher(task_id, title, reply_fn)
        return (
            f"✅ 已提交離線下載到 {dst}\n"
            f"任務 ID：{task_id}\n"
            f"資源：{title}\n"
            f"下載完成後將自動建立分享鏈接並回覆（也可發送「任務」查看實時進度）。"
        )

    def _handle_list_tasks(self) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤。"
        try:
            active = self.cloudreve.list_tasks(category="downloading", page_size=20)
            done = self.cloudreve.list_tasks(category="downloaded", page_size=10)
        except Exception as exc:
            return f"查詢 Cloudreve 離線任務失敗：{exc}"

        lines: list[str] = []
        lines.append(f"⬇️ 下載中／排隊中 ({len(active)})：")
        if active:
            for t in active[:8]:
                lines.append(self._format_task_line(t))
        else:
            lines.append("  （無進行中任務）")

        lines.append(f"\n📦 最近已完成／結束 ({min(5, len(done))}/{len(done)})：")
        if done:
            for t in done[:5]:
                lines.append(self._format_task_line(t))
        else:
            lines.append("  （無歷史記錄）")

        lines.append("\n💡 發送「分享 <任務ID>」可生成分享鏈接，發送「取消 <任務ID>」可取消進行中任務。")
        return "\n".join(lines)

    def _handle_share_task(self, task_id: str) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤。"
        try:
            task = self.cloudreve.get_task(task_id)
            if not task:
                return f"未找到任務 ID：{task_id}"
            status = str(task.get("status", "")).lower()
            if status != "completed":
                return f"任務 [{task_id}] 當前狀態為 {status}，尚未完成，無法建立分享鏈接。"
            target_uri, target_name = self.cloudreve.resolve_task_target_uri(task)
            share_url = self.cloudreve.create_share_link(target_uri)
            return (
                f"🔗 已為任務 [{task_id}] 生成分享鏈接：\n"
                f"名稱：{target_name}\n"
                f"位置：{target_uri}\n"
                f"分享鏈接：{share_url}"
            )
        except Exception as exc:
            return f"為任務 [{task_id}] 生成分享鏈接失敗：{exc}"

    def _handle_cancel_task(self, task_id: str) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤。"
        try:
            self.cloudreve.cancel_download(task_id)
            return f"🛑 已取消離線下載任務：{task_id}"
        except Exception as exc:
            return f"取消任務 [{task_id}] 失敗：{exc}"

    def handle_command(self, session_key: str, raw_content: str,
                       reply_fn: Callable[[str], Any] | None = None) -> str:
        text = self.clean_query_text(raw_content)
        if not text or text.lower() in ("help", "/help", "幫助", "/幫助", "帮助", "/帮助", "菜單", "菜单", "?"):
            return HELP_TEXT

        # 0) Cloudreve 離線下載與任務管理指令
        m_dl = re.match(r"^/?(?:下載|下载|dl|download)\s+(.+)$", text, re.IGNORECASE)
        if m_dl:
            return self._handle_download_command(session_key, m_dl.group(1), reply_fn)

        if re.fullmatch(r"/?(?:任務|任务|進度|进度|tasks?|status)", text, re.IGNORECASE):
            return self._handle_list_tasks()

        m_share = re.fullmatch(r"/?(?:分享|share)\s+([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        if m_share:
            return self._handle_share_task(m_share.group(1))

        m_cancel = re.fullmatch(r"/?(?:取消|cancel)\s+([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        if m_cancel:
            return self._handle_cancel_task(m_cancel.group(1))

        # 1) 分頁指令：下一頁 / 上一頁 / p2 / 頁 2
        if text in ("下一頁", "下一页", "next", "/next"):
            sess: SearchSession | None = self.sessions.get(session_key)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page(sess, sess.page + 1)

        if text in ("上一頁", "上一页", "prev", "/prev"):
            sess = self.sessions.get(session_key)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page(sess, sess.page - 1)

        m_page = re.fullmatch(r"/?(?:p|page|頁|页)\s*(\d+)", text, re.IGNORECASE)
        if m_page:
            sess = self.sessions.get(session_key)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page(sess, int(m_page.group(1)))

        # 2) 單條/多條磁力詳情：#1 / #1 #2 / 磁力 1
        m_pick = re.fullmatch(r"/?(?:磁力|magnet|#)\s*([#\d\s,，]+)", text, re.IGNORECASE)
        if m_pick:
            sess = self.sessions.get(session_key)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            nums = [int(n) for n in re.findall(r"\d+", text)]
            if not nums:
                return "請指定有效序號，例如：#1"
            return self.format_item_detail(sess, nums)

        # 3) 列出番劇下的字幕組：字幕組 3821
        m_sg = re.fullmatch(r"/?(?:字幕組|字幕组|subgroups?|sg)\s+(\d+)", text, re.IGNORECASE)
        if m_sg:
            bgm_id = int(m_sg.group(1))
            try:
                groups = self.spider.bangumi_subgroups(bgm_id)
            except Exception as exc:
                return f"獲取番劇 [{bgm_id}] 字幕組失敗：{exc}\n可嘗試直接發送「番劇 {bgm_id}」通過 RSS 抓取資源。"
            if not groups:
                return f"番劇 [{bgm_id}] 未解析到字幕組列表。"
            lines = [f"🎬 番劇 [{bgm_id}] 字幕組列表（共 {len(groups)} 個）："]
            for g in groups[:25]:
                lines.append(f"  [{g['id']}] {g['name']}")
            lines.append(f"\n💡 發送「番劇 {bgm_id} <字幕組ID>」即可獲取該字幕組資源。")
            return "\n".join(lines)

        # 4) 按番劇 ID (+可選字幕組 ID +可選過濾詞) 抓取：番劇 3821 [233] [+1080]
        m_bgm = re.match(r"^/?(?:番劇|番剧|bangumi|bgm)\s+(\d+)(?:\s+(.*))?$", text, re.IGNORECASE)
        if m_bgm:
            bgm_id = int(m_bgm.group(1))
            rest_str = (m_bgm.group(2) or "").strip()
            rest_tokens = rest_str.split() if rest_str else []
            subgroup_id: int | None = None
            if rest_tokens and rest_tokens[0].isdigit():
                subgroup_id = int(rest_tokens.pop(0))
            _, inc, exc = self.split_filters(rest_tokens)
            try:
                torrents = self.spider.bangumi_torrents(bgm_id, subgroup_id)
            except Exception as err:
                return f"獲取番劇 [{bgm_id}] 資源失敗：{err}"
            torrents = filter_torrents(torrents, inc, exc)
            label = f"番劇#{bgm_id}" + (f" 字幕組#{subgroup_id}" if subgroup_id else "")
            if inc or exc:
                label += f" ({' '.join(['+' + x for x in inc] + ['-' + x for x in exc])})"
            sess = SearchSession(label=label, torrents=torrents, page=1)
            self.sessions.set(session_key, sess)
            return self.format_page(sess, 1)

        # 5) 關鍵字搜索：支持「搜 xxx」「/search xxx」或直接發送番劇名稱
        m_search = re.match(r"^/?(?:搜索?|search|s|find|番)\s+(.+)$", text, re.IGNORECASE)
        query_raw = m_search.group(1).strip() if m_search else text
        kw_tokens, inc, exc = self.split_filters(query_raw.split())
        keyword = " ".join(kw_tokens).strip()
        if not keyword:
            return "請輸入要搜索的番劇關鍵字，例如：葬送的芙莉蓮"

        try:
            res = self.spider.search(keyword)
        except Exception as err:
            LOG.exception("爬取 mikanani 失敗: keyword=%s", keyword)
            return f"搜索「{keyword}」時訪問蜜柑計劃失敗：{err}"

        torrents = filter_torrents(res.torrents, inc, exc)
        label = keyword
        if inc or exc:
            label += f" ({' '.join(['+' + x for x in inc] + ['-' + x for x in exc])})"
        sess = SearchSession(label=label, bangumis=res.bangumis, torrents=torrents, page=1)
        self.sessions.set(session_key, sess)
        return self.format_page(sess, 1)


# ---------------------------------------------------------------------------
# Webhook 服務器與事件分發
# ---------------------------------------------------------------------------
class QQBotWebhookApp:
    def __init__(self, config: BotConfig,
                 client: QQBotClient | None = None,
                 spider: MikanSpider | None = None,
                 cloudreve: CloudreveClient | None = None):
        if not config.app_id or not config.app_secret:
            raise ValueError("必須配置 app_id 與 app_secret（可通過環境變數 QQ_BOT_APP_ID / QQ_BOT_SECRET 或 config.json 設置）")
        self.config = config
        self.signer = QQBotSigner(config.app_secret)
        self.client = client or QQBotClient(config.app_id, config.app_secret)
        self.spider = spider or MikanSpider(base_url=config.mikan_base_url, proxy=config.proxy)
        if cloudreve is not None:
            self.cloudreve: CloudreveClient | None = cloudreve
        elif config.cloudreve.enabled:
            self.cloudreve = CloudreveClient(config.cloudreve)
            LOG.info("已啟用 Cloudreve v4 離線下載整合: %s -> %s", config.cloudreve.base_url, config.cloudreve.dst_uri)
        else:
            self.cloudreve = None
        self.handler = AnimeBotHandler(self.spider, page_size=config.page_size, cloudreve=self.cloudreve)
        self.dedup = TTLCache(maxsize=4096, ttl=3600.0)
        self.executor = ThreadPoolExecutor(max_workers=config.workers, thread_name_prefix="qqbot-worker")

    def shutdown(self) -> None:
        self.handler.shutdown()
        self.executor.shutdown(wait=True)

    def handle_webhook_payload(self, headers: dict[str, str], raw_body: bytes) -> tuple[int, dict[str, Any]]:
        """處理單次 HTTP Webhook 請求，返回 (HTTP狀態碼, JSON響應字典)。"""
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return 400, {"error": "invalid json"}

        op = payload.get("op")
        sig = headers.get("x-signature-ed25519", "")
        ts = headers.get("x-signature-timestamp", "")

        # OpCode 13: 開放平台回調地址驗證
        if op == 13:
            bot_appid = headers.get("x-bot-appid", "").strip()
            if bot_appid and self.config.app_id and bot_appid != self.config.app_id:
                LOG.warning("OpCode 13 X-Bot-Appid 不匹配: %s != %s", bot_appid, self.config.app_id)
                return 401, {"error": "appid mismatch"}
            if not self.config.skip_verify and sig and ts:
                if not self.signer.verify_request(ts, raw_body, sig):
                    return 401, {"error": "invalid signature"}
            d = payload.get("d") or {}
            plain_token = str(d.get("plain_token", ""))
            event_ts = str(d.get("event_ts", ""))
            if not plain_token or not event_ts:
                return 400, {"error": "missing plain_token or event_ts"}
            LOG.info("收到 OpCode 13 回調地址驗證請求，已生成 Ed25519 簽名響應")
            return 200, self.signer.sign_callback_validation(event_ts, plain_token)

        # 常規事件推送必須驗證 Ed25519 簽名
        if not self.config.skip_verify:
            if not self.signer.verify_request(ts, raw_body, sig):
                LOG.warning("Webhook 請求 Ed25519 簽名驗證失敗")
                return 401, {"error": "invalid signature"}

        if op == 0:
            self._enqueue_dispatch(payload)

        # OpCode 12: HTTP Callback ACK
        return 200, {"op": 12}

    def _enqueue_dispatch(self, payload: dict[str, Any]) -> None:
        event_type = str(payload.get("t", ""))
        d = payload.get("d") or {}
        msg_id = str(d.get("id") or payload.get("id") or "")
        dedup_key = f"{event_type}:{msg_id}" if msg_id else ""
        if dedup_key and not self.dedup.add_if_absent(dedup_key):
            LOG.info("忽略重複推送事件: %s", dedup_key)
            return
        self.executor.submit(self._process_event, event_type, d, str(payload.get("id", "")))

    def _process_event(self, event_type: str, d: dict[str, Any], event_id: str) -> None:
        try:
            msg_id = str(d.get("id", ""))
            content = str(d.get("content", ""))
            author = d.get("author") or {}

            if event_type in ("GROUP_AT_MESSAGE_CREATE", "GROUP_MESSAGE_CREATE"):
                # 若開啟了全量群消息 (GROUP_MESSAGE_CREATE)，僅在 @機器人 或顯式指令前綴時觸發，避免刷屏
                if event_type == "GROUP_MESSAGE_CREATE" and not self._should_respond_full_group(d, content):
                    return
                group_openid = str(d.get("group_openid", ""))
                member_openid = str(author.get("member_openid") or author.get("id") or "")
                if not group_openid:
                    return
                session_key = f"group:{group_openid}:{member_openid}"
                LOG.info("收到群消息 [%s] group=%s user=%s content=%r", event_type, group_openid, member_openid, content)
                reply_fn = lambda text, gid=group_openid, mid=(msg_id or None): self.client.reply_group(gid, text, msg_id=mid)
                reply_text = self.handler.handle_command(session_key, content, reply_fn=reply_fn)
                reply_fn(reply_text)

            elif event_type == "C2C_MESSAGE_CREATE":
                user_openid = str(author.get("user_openid") or author.get("id") or "")
                if not user_openid:
                    return
                session_key = f"c2c:{user_openid}"
                LOG.info("收到單聊消息 user=%s content=%r", user_openid, content)
                reply_fn = lambda text, uid=user_openid, mid=(msg_id or None): self.client.reply_c2c(uid, text, msg_id=mid)
                reply_text = self.handler.handle_command(session_key, content, reply_fn=reply_fn)
                reply_fn(reply_text)

            elif event_type == "AT_MESSAGE_CREATE":
                channel_id = str(d.get("channel_id", ""))
                user_id = str(author.get("id", ""))
                if not channel_id:
                    return
                session_key = f"channel:{channel_id}:{user_id}"
                LOG.info("收到頻道@消息 channel=%s user=%s content=%r", channel_id, user_id, content)
                reply_fn = lambda text, cid=channel_id, mid=(msg_id or None): self.client.reply_channel(cid, text, msg_id=mid)
                reply_text = self.handler.handle_command(session_key, content, reply_fn=reply_fn)
                reply_fn(reply_text)

            elif event_type == "GROUP_ADD_ROBOT":
                group_openid = str(d.get("group_openid", ""))
                if group_openid and event_id:
                    self.client.reply_group(
                        group_openid,
                        "大家好！我是番劇搜索機器人，在群裡 @我 並輸入番劇名稱即可搜索磁力鏈接（發送「@我 幫助」查看完整用法）。",
                        event_id=event_id,
                    )
            else:
                LOG.debug("未處理的事件類型: %s", event_type)
        except Exception:
            LOG.exception("處理事件異常: type=%s", event_type)

    @staticmethod
    def _should_respond_full_group(d: dict[str, Any], content: str) -> bool:
        mentions = d.get("mentions") or []
        if any(isinstance(m, dict) and m.get("is_you") for m in mentions):
            return True
        stripped = content.strip()
        return stripped.startswith((
            "/搜", "/search", "/番劇", "/番剧", "/字幕組", "/字幕组",
            "/幫助", "/帮助", "/help", "/下載", "/下载", "/dl",
            "/任務", "/任务", "/進度", "/进度", "/分享", "/share", "/取消", "/cancel",
        ))


def make_http_handler(app: QQBotWebhookApp) -> type[BaseHTTPRequestHandler]:
    allowed_paths = {"/", app.config.webhook_path.rstrip("/") or "/"}

    class WebhookRequestHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in ("/healthz", "/health"):
                self._write_json(200, {"status": "ok"})
            else:
                self._write_json(200, {"service": "qq-anime-bot", "webhook_path": app.config.webhook_path})

        def do_POST(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path not in allowed_paths:
                self._write_json(404, {"error": "not found"})
                return

            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            status, resp_obj = app.handle_webhook_payload(hdrs, raw_body)
            self._write_json(status, resp_obj)

        def _write_json(self, status: int, data: dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s - %s", self.address_string(), fmt % args)

    return WebhookRequestHandler


def create_server(app: QQBotWebhookApp) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((app.config.host, app.config.port), make_http_handler(app))
    if app.config.ssl_cert and app.config.ssl_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=app.config.ssl_cert, keyfile=app.config.ssl_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


# ---------------------------------------------------------------------------
# WebSocket 網關客戶端（無需公網回調地址 / 證書）
# ---------------------------------------------------------------------------
class QQBotWebSocketRunner:
    """對接 QQ 官方 WebSocket Gateway，支持 Identify、心跳保活與斷線 Resume。"""

    def __init__(self, app: QQBotWebhookApp):
        self.app = app
        self.intents: int = app.config.intents
        self.session_id: str | None = None
        self.last_seq: int | None = None
        self.should_resume: bool = False
        self._stop = False
        self._tried_fallback_intents = False

    def stop(self) -> None:
        self._stop = True

    async def _heartbeat_loop(self, ws: Any, interval_sec: float) -> None:
        while not self._stop:
            await asyncio.sleep(interval_sec)
            payload = {"op": 1, "d": self.last_seq}
            await ws.send(json.dumps(payload))
            LOG.debug("已發送心跳 (s=%s)", self.last_seq)

    async def _run_single_session(self, gateway_url: str, force_refresh_token: bool = False) -> None:
        import websockets

        token = await asyncio.to_thread(self.app.client.get_access_token, force_refresh_token)
        LOG.info("正在連接 QQ WebSocket 網關: %s", gateway_url)

        async with websockets.connect(gateway_url, ping_interval=None, open_timeout=20) as ws:
            # 1. 等待服務端下發 OpCode 10 Hello
            hello_raw = await asyncio.wait_for(ws.recv(), timeout=20)
            hello = json.loads(hello_raw)
            if hello.get("op") != 10:
                raise RuntimeError(f"預期收到 OpCode 10 Hello，實際收到: {hello}")
            hb_ms = int((hello.get("d") or {}).get("heartbeat_interval", 45000))
            hb_sec = max(5.0, hb_ms / 1000.0)
            LOG.info("收到 Hello，心跳週期 %.1fs", hb_sec)

            # 2. 發送 OpCode 6 Resume 或 OpCode 2 Identify
            if self.should_resume and self.session_id and self.last_seq is not None:
                LOG.info("發送 OpCode 6 Resume (session_id=%s, seq=%s)", self.session_id, self.last_seq)
                await ws.send(json.dumps({
                    "op": 6,
                    "d": {
                        "token": f"QQBot {token}",
                        "session_id": self.session_id,
                        "seq": self.last_seq,
                    },
                }))
            else:
                LOG.info("發送 OpCode 2 Identify (intents=%d, shard=%s)", self.intents, self.app.config.shard)
                await ws.send(json.dumps({
                    "op": 2,
                    "d": {
                        "token": f"QQBot {token}",
                        "intents": self.intents,
                        "shard": self.app.config.shard,
                        "properties": {
                            "$os": sys.platform,
                            "$browser": "qq_anime_bot",
                            "$device": "qq_anime_bot",
                        },
                    },
                }))

            hb_task = asyncio.create_task(self._heartbeat_loop(ws, hb_sec))
            try:
                async for raw_msg in ws:
                    if self._stop:
                        break
                    payload = json.loads(raw_msg)
                    if payload.get("s") is not None:
                        self.last_seq = int(payload["s"])

                    op = payload.get("op")
                    t = str(payload.get("t") or "")
                    d = payload.get("d")

                    if op == 0:  # Dispatch
                        if t == "READY":
                            info = d if isinstance(d, dict) else {}
                            self.session_id = str(info.get("session_id", ""))
                            self.should_resume = bool(self.session_id)
                            user = info.get("user") or {}
                            LOG.info(
                                "WebSocket 鑑權成功，機器人已上線！名稱=%s id=%s session_id=%s intents=%d",
                                user.get("username", ""), user.get("id", ""), self.session_id, self.intents,
                            )
                        elif t == "RESUMED":
                            LOG.info("WebSocket 會話恢復成功 (RESUMED)")
                        else:
                            self.app._enqueue_dispatch(payload)
                    elif op == 1:  # 服務端請求立即心跳
                        await ws.send(json.dumps({"op": 1, "d": self.last_seq}))
                    elif op == 11:  # Heartbeat ACK
                        LOG.debug("收到 Heartbeat ACK")
                    elif op == 7:  # Reconnect
                        LOG.warning("收到服務端 OpCode 7 Reconnect，準備斷線重連並 Resume")
                        self.should_resume = True
                        break
                    elif op == 9:  # Invalid Session
                        LOG.warning("收到服務端 OpCode 9 Invalid Session，重置會話後重新 Identify")
                        self.session_id = None
                        self.last_seq = None
                        self.should_resume = False
                        break
            finally:
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass

    async def run_forever(self) -> None:
        from websockets.exceptions import ConnectionClosed

        force_refresh = False
        while not self._stop:
            try:
                gateway_url = await asyncio.to_thread(self.app.client.get_gateway_url)
                await self._run_single_session(gateway_url, force_refresh_token=force_refresh)
                force_refresh = False
            except ConnectionClosed as exc:
                code = getattr(exc, "code", None)
                reason = getattr(exc, "reason", "")
                LOG.warning("WebSocket 連接已關閉: code=%s reason=%s", code, reason)
                if code in (4914, 4915):
                    raise RuntimeError(f"機器人狀態異常（code={code}，已下架或被封禁），請聯繫 QQ 開放平台處理") from exc
                if code == 4009:
                    self.should_resume = True
                elif code in (4013, 4014):
                    if not self._tried_fallback_intents and self.intents == DEFAULT_INTENTS:
                        self._tried_fallback_intents = True
                        self.intents = INTENT_GROUP_AND_C2C
                        self.session_id = None
                        self.should_resume = False
                        LOG.warning("intents=%d 無權限 (code=%s)，嘗試降級為僅訂閱群聊與單聊事件 (intents=%d)", DEFAULT_INTENTS, code, self.intents)
                        continue
                    raise RuntimeError(
                        f"Intents 無權限或無效 (code={code}, intents={self.intents})，"
                        "請檢查 QQ 開放平台是否已開通群聊/單聊事件權限，或在 config.json 調整 intents"
                    ) from exc
                else:
                    self.session_id = None
                    self.last_seq = None
                    self.should_resume = False
                    force_refresh = True
            except asyncio.CancelledError:
                break
            except Exception:
                LOG.exception("WebSocket 運行異常，3 秒後嘗試重連")
                self.should_resume = bool(self.session_id)
                force_refresh = True

            if not self._stop:
                await asyncio.sleep(3)


def main() -> None:
    p = argparse.ArgumentParser(description="QQ 官方機器人 (WebSocket / Webhook) 番劇搜索服務")
    p.add_argument("--config", help="JSON 配置文件路徑（默認自動讀取 ./config.json）")
    p.add_argument("--mode", choices=["websocket", "webhook"], help="接入模式：websocket（默認，無需公網回調）或 webhook")
    p.add_argument("--app-id", help="QQ 機器人 AppID（覆蓋配置文件與環境變數）")
    p.add_argument("--secret", help="QQ 機器人 AppSecret（覆蓋配置文件與環境變數）")
    p.add_argument("--intents", type=int, help="WebSocket 事件訂閱位遮罩（默認 1<<25 | 1<<30）")
    p.add_argument("--host", help="Webhook 監聽地址，默認 0.0.0.0")
    p.add_argument("--port", type=int, help="Webhook 監聽端口（官方外部端口僅允許 80/443/8080/8443）")
    p.add_argument("--path", help="Webhook 路徑，默認 /webhook")
    p.add_argument("--proxy", help="訪問 mikanani.me 的 HTTP/SOCKS 代理，例如 http://127.0.0.1:7890")
    p.add_argument("--ssl-cert", help="Webhook TLS 證書路徑（若直接對外提供 HTTPS 時填寫）")
    p.add_argument("--ssl-key", help="Webhook TLS 私鑰路徑")
    p.add_argument("--log-level", default="INFO", help="日誌級別 (DEBUG/INFO/WARNING/ERROR)")
    args = p.parse_args()

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    cfg = BotConfig.load(args.config)
    if args.mode:
        cfg.mode = args.mode
    if args.app_id:
        cfg.app_id = args.app_id
    if args.secret:
        cfg.app_secret = args.secret
    if args.intents is not None:
        cfg.intents = args.intents
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.path:
        cfg.webhook_path = args.path
    if args.proxy:
        cfg.proxy = args.proxy
    if args.ssl_cert:
        cfg.ssl_cert = args.ssl_cert
    if args.ssl_key:
        cfg.ssl_key = args.ssl_key

    app = QQBotWebhookApp(cfg)

    if cfg.mode == "websocket":
        runner = QQBotWebSocketRunner(app)
        LOG.info("QQ 番劇機器人以 WebSocket 模式啟動 (AppID=%s, intents=%d)", cfg.app_id, cfg.intents)
        try:
            asyncio.run(runner.run_forever())
        except KeyboardInterrupt:
            LOG.info("正在關閉 WebSocket 連線...")
            runner.stop()
        finally:
            app.shutdown()
    else:
        server = create_server(app)
        scheme = "https" if (cfg.ssl_cert and cfg.ssl_key) else "http"
        LOG.info(
            "QQ 番劇機器人以 Webhook 模式啟動：%s://%s:%d%s (AppID=%s)",
            scheme, cfg.host, cfg.port, cfg.webhook_path, cfg.app_id,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            LOG.info("正在關閉服務...")
        finally:
            server.server_close()
            app.shutdown()


if __name__ == "__main__":
    main()
