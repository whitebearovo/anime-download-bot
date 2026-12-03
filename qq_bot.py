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
import subprocess
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import requests

from cloudreve_client import CloudreveClient, CloudreveConfig, format_size, normalize_cloudreve_uri
from mikan_spider import (
    HASH_RE,
    SUBTITLE_LABELS,
    Bangumi,
    MikanSpider,
    Torrent,
    filter_by_episode,
    filter_by_subtitle,
    filter_torrents,
    match_episode,
    match_subtitle,
    normalize_subtitle,
)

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
    whitelist_enabled: bool = True
    admin_ids: list[str] = field(default_factory=list)
    whitelist_file: str = "whitelist.json"
    allowed_groups: list[str] = field(default_factory=list)
    allowed_users: list[str] = field(default_factory=list)
    task_limits: "TaskLimitsConfig" = field(default_factory=lambda: TaskLimitsConfig())
    update_notify: "UpdateNotifyConfig" = field(default_factory=lambda: UpdateNotifyConfig())
    download_history_file: str = "data/download_history.json"
    pending_tasks_file: str = "data/pending_tasks.json"
    keyboard: "KeyboardConfig" = field(default_factory=lambda: KeyboardConfig())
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

        env_wl = os.getenv("QQ_BOT_WHITELIST_ENABLED")
        if env_wl is not None:
            wl_enabled = env_wl.strip().lower() in ("1", "true", "yes", "on")
        else:
            wl_enabled = bool(data.get("whitelist_enabled", True))

        env_admins = os.getenv("QQ_BOT_ADMIN_IDS")
        if env_admins is not None:
            admin_ids = [x.strip() for x in env_admins.split(",") if x.strip()]
        else:
            admin_ids = [str(x).strip() for x in (data.get("admin_ids") or []) if str(x).strip()]

        tl_raw = dict(data.get("task_limits") or {})
        if os.getenv("QQ_BOT_MAX_CONCURRENT_TASKS") is not None:
            tl_raw["max_concurrent_per_group"] = int(os.getenv("QQ_BOT_MAX_CONCURRENT_TASKS", "3"))
        if os.getenv("QQ_BOT_TASK_INTERVAL") is not None:
            tl_raw["submit_interval_seconds"] = int(os.getenv("QQ_BOT_TASK_INTERVAL", "30"))
        if os.getenv("QQ_BOT_TASK_LIMITS_FILE"):
            tl_raw["limits_file"] = os.getenv("QQ_BOT_TASK_LIMITS_FILE")
        if os.getenv("QQ_BOT_ADMIN_BYPASS_LIMIT") is not None:
            tl_raw["admin_bypass"] = os.getenv("QQ_BOT_ADMIN_BYPASS_LIMIT", "true").strip().lower() in ("1", "true", "yes", "on")

        un_raw = dict(data.get("update_notify") or {})
        if os.getenv("QQ_BOT_UPDATE_NOTIFY") is not None:
            un_raw["enabled"] = os.getenv("QQ_BOT_UPDATE_NOTIFY", "true").strip().lower() in ("1", "true", "yes", "on")
        if os.getenv("QQ_BOT_NOTIFY_GROUPS"):
            un_raw["notify_groups"] = [x.strip() for x in os.getenv("QQ_BOT_NOTIFY_GROUPS", "").split(",") if x.strip()]
        if os.getenv("QQ_BOT_NOTIFY_USERS"):
            un_raw["notify_users"] = [x.strip() for x in os.getenv("QQ_BOT_NOTIFY_USERS", "").split(",") if x.strip()]

        kb_raw = dict(data.get("keyboard") or {})
        if os.getenv("QQ_BOT_KEYBOARD_ENABLED") is not None:
            kb_raw["enabled"] = os.getenv("QQ_BOT_KEYBOARD_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
        if os.getenv("QQ_BOT_KEYBOARD_MODE"):
            kb_raw["interaction_mode"] = os.getenv("QQ_BOT_KEYBOARD_MODE", "command").strip().lower()
        if os.getenv("QQ_BOT_REPLACE_PREVIOUS") is not None:
            kb_raw["replace_previous"] = os.getenv("QQ_BOT_REPLACE_PREVIOUS", "true").strip().lower() in ("1", "true", "yes", "on")
        if os.getenv("QQ_BOT_MARKDOWN_TEMPLATE_ID"):
            kb_raw["markdown_template_id"] = os.getenv("QQ_BOT_MARKDOWN_TEMPLATE_ID", "").strip()
        if os.getenv("QQ_BOT_KEYBOARD_TEMPLATE_ID"):
            kb_raw["keyboard_template_id"] = os.getenv("QQ_BOT_KEYBOARD_TEMPLATE_ID", "").strip()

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
            whitelist_enabled=wl_enabled,
            admin_ids=admin_ids,
            whitelist_file=str(os.getenv("QQ_BOT_WHITELIST_FILE", data.get("whitelist_file", "whitelist.json"))),
            allowed_groups=[str(x).strip() for x in (data.get("allowed_groups") or []) if str(x).strip()],
            allowed_users=[str(x).strip() for x in (data.get("allowed_users") or []) if str(x).strip()],
            task_limits=TaskLimitsConfig.from_dict(tl_raw),
            update_notify=UpdateNotifyConfig.from_dict(un_raw),
            download_history_file=str(os.getenv("QQ_BOT_HISTORY_FILE", data.get("download_history_file", "data/download_history.json"))),
            pending_tasks_file=str(os.getenv("QQ_BOT_PENDING_TASKS_FILE", data.get("pending_tasks_file", "data/pending_tasks.json"))),
            keyboard=KeyboardConfig.from_dict(kb_raw),
            cloudreve=CloudreveConfig.from_dict(cr_raw),
        )


@dataclass
class KeyboardConfig:
    """QQ 官方機器人內嵌消息按鈕（msg_type=2 Markdown + Keyboard）配置。"""
    enabled: bool = True
    interaction_mode: str = "command"      # "command" (action.type=2) 或 "callback" (action.type=1 觸發 INTERACTION_CREATE)
    replace_previous: bool = True          # 翻頁／切換字幕／刷新進度時自動撤回上一條舊面板，模擬原地重繪
    markdown_template_id: str = ""
    markdown_template_param: str = "content"
    keyboard_template_id: str = ""
    auto_enter: bool = True
    fallback_cooldown_seconds: int = 1800

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> KeyboardConfig:
        d = data or {}
        mode = str(d.get("interaction_mode", "command") or "command").strip().lower()
        if mode not in ("command", "callback"):
            mode = "command"
        return cls(
            enabled=bool(d.get("enabled", True)),
            interaction_mode=mode,
            replace_previous=bool(d.get("replace_previous", True)),
            markdown_template_id=str(d.get("markdown_template_id", "") or "").strip(),
            markdown_template_param=str(d.get("markdown_template_param", "content") or "content").strip(),
            keyboard_template_id=str(d.get("keyboard_template_id", "") or "").strip(),
            auto_enter=bool(d.get("auto_enter", True)),
            fallback_cooldown_seconds=max(0, int(d.get("fallback_cooldown_seconds", 1800) or 0)),
        )


@dataclass
class BotReply:
    """指令回覆對象，可同時攜帶純文本/Markdown 內容、QQ 內嵌按鈕結構與面板替換鍵。"""
    text: str
    keyboard: dict[str, Any] | None = None
    replace_key: str = ""


@dataclass
class UpdateNotifyConfig:
    enabled: bool = True
    notify_whitelisted_groups: bool = True
    notify_groups: list[str] = field(default_factory=list)
    notify_users: list[str] = field(default_factory=list)
    state_file: str = "data/last_notified_commit.json"
    build_info_file: str = "build_info.json"

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> UpdateNotifyConfig:
        d = data or {}
        return cls(
            enabled=bool(d.get("enabled", True)),
            notify_whitelisted_groups=bool(d.get("notify_whitelisted_groups", True)),
            notify_groups=[str(x).strip() for x in (d.get("notify_groups") or []) if str(x).strip()],
            notify_users=[str(x).strip() for x in (d.get("notify_users") or []) if str(x).strip()],
            state_file=str(d.get("state_file", "data/last_notified_commit.json")),
            build_info_file=str(d.get("build_info_file", "build_info.json")),
        )


@dataclass
class BuildInfo:
    sha: str = ""
    message: str = ""
    committed_at: str = ""

    @property
    def short_sha(self) -> str:
        return self.sha[:7] if self.sha else "unknown"

    @classmethod
    def detect(cls, build_info_file: str | Path = "build_info.json") -> BuildInfo:
        """優先從環境變數、Docker 構建注入的 build_info.json、或本地 git log 讀取最新 Commit 資訊。"""
        sha = os.getenv("APP_COMMIT_SHA", "").strip()
        msg = os.getenv("APP_COMMIT_MSG", "").strip()
        committed_at = os.getenv("APP_COMMIT_TIME", "").strip()
        if sha:
            return cls(sha=sha, message=msg or "（無提交說明）", committed_at=committed_at)

        p = Path(build_info_file)
        if not p.is_file():
            p = Path(__file__).resolve().parent / Path(build_info_file).name
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                sha = str(raw.get("sha", "")).strip()
                msg = str(raw.get("message", "")).strip()
                committed_at = str(raw.get("committed_at", "")).strip()
                if sha:
                    return cls(sha=sha, message=msg or "（無提交說明）", committed_at=committed_at)
            except Exception:
                LOG.warning("讀取構建版本文件失敗: %s", p)

        try:
            proc = subprocess.run(
                ["git", "log", "-1", "--format=%H%n%cI%n%B"],
                cwd=str(Path(__file__).resolve().parent),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                lines = proc.stdout.splitlines()
                sha = lines[0].strip() if len(lines) >= 1 else ""
                committed_at = lines[1].strip() if len(lines) >= 2 else ""
                msg = "\n".join(lines[2:]).strip() if len(lines) >= 3 else ""
                if sha:
                    return cls(sha=sha, message=msg or "（無提交說明）", committed_at=committed_at)
        except Exception:
            pass
        return cls()


class UpdateNotifier:
    """檢測重啟後的版本 Commit 變更，並向白名單群組／指定對象推送一次更新提醒。"""

    def __init__(self, config: UpdateNotifyConfig, client: "QQBotClient",
                 whitelist: "WhitelistManager | None" = None,
                 build_info: BuildInfo | None = None):
        self.config = config
        self.client = client
        self.whitelist = whitelist
        self.build_info = build_info or BuildInfo.detect(config.build_info_file)
        self.state_path: Path | None = Path(config.state_file) if config.state_file else None
        self._lock = threading.Lock()

    def _read_last_sha(self) -> str:
        if not self.state_path or not self.state_path.is_file():
            return ""
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            return str(raw.get("commit_sha", "")).strip()
        except Exception:
            return ""

    def _save_last_sha(self, info: BuildInfo) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "commit_sha": info.sha,
                "short_sha": info.short_sha,
                "message": info.message,
                "committed_at": info.committed_at,
                "notified_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
            tmp = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.state_path)
        except Exception:
            LOG.exception("保存更新提醒狀態文件失敗: %s", self.state_path)

    def format_version_text(self, is_startup_notice: bool = False) -> str:
        info = self.build_info
        if not info.sha:
            return "ℹ️ 當前未檢測到 Git Commit 版本資訊。"
        header = "🚀 機器人已更新並重啟完成！" if is_startup_notice else "📌 當前運行版本資訊"
        ver_line = f"版本：{info.short_sha}" + (f"（{info.committed_at}）" if info.committed_at else "")
        msg_text = info.message.strip()
        if len(msg_text) > 500:
            msg_text = msg_text[:497] + "..."
        return f"{header}\n{ver_line}\n更新內容：\n{msg_text}"

    def _collect_targets(self) -> tuple[list[str], list[str]]:
        groups: list[str] = []
        seen_g: set[str] = set()
        for g in self.config.notify_groups:
            key = g.strip().upper()
            if key and key not in seen_g:
                seen_g.add(key)
                groups.append(g.strip())
        if self.config.notify_whitelisted_groups and self.whitelist:
            for g in sorted(self.whitelist.groups):
                key = g.strip().upper()
                if key and key not in seen_g:
                    seen_g.add(key)
                    groups.append(g)

        users: list[str] = []
        seen_u: set[str] = set()
        for u in self.config.notify_users:
            key = u.strip().upper()
            if key and key not in seen_u:
                seen_u.add(key)
                users.append(u.strip())
        return groups, users

    def notify_if_updated(self, force: bool = False) -> tuple[bool, str]:
        """若檢測到 Commit 變更（或 force=True），向目標群組／用戶主動推送一次更新提醒。"""
        with self._lock:
            if not self.config.enabled and not force:
                return False, "更新提醒功能已關閉。"
            info = self.build_info
            if not info.sha:
                LOG.info("未檢測到 Commit 版本資訊，跳過更新提醒。")
                return False, "未檢測到當前版本 Commit 資訊。"

            last_sha = self._read_last_sha()
            if not force and last_sha == info.sha:
                LOG.info("當前版本 (%s) 已發送過更新提醒，跳過重複推送。", info.short_sha)
                return False, f"版本 {info.short_sha} 已推送過更新提醒。"

            groups, users = self._collect_targets()
            if not groups and not users:
                LOG.info(
                    "檢測到新版本 %s，但尚未配置更新提醒目標（白名單群組為空且未配置 update_notify.notify_groups）。",
                    info.short_sha,
                )
                return False, "尚無可推送目標（請先在群內開啟白名單或在 config.json 配置 update_notify.notify_groups）。"

            text = self.format_version_text(is_startup_notice=True)
            ok_cnt = 0
            fail_cnt = 0

            for gid in groups:
                try:
                    self.client.reply_group(gid, text)
                    ok_cnt += 1
                    LOG.info("已向群 %s 發送更新提醒 (%s)", gid, info.short_sha)
                except Exception as exc:
                    fail_cnt += 1
                    LOG.warning("向群 %s 發送更新提醒失敗: %s", gid, exc)

            for uid in users:
                try:
                    self.client.reply_c2c(uid, text)
                    ok_cnt += 1
                    LOG.info("已向用戶 %s 發送更新提醒 (%s)", uid, info.short_sha)
                except Exception as exc:
                    fail_cnt += 1
                    LOG.warning("向用戶 %s 發送更新提醒失敗: %s", uid, exc)

            if ok_cnt > 0:
                self._save_last_sha(info)
                return True, f"✅ 已推送更新提醒（版本 {info.short_sha}）：成功 {ok_cnt} 個，失敗 {fail_cnt} 個。"
            return False, f"⚠️ 更新提醒推送全部失敗（失敗 {fail_cnt} 個），請檢查機器人主動消息權限或白名單群狀態。"


# ---------------------------------------------------------------------------
# 分群已下載番劇與分享鏈接持久化記錄
# ---------------------------------------------------------------------------
@dataclass
class DownloadRecord:
    scope_id: str
    share_url: str
    title: str = ""
    target_name: str = ""
    target_uri: str = ""
    info_hash: str = ""
    task_id: str = ""
    size: str = ""
    keyword: str = ""
    downloaded_by: str = ""
    created_at: str = ""

    @property
    def display_name(self) -> str:
        return self.target_name or self.title or self.keyword or self.task_id

    def to_dict(self) -> dict[str, str]:
        return {
            "scope_id": self.scope_id,
            "share_url": self.share_url,
            "title": self.title,
            "target_name": self.target_name,
            "target_uri": self.target_uri,
            "info_hash": self.info_hash,
            "task_id": self.task_id,
            "size": self.size,
            "keyword": self.keyword,
            "downloaded_by": self.downloaded_by,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DownloadRecord:
        return cls(
            scope_id=str(d.get("scope_id", "")).strip().upper(),
            share_url=str(d.get("share_url", "")).strip(),
            title=str(d.get("title", "")).strip(),
            target_name=str(d.get("target_name", "")).strip(),
            target_uri=str(d.get("target_uri", "")).strip(),
            info_hash=str(d.get("info_hash", "")).strip().lower(),
            task_id=str(d.get("task_id", "")).strip(),
            size=str(d.get("size", "")).strip(),
            keyword=str(d.get("keyword", "")).strip(),
            downloaded_by=str(d.get("downloaded_by", "")).strip(),
            created_at=str(d.get("created_at", "")).strip(),
        )


class DownloadHistoryStore:
    """線程安全的分群下載歷史記錄與分享鏈接檢索器（按 scope_id 隔離並持久化至 JSON）。"""

    def __init__(self, storage_path: str | Path | None = "data/download_history.json"):
        self._lock = threading.Lock()
        self.storage_path: Path | None = Path(storage_path) if storage_path else None
        self._records: dict[str, list[DownloadRecord]] = {}
        self._load()

    @staticmethod
    def _norm_scope(scope_id: str) -> str:
        return (scope_id or "").strip().upper() or "GLOBAL"

    @staticmethod
    def extract_hash(magnet_or_text: str) -> str:
        m = HASH_RE.search(magnet_or_text or "")
        return m.group(1).lower() if m else ""

    def _load(self) -> None:
        if not self.storage_path or not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
            scopes = raw.get("scopes") if isinstance(raw, dict) else None
            if isinstance(scopes, dict):
                for scope, items in scopes.items():
                    if isinstance(items, list):
                        self._records[self._norm_scope(scope)] = [
                            DownloadRecord.from_dict(x) for x in items if isinstance(x, dict) and x.get("share_url")
                        ]
        except Exception:
            LOG.exception("讀取下載歷史記錄失敗: %s", self.storage_path)

    def _save_unlocked(self) -> None:
        if not self.storage_path:
            return
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "scopes": {
                    scope: [r.to_dict() for r in items]
                    for scope, items in self._records.items()
                    if items
                }
            }
            tmp = self.storage_path.with_suffix(self.storage_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.storage_path)
        except Exception:
            LOG.exception("保存下載歷史記錄失敗: %s", self.storage_path)

    def record(self, rec: DownloadRecord) -> None:
        """記錄（或更新）某群已下載番劇的分享鏈接，最新記錄排在最前。"""
        if not rec.share_url:
            return
        key = self._norm_scope(rec.scope_id)
        rec.scope_id = key
        rec.info_hash = rec.info_hash.strip().lower()
        if not rec.created_at:
            rec.created_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")

        with self._lock:
            items = self._records.setdefault(key, [])
            # 去重：若同 hash / 同 task_id / 同 target_uri 已存在則替換並移到最前
            new_items: list[DownloadRecord] = [rec]
            for old in items:
                same_hash = bool(rec.info_hash and old.info_hash == rec.info_hash)
                same_task = bool(rec.task_id and old.task_id == rec.task_id)
                same_uri = bool(rec.target_uri and old.target_uri == rec.target_uri)
                if same_hash or same_task or same_uri:
                    # 保留舊記錄裡更完整的原標題/關鍵詞/hash
                    if not rec.title and old.title:
                        rec.title = old.title
                    if not rec.keyword and old.keyword:
                        rec.keyword = old.keyword
                    if not rec.info_hash and old.info_hash:
                        rec.info_hash = old.info_hash
                    continue
                new_items.append(old)
            self._records[key] = new_items[:500]
            self._save_unlocked()

    def find_by_hash(self, scope_id: str, info_hash: str) -> DownloadRecord | None:
        h = (info_hash or "").strip().lower()
        if not h:
            return None
        key = self._norm_scope(scope_id)
        with self._lock:
            for r in self._records.get(key) or ():
                if r.info_hash == h:
                    return r
        return None

    def list_recent(self, scope_id: str, limit: int = 10) -> list[DownloadRecord]:
        key = self._norm_scope(scope_id)
        with self._lock:
            return list((self._records.get(key) or ())[:limit])

    def search(self, scope_id: str, keyword: str = "", *,
               episode: int | None = None,
               subtitle: str | None = None,
               include: list[str] | None = None,
               exclude: list[str] | None = None,
               limit: int = 10) -> list[DownloadRecord]:
        """在指定群的已下載記錄中檢索匹配番劇（支持關鍵字、集數、簡繁與 +/- 過濾）。"""
        key = self._norm_scope(scope_id)
        kw_parts = [p.lower() for p in (keyword or "").split() if p.strip()]
        inc = [k.lower() for k in (include or [])]
        exc = [k.lower() for k in (exclude or [])]

        with self._lock:
            candidates = list(self._records.get(key) or ())

        exact_ep: list[DownloadRecord] = []
        other: list[DownloadRecord] = []
        for r in candidates:
            haystack = f"{r.title} {r.target_name} {r.keyword}".lower()
            if kw_parts and not all(p in haystack for p in kw_parts):
                continue
            if inc and not all(k in haystack for k in inc):
                continue
            if exc and any(k in haystack for k in exc):
                continue
            if subtitle and not match_subtitle(f"{r.title} {r.target_name}", subtitle):
                continue
            if episode is not None:
                sc = max(match_episode(r.title, episode), match_episode(r.target_name, episode))
                if sc == 0:
                    continue
                if sc == 2:
                    exact_ep.append(r)
                else:
                    other.append(r)
            else:
                other.append(r)

        return (exact_ep + other)[:limit]


@dataclass
class TaskLimitsConfig:
    max_concurrent_per_group: int = 3   # 每個群同時允許進行中的最大任務數，0 表示不限
    submit_interval_seconds: int = 30   # 同一群兩次提交任務之間的最小間隔（秒），0 表示不限
    admin_bypass: bool = True           # 管理員是否免受並發上限與冷卻間隔限制
    limits_file: str = "data/task_limits.json"
    group_overrides: dict[str, dict[str, int]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> TaskLimitsConfig:
        d = data or {}
        overrides: dict[str, dict[str, int]] = {}
        for k, v in (d.get("group_overrides") or {}).items():
            if isinstance(v, dict):
                entry: dict[str, int] = {}
                if v.get("max_concurrent") is not None:
                    entry["max_concurrent"] = max(0, int(v["max_concurrent"]))
                if v.get("interval_seconds") is not None:
                    entry["interval_seconds"] = max(0, int(v["interval_seconds"]))
                if entry:
                    overrides[str(k).strip().upper()] = entry
        return cls(
            max_concurrent_per_group=max(0, int(d.get("max_concurrent_per_group", 3) or 0)),
            submit_interval_seconds=max(0, int(d.get("submit_interval_seconds", 30) or 0)),
            admin_bypass=bool(d.get("admin_bypass", True)),
            limits_file=str(d.get("limits_file", "data/task_limits.json")),
            group_overrides=overrides,
        )


# ---------------------------------------------------------------------------
# 持久化進行中離線任務（用於機器人重啟後自動恢復跟蹤與補發分享）
# ---------------------------------------------------------------------------
@dataclass
class PendingTask:
    task_id: str
    title: str = ""
    scope_id: str = ""
    chat_type: str = "group"       # "group" | "c2c" | "channel"
    target_id: str = ""            # group_openid | user_openid | channel_id
    msg_id: str = ""
    info_hash: str = ""
    search_keyword: str = ""
    user_id: str = ""
    created_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.title,
            "scope_id": self.scope_id,
            "chat_type": self.chat_type,
            "target_id": self.target_id,
            "msg_id": self.msg_id,
            "info_hash": self.info_hash,
            "search_keyword": self.search_keyword,
            "user_id": self.user_id,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PendingTask:
        return cls(
            task_id=str(d.get("task_id", "")).strip(),
            title=str(d.get("title", "")).strip(),
            scope_id=str(d.get("scope_id", "")).strip(),
            chat_type=str(d.get("chat_type", "group")).strip().lower() or "group",
            target_id=str(d.get("target_id", "")).strip(),
            msg_id=str(d.get("msg_id", "")).strip(),
            info_hash=str(d.get("info_hash", "")).strip().lower(),
            search_keyword=str(d.get("search_keyword", "")).strip(),
            user_id=str(d.get("user_id", "")).strip(),
            created_at=float(d.get("created_at") or 0.0),
        )


class PendingTaskStore:
    """線程安全的進行中離線任務持久化存儲，重啟後可自動恢復跟蹤與補發結果。"""

    def __init__(self, storage_path: str | Path | None = "data/pending_tasks.json"):
        self._lock = threading.Lock()
        self.storage_path: Path | None = Path(storage_path) if storage_path else None
        self._tasks: dict[str, PendingTask] = {}
        self._load()

    def _load(self) -> None:
        if not self.storage_path or not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
            items = raw.get("tasks") if isinstance(raw, dict) else None
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("task_id"):
                        pt = PendingTask.from_dict(item)
                        self._tasks[pt.task_id] = pt
        except Exception:
            LOG.exception("讀取進行中任務記錄失敗: %s", self.storage_path)

    def _save_unlocked(self) -> None:
        if not self.storage_path:
            return
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            data = {"tasks": [pt.to_dict() for pt in self._tasks.values()]}
            tmp = self.storage_path.with_suffix(self.storage_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.storage_path)
        except Exception:
            LOG.exception("保存進行中任務記錄失敗: %s", self.storage_path)

    def upsert(self, pt: PendingTask) -> None:
        if not pt.task_id:
            return
        if not pt.created_at:
            pt.created_at = time.time()
        with self._lock:
            self._tasks[pt.task_id] = pt
            self._save_unlocked()

    def remove(self, task_id: str) -> bool:
        if not task_id:
            return False
        with self._lock:
            existed = task_id in self._tasks
            if existed:
                self._tasks.pop(task_id, None)
                self._save_unlocked()
            return existed

    def list_all(self) -> list[PendingTask]:
        with self._lock:
            return list(self._tasks.values())


# ---------------------------------------------------------------------------
# 持久化白名單權限管理
# ---------------------------------------------------------------------------
@dataclass
class CommandContext:
    user_id: str = ""
    group_id: str = ""
    channel_id: str = ""
    mentioned_ids: list[str] = field(default_factory=list)
    msg_id: str = ""


class WhitelistManager:
    """線程安全的白名單管理器（支持群白名單、用戶白名單、頻道白名單及 JSON 持久化）。"""

    def __init__(self, enabled: bool = True, admin_ids: list[str] | None = None,
                 storage_path: str | Path | None = "whitelist.json",
                 initial_groups: list[str] | None = None,
                 initial_users: list[str] | None = None):
        self.enabled = enabled
        self._lock = threading.Lock()
        self.admins: set[str] = {self._norm(x) for x in (admin_ids or []) if self._norm(x)}
        self.groups: set[str] = {self._norm(x) for x in (initial_groups or []) if self._norm(x)}
        self.users: set[str] = {self._norm(x) for x in (initial_users or []) if self._norm(x)}
        self.channels: set[str] = set()
        self.storage_path: Path | None = Path(storage_path) if storage_path else None
        self._load()

    @staticmethod
    def _norm(val: str) -> str:
        return (val or "").strip().upper()

    def _load(self) -> None:
        if not self.storage_path or not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
            self.groups.update(self._norm(x) for x in (raw.get("groups") or []) if self._norm(x))
            self.users.update(self._norm(x) for x in (raw.get("users") or []) if self._norm(x))
            self.channels.update(self._norm(x) for x in (raw.get("channels") or []) if self._norm(x))
        except Exception:
            LOG.exception("讀取白名單文件失敗: %s", self.storage_path)

    def _save_unlocked(self) -> None:
        if not self.storage_path:
            return
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "groups": sorted(self.groups),
                "users": sorted(self.users),
                "channels": sorted(self.channels),
            }
            tmp = self.storage_path.with_suffix(self.storage_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.storage_path)
        except Exception:
            LOG.exception("保存白名單文件失敗: %s", self.storage_path)

    def is_admin(self, user_id: str) -> bool:
        uid = self._norm(user_id)
        return bool(uid and uid in self.admins)

    def is_allowed(self, user_id: str, group_id: str = "", channel_id: str = "") -> bool:
        if not self.enabled:
            return True
        uid = self._norm(user_id)
        gid = self._norm(group_id)
        cid = self._norm(channel_id)
        with self._lock:
            if uid and (uid in self.admins or uid in self.users):
                return True
            if gid and gid in self.groups:
                return True
            if cid and cid in self.channels:
                return True
            return False

    def add_group(self, group_id: str) -> bool:
        gid = self._norm(group_id)
        if not gid:
            return False
        with self._lock:
            added = gid not in self.groups
            self.groups.add(gid)
            self._save_unlocked()
            return added

    def remove_group(self, group_id: str) -> bool:
        gid = self._norm(group_id)
        with self._lock:
            existed = gid in self.groups
            self.groups.discard(gid)
            if existed:
                self._save_unlocked()
            return existed

    def add_user(self, user_id: str) -> bool:
        uid = self._norm(user_id)
        if not uid:
            return False
        with self._lock:
            added = uid not in self.users
            self.users.add(uid)
            self._save_unlocked()
            return added

    def remove_user(self, user_id: str) -> bool:
        uid = self._norm(user_id)
        with self._lock:
            existed = uid in self.users
            self.users.discard(uid)
            if existed:
                self._save_unlocked()
            return existed

    def add_channel(self, channel_id: str) -> bool:
        cid = self._norm(channel_id)
        if not cid:
            return False
        with self._lock:
            added = cid not in self.channels
            self.channels.add(cid)
            self._save_unlocked()
            return added

    def remove_channel(self, channel_id: str) -> bool:
        cid = self._norm(channel_id)
        with self._lock:
            existed = cid in self.channels
            self.channels.discard(cid)
            if existed:
                self._save_unlocked()
            return existed

    def summary(self, current_group: str = "", current_channel: str = "") -> str:
        with self._lock:
            cg = self._norm(current_group)
            cc = self._norm(current_channel)
            lines = [f"🛡️ 白名單制度：{'已開啟' if self.enabled else '已關閉'}"]
            if cg:
                lines.append(f"當前群組：{cg}（{'✅ 已在白名單' if cg in self.groups else '🔒 未開啟'}）")
            if cc:
                lines.append(f"當前子頻道：{cc}（{'✅ 已在白名單' if cc in self.channels else '🔒 未開啟'}）")
            lines.append(f"管理員 ({len(self.admins)})：{', '.join(sorted(self.admins)) or '（無）'}")
            lines.append(f"白名單群組 ({len(self.groups)})：{', '.join(sorted(self.groups)) or '（無）'}")
            lines.append(f"白名單用戶 ({len(self.users)})：{', '.join(sorted(self.users)) or '（無）'}")
            if self.channels:
                lines.append(f"白名單子頻道 ({len(self.channels)})：{', '.join(sorted(self.channels))}")
            return "\n".join(lines)


# ---------------------------------------------------------------------------
# 群離線任務並發上限與提交冷卻管理
# ---------------------------------------------------------------------------
class TaskQuotaManager:
    """線程安全的群任務並發與提交間隔控制器，支持全局默認與按群覆蓋持久化。"""

    def __init__(self, config: TaskLimitsConfig, storage_path: str | Path | None = None):
        self._lock = threading.Lock()
        self.default_max_concurrent: int = max(0, config.max_concurrent_per_group)
        self.default_interval: int = max(0, config.submit_interval_seconds)
        self.admin_bypass: bool = config.admin_bypass
        self.overrides: dict[str, dict[str, int]] = {
            self._norm(k): dict(v) for k, v in config.group_overrides.items()
        }
        path_val = config.limits_file if storage_path is None else storage_path
        self.storage_path: Path | None = Path(path_val) if path_val else None

        self._active: dict[str, set[str]] = {}
        self._last_submit: dict[str, float] = {}
        self._seq = 0
        self._load()

    @staticmethod
    def _norm(val: str) -> str:
        return (val or "").strip().upper()

    def _load(self) -> None:
        if not self.storage_path or not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
            if raw.get("default_max_concurrent") is not None:
                self.default_max_concurrent = max(0, int(raw["default_max_concurrent"]))
            if raw.get("default_interval") is not None:
                self.default_interval = max(0, int(raw["default_interval"]))
            for k, v in (raw.get("overrides") or {}).items():
                if isinstance(v, dict):
                    entry: dict[str, int] = {}
                    if v.get("max_concurrent") is not None:
                        entry["max_concurrent"] = max(0, int(v["max_concurrent"]))
                    if v.get("interval_seconds") is not None:
                        entry["interval_seconds"] = max(0, int(v["interval_seconds"]))
                    if entry:
                        self.overrides[self._norm(k)] = entry
        except Exception:
            LOG.exception("讀取任務限額配置文件失敗: %s", self.storage_path)

    def _save_unlocked(self) -> None:
        if not self.storage_path:
            return
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "default_max_concurrent": self.default_max_concurrent,
                "default_interval": self.default_interval,
                "overrides": self.overrides,
            }
            tmp = self.storage_path.with_suffix(self.storage_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.storage_path)
        except Exception:
            LOG.exception("保存任務限額配置文件失敗: %s", self.storage_path)

    def get_limits(self, scope_id: str) -> tuple[int, int, bool]:
        key = self._norm(scope_id)
        with self._lock:
            ov = self.overrides.get(key)
            if ov:
                mc = ov.get("max_concurrent", self.default_max_concurrent)
                iv = ov.get("interval_seconds", self.default_interval)
                return mc, iv, True
            return self.default_max_concurrent, self.default_interval, False

    def set_global_limits(self, max_concurrent: int | None = None,
                          interval_seconds: int | None = None) -> tuple[int, int]:
        with self._lock:
            if max_concurrent is not None:
                self.default_max_concurrent = max(0, max_concurrent)
            if interval_seconds is not None:
                self.default_interval = max(0, interval_seconds)
            self._save_unlocked()
            return self.default_max_concurrent, self.default_interval

    def set_scope_limits(self, scope_id: str, max_concurrent: int | None = None,
                         interval_seconds: int | None = None) -> tuple[int, int]:
        key = self._norm(scope_id)
        with self._lock:
            ov = dict(self.overrides.get(key) or {})
            if max_concurrent is not None:
                ov["max_concurrent"] = max(0, max_concurrent)
            if interval_seconds is not None:
                ov["interval_seconds"] = max(0, interval_seconds)
            self.overrides[key] = ov
            self._save_unlocked()
            return (
                ov.get("max_concurrent", self.default_max_concurrent),
                ov.get("interval_seconds", self.default_interval),
            )

    def reset_scope_limits(self, scope_id: str) -> bool:
        key = self._norm(scope_id)
        with self._lock:
            existed = key in self.overrides
            self.overrides.pop(key, None)
            if existed:
                self._save_unlocked()
            return existed

    def sync_active_tasks(self, running_remote_ids: set[str]) -> None:
        """與 Cloudreve 實際進行中的任務列表對齊，清理已結束或被外部取消的佔位。"""
        with self._lock:
            for scope, tids in list(self._active.items()):
                kept = {tid for tid in tids if tid.startswith("__pending__") or tid in running_remote_ids}
                if kept:
                    self._active[scope] = kept
                else:
                    self._active.pop(scope, None)

    def acquire_slot(self, scope_id: str, bypass: bool = False) -> tuple[bool, str, tuple[str, float | None] | None]:
        """校驗並發與冷卻間隔並原子預留槽位。返回 (是否通過, 拒絕文案, 預留憑證)。"""
        key = self._norm(scope_id) or "GLOBAL"
        now = time.monotonic()
        with self._lock:
            ov = self.overrides.get(key) or {}
            max_c = ov.get("max_concurrent", self.default_max_concurrent)
            interval = ov.get("interval_seconds", self.default_interval)
            active = self._active.setdefault(key, set())
            prev_ts = self._last_submit.get(key)

            if not bypass:
                if interval > 0 and prev_ts is not None:
                    elapsed = now - prev_ts
                    if elapsed < interval:
                        remain = max(1, int(interval - elapsed + 0.999))
                        return (
                            False,
                            f"⏳ 提交過於頻繁，請等待 {remain} 秒後再提交下一個任務（當前提交間隔：{interval} 秒）。",
                            None,
                        )
                if max_c > 0 and len(active) >= max_c:
                    return (
                        False,
                        f"🚦 當前已有 {len(active)}/{max_c} 個進行中的離線任務，已達同時任務上限，請等待現有任務完成或取消後再試（發送「任務」查看進度）。",
                        None,
                    )

            self._seq += 1
            placeholder = f"__pending__{self._seq}"
            active.add(placeholder)
            self._last_submit[key] = now
            return True, "", (placeholder, prev_ts)

    def commit_slot(self, scope_id: str, placeholder: str, task_id: str) -> None:
        key = self._norm(scope_id) or "GLOBAL"
        with self._lock:
            active = self._active.setdefault(key, set())
            active.discard(placeholder)
            if task_id:
                active.add(task_id)

    def restore_task(self, scope_id: str, task_id: str) -> None:
        """重啟恢復時將仍在進行中的任務重新登記到對應群的活躍佔位中。"""
        if not task_id:
            return
        key = self._norm(scope_id) or "GLOBAL"
        with self._lock:
            self._active.setdefault(key, set()).add(task_id)

    def rollback_slot(self, scope_id: str, placeholder: str, prev_ts: float | None) -> None:
        key = self._norm(scope_id) or "GLOBAL"
        with self._lock:
            active = self._active.get(key)
            if active is not None:
                active.discard(placeholder)
                if not active:
                    self._active.pop(key, None)
            if prev_ts is None:
                self._last_submit.pop(key, None)
            else:
                self._last_submit[key] = prev_ts

    def release_task(self, task_id: str) -> None:
        if not task_id:
            return
        with self._lock:
            for scope, tids in list(self._active.items()):
                if task_id in tids:
                    tids.discard(task_id)
                    if not tids:
                        self._active.pop(scope, None)

    def get_scope_task_ids(self, scope_id: str) -> set[str]:
        key = self._norm(scope_id)
        if not key:
            return set()
        with self._lock:
            return {tid for tid in (self._active.get(key) or ()) if not tid.startswith("__pending__")}

    def get_scope_status(self, scope_id: str) -> tuple[int, int, int]:
        """返回指定作用域的 (當前進行中任務數, 並發上限, 冷卻剩餘秒數)。"""
        key = self._norm(scope_id)
        now = time.monotonic()
        with self._lock:
            ov = self.overrides.get(key) if key else None
            mc = ov.get("max_concurrent", self.default_max_concurrent) if ov else self.default_max_concurrent
            iv = ov.get("interval_seconds", self.default_interval) if ov else self.default_interval
            active_cnt = len(self._active.get(key) or ()) if key else 0
            last_ts = self._last_submit.get(key) if key else None
            cd = max(0, int(iv - (now - last_ts) + 0.999)) if (iv > 0 and last_ts is not None and (now - last_ts) < iv) else 0
            return active_cnt, mc, cd

    def summary(self, scope_id: str = "") -> str:
        key = self._norm(scope_id)
        now = time.monotonic()
        with self._lock:
            def fmt_c(n: int) -> str:
                return f"{n} 個" if n > 0 else "不限"

            def fmt_i(n: int) -> str:
                return f"{n} 秒" if n > 0 else "無間隔"

            lines = [
                "⚙️ 離線任務限額配置：",
                f"全局默認：同時最多 {fmt_c(self.default_max_concurrent)} ｜ 提交間隔 {fmt_i(self.default_interval)} ｜ 管理員免限：{'是' if self.admin_bypass else '否'}",
            ]
            if key:
                ov = self.overrides.get(key)
                mc = ov.get("max_concurrent", self.default_max_concurrent) if ov else self.default_max_concurrent
                iv = ov.get("interval_seconds", self.default_interval) if ov else self.default_interval
                active_cnt = len(self._active.get(key) or ())
                last_ts = self._last_submit.get(key)
                cd_remain = max(0, int(iv - (now - last_ts) + 0.999)) if (iv > 0 and last_ts is not None and (now - last_ts) < iv) else 0
                tag = "（已單獨配置）" if ov else "（跟隨全局默認）"
                lines.append(
                    f"當前範圍 {tag}：同時最多 {fmt_c(mc)}（進行中 {active_cnt}）｜ 提交間隔 {fmt_i(iv)}"
                    + (f"（冷卻剩餘 {cd_remain} 秒）" if cd_remain > 0 else "")
                )
            lines.append("💡 管理員可用：「設置並發 <數量>」「設置間隔 <秒數>」「限額 <並發> <間隔>」「限額 全局 <並發> <間隔>」「限額 重置」")
            return "\n".join(lines)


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
                 timeout: int = 15,
                 keyboard_config: KeyboardConfig | None = None):
        self.app_id = app_id
        self.app_secret = app_secret
        self.api_base = api_base.rstrip("/")
        self.token_url = token_url
        self.timeout = timeout
        self.keyboard_config: KeyboardConfig = keyboard_config or KeyboardConfig(enabled=False)
        self.session = requests.Session()
        self._token: str = ""
        self._token_expire_at: float = 0.0
        self._token_lock = threading.Lock()
        self._seq_cache = TTLCache(maxsize=4096, ttl=3700.0)
        self._kb_disabled_until: float = 0.0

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

    def _build_markdown_payload(self, content: str) -> dict[str, Any]:
        tpl_id = self.keyboard_config.markdown_template_id
        if tpl_id:
            param_key = self.keyboard_config.markdown_template_param or "content"
            # QQ Markdown 模板參數不允許裸 \n（會觸發 40034009），需轉為 \r
            tpl_val = content.replace("\r\n", "\r").replace("\n", "\r")
            return {
                "custom_template_id": tpl_id,
                "params": [{"key": param_key, "values": [tpl_val]}],
            }
        return {"content": content}

    def _build_keyboard_payload(self, keyboard: dict[str, Any]) -> dict[str, Any]:
        kb_tpl_id = self.keyboard_config.keyboard_template_id
        if kb_tpl_id:
            return {"id": kb_tpl_id}
        return keyboard

    def _is_keyboard_permission_error(self, exc: QQAPIError) -> bool:
        if exc.err_code in (304036, 50056, 50037, 40054005, 11253, 40034029, 305007):
            return True
        low = (exc.api_message or "").lower()
        return any(k in low for k in ("permission", "not allow", "markdown", "keyboard", "權限", "权限"))

    def _send_with_fallback(self, endpoint: str, content: str,
                            msg_id: str | None = None,
                            event_id: str | None = None,
                            keyboard: dict[str, Any] | None = None) -> dict[str, Any]:
        use_kb = (
            keyboard is not None
            and self.keyboard_config.enabled
            and time.monotonic() >= self._kb_disabled_until
        )
        if use_kb and keyboard is not None:
            md_payload: dict[str, Any] = {
                "msg_type": 2,
                "markdown": self._build_markdown_payload(content),
                "keyboard": self._build_keyboard_payload(keyboard),
            }
            if msg_id:
                md_payload["msg_id"] = msg_id
                md_payload["msg_seq"] = self._seq_cache.next_seq(msg_id)
            elif event_id:
                md_payload["event_id"] = event_id
            try:
                return self._post_openapi(endpoint, md_payload)
            except QQAPIError as exc:
                if exc.err_code in (304003, 1100101):
                    sanitized = self.sanitize_links_for_qq(content)
                    if sanitized != content:
                        LOG.warning("Markdown 按鈕消息觸發 URL 限制 (err_code=%d)，降級鏈接格式重試", exc.err_code)
                        md_payload["markdown"] = self._build_markdown_payload(sanitized)
                        if msg_id:
                            md_payload["msg_seq"] = self._seq_cache.next_seq(msg_id)
                        try:
                            return self._post_openapi(endpoint, md_payload)
                        except QQAPIError as exc2:
                            exc = exc2
                if self._is_keyboard_permission_error(exc) and self.keyboard_config.fallback_cooldown_seconds > 0:
                    self._kb_disabled_until = time.monotonic() + self.keyboard_config.fallback_cooldown_seconds
                    LOG.warning(
                        "QQ 平台拒絕了 Markdown/按鈕消息 (err_code=%d, msg=%s)，自動降級為純文本發送"
                        "（將在 %ds 內暫停發送按鈕；如需開啟請在 QQ 開放平台申請 Markdown/按鈕權限或配置模板 ID）",
                        exc.err_code, exc.api_message, self.keyboard_config.fallback_cooldown_seconds,
                    )
                else:
                    LOG.warning(
                        "發送 Markdown/按鈕消息失敗 (err_code=%d, msg=%s)，自動降級為純文本重試",
                        exc.err_code, exc.api_message,
                    )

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
                    msg_id: str | None = None, event_id: str | None = None,
                    keyboard: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._send_with_fallback(
            f"/v2/groups/{group_openid}/messages", content,
            msg_id=msg_id, event_id=event_id, keyboard=keyboard,
        )

    def reply_c2c(self, user_openid: str, content: str,
                  msg_id: str | None = None, event_id: str | None = None,
                  keyboard: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._send_with_fallback(
            f"/v2/users/{user_openid}/messages", content,
            msg_id=msg_id, event_id=event_id, keyboard=keyboard,
        )

    def reply_channel(self, channel_id: str, content: str,
                      msg_id: str | None = None,
                      keyboard: dict[str, Any] | None = None) -> dict[str, Any]:
        if keyboard is not None and self.keyboard_config.enabled and time.monotonic() >= self._kb_disabled_until:
            md_payload: dict[str, Any] = {
                "markdown": self._build_markdown_payload(content),
                "keyboard": self._build_keyboard_payload(keyboard),
            }
            if msg_id:
                md_payload["msg_id"] = msg_id
            try:
                return self._post_openapi(f"/channels/{channel_id}/messages", md_payload)
            except QQAPIError as exc:
                LOG.warning("頻道 Markdown/按鈕消息發送失敗 (err_code=%d)，降級純文本重試", exc.err_code)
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

    def ack_interaction(self, interaction_id: str, code: int = 0) -> dict[str, Any]:
        """響應 INTERACTION_CREATE 互動按鈕回調，消除客戶端按鈕 loading 狀態（需在 3 秒內調用）。"""
        return self._request_openapi("PUT", f"/interactions/{interaction_id}", {"code": code})

    def recall_group_message(self, group_openid: str, message_id: str) -> bool:
        """撤回群聊中機器人自己發送的舊消息（QQ 限制約 2 分鐘內），失敗時靜默忽略。"""
        if not group_openid or not message_id:
            return False
        try:
            self._request_openapi("DELETE", f"/v2/groups/{group_openid}/messages/{message_id}")
            return True
        except Exception as exc:
            LOG.debug("撤回群舊消息失敗 (group=%s msg=%s): %s", group_openid, message_id, exc)
            return False

    def recall_c2c_message(self, user_openid: str, message_id: str) -> bool:
        """撤回單聊中機器人自己發送的舊消息（QQ 限制約 2 分鐘內），失敗時靜默忽略。"""
        if not user_openid or not message_id:
            return False
        try:
            self._request_openapi("DELETE", f"/v2/users/{user_openid}/messages/{message_id}")
            return True
        except Exception as exc:
            LOG.debug("撤回單聊舊消息失敗 (user=%s msg=%s): %s", user_openid, message_id, exc)
            return False


# ---------------------------------------------------------------------------
# 番劇搜索指令解析與回覆生成
# ---------------------------------------------------------------------------
@dataclass
class SearchSession:
    label: str
    bangumis: list[Bangumi] = field(default_factory=list)
    torrents: list[Torrent] = field(default_factory=list)
    page: int = 1
    base_keyword: str = ""
    bangumi_id: int | None = None
    subgroup_id: int | None = None
    base_label: str = ""
    raw_torrents: list[Torrent] = field(default_factory=list)
    scope_id: str = ""
    cached_records: list[DownloadRecord] = field(default_factory=list)


HELP_SEARCH_TEXT = (
    "🔍 【番劇搜索指令詳解】\n"
    "1. 關鍵字搜索（直接發番名或加「搜」）：\n"
    "   • @機器人 葬送的芙莉蓮\n"
    "   • @機器人 搜 葬送的芙莉蓮 +1080 -合集\n"
    "   （+詞 表示必須包含，-詞 表示排除）\n"
    "2. 按集數與簡繁字幕篩選（單集優先、合集其次）：\n"
    "   • @機器人 葬送的芙莉蓮 第5集 簡體  或  ep05 繁體\n"
    "   • 搜索後直接發「簡體」「繁體」「chs」「cht」或「全部字幕」即時切換\n"
    "   • 搜索後直接發「第5集」或「ep5」快速切換集數\n"
    "3. 翻頁瀏覽（結果緩存 30 分鐘）：\n"
    "   • @機器人 下一頁 / 上一頁 / p2\n"
    "4. 查看單條完整詳情與磁力：\n"
    "   • @機器人 #1  或  @機器人 磁力 1 2\n"
    "5. 按番劇 ID 與字幕組精準抓取：\n"
    "   • @機器人 字幕組 3821（列出字幕組 ID）\n"
    "   • @機器人 番劇 3821 233 第5集 簡體 +1080"
)

HELP_DOWNLOAD_TEXT = (
    "⬇️ 【網盤離線下載指令詳解】\n"
    "1. 提交離線下載（完成後自動建立分享鏈接回傳，並記錄到本群已下載）：\n"
    "   • @機器人 下載 #1（若本群已下載過會直接返回已有分享鏈接）\n"
    "   • @機器人 強制下載 #1（強制重新下載）\n"
    "   • @機器人 下載 magnet:?xt=urn:btih:...\n"
    "2. 查看／搜索本群已下載番劇與分享鏈接：\n"
    "   • @機器人 已下載  或  @機器人 已下載 芙莉蓮 [第5集] [簡體]\n"
    "3. 查詢剩餘任務與實時進度：\n"
    "   • @機器人 進度  或  @機器人 任務（顯示剩餘任務總覽、進度條、速度與預計耗時）\n"
    "   • @機器人 進度 <任務ID>（查看單個任務的詳細狀態與文件進度）\n"
    "4. 手動生成分享鏈接（適合超時或歷史已完成任務）：\n"
    "   • @機器人 分享 <任務ID>\n"
    "5. 取消進行中的任務：\n"
    "   • @機器人 取消 <任務ID>\n"
    "6. 查看當前群並發上限與冷卻時間：\n"
    "   • @機器人 限額"
)

HELP_ADMIN_TEXT = (
    "🛡️ 【管理員專屬指令詳解】\n"
    "1. 群／用戶白名單管理：\n"
    "   • @機器人 開啟白名單 [群ID] — 開啟本群（或指定群）白名單\n"
    "   • @機器人 關閉白名單 [群ID] — 關閉本群（或指定群）白名單\n"
    "   • @機器人 加白 <用戶ID或@某人> — 單獨授權用戶（亦支持 加白 群 <群ID>）\n"
    "   • @機器人 刪白 <用戶ID或@某人> — 移除用戶授權（亦支持 刪白 群 <群ID>）\n"
    "   • @機器人 白名單 — 查看當前白名單與管理員列表\n"
    "2. 群任務並發與提交冷卻配置（0 表示不限）：\n"
    "   • @機器人 設置並發 [全局] <數量> — 控制同時最多任務數\n"
    "   • @機器人 設置間隔 [全局] <秒數> — 控制兩次提交最小冷卻秒數\n"
    "   • @機器人 限額 [全局] <並發> <間隔> — 一次同時設置（例：限額 2 60）\n"
    "   • @機器人 限額 重置 — 清除本群自定義配置，恢復全局默認"
)


class AnimeBotHandler:
    def __init__(self, spider: MikanSpider, page_size: int = 5,
                 cloudreve: CloudreveClient | None = None,
                 whitelist: WhitelistManager | None = None,
                 quota: TaskQuotaManager | None = None,
                 notifier: UpdateNotifier | None = None,
                 history: DownloadHistoryStore | None = None,
                 keyboard_config: KeyboardConfig | None = None,
                 pending_tasks: PendingTaskStore | None = None):
        self.spider = spider
        self.page_size = page_size
        self.cloudreve = cloudreve
        self.whitelist = whitelist
        self.quota = quota
        self.notifier = notifier
        self.history = history
        self.keyboard_config = keyboard_config or KeyboardConfig()
        self.pending_tasks = pending_tasks
        self.sessions = TTLCache(maxsize=1024, ttl=1800.0)
        self._task_titles = TTLCache(maxsize=512, ttl=86400.0)
        self._stop_event = threading.Event()
        self._watch_lock = threading.Lock()
        self._watching_tasks: set[str] = set()

    def _get_session(self, session_key: str, ctx: CommandContext) -> SearchSession | None:
        """優先讀取用戶自己的搜索會話；群聊中點擊他人搜索的翻頁/下載按鈕時回退到本群最新會話。"""
        sess: SearchSession | None = self.sessions.get(session_key)
        if sess is None and ctx.group_id:
            sess = self.sessions.get(f"group_latest:{ctx.group_id.strip().upper()}")
        return sess

    def _save_session(self, session_key: str, sess: SearchSession, ctx: CommandContext) -> None:
        self.sessions.set(session_key, sess)
        if ctx.group_id:
            self.sessions.set(f"group_latest:{ctx.group_id.strip().upper()}", sess)

    def _make_cmd_button(self, btn_id: str, label: str, data: str, *,
                         style: int = 0, visited_label: str | None = None) -> dict[str, Any]:
        is_callback = self.keyboard_config.interaction_mode == "callback"
        action: dict[str, Any] = {
            "type": 1 if is_callback else 2,
            "permission": {"type": 2},
            "data": data,
            "unsupport_tips": f"當前 QQ 版本暫不支持按鈕，請直接回覆「{data}」",
        }
        if not is_callback:
            action["enter"] = self.keyboard_config.auto_enter
        return {
            "id": btn_id,
            "render_data": {
                "label": label,
                "visited_label": visited_label or label,
                "style": style,
            },
            "action": action,
        }

    def _build_page_keyboard(self, sess: SearchSession, page: int, total_pages: int,
                             start: int, end: int) -> dict[str, Any] | None:
        """構建搜索結果頁的 QQ 內嵌按鈕（翻頁 + 簡繁切換 + 快捷下載，嚴格控制在 5 行×5 列以內）。"""
        rows: list[dict[str, Any]] = []
        if total_pages > 1:
            nav_btns: list[dict[str, Any]] = []
            if page > 1:
                nav_btns.append(self._make_cmd_button(
                    f"prev_{page - 1}", f"⬅️ 上一頁 ({page - 1}/{total_pages})", f"p{page - 1}",
                    style=1 if page == total_pages else 0,
                ))
            if page == total_pages and total_pages > 2:
                nav_btns.append(self._make_cmd_button("first_1", "⏮️ 回首頁", "p1", style=0))
            if page < total_pages:
                nav_btns.append(self._make_cmd_button(
                    f"next_{page + 1}", f"下一頁 ({page + 1}/{total_pages}) ➡️", f"p{page + 1}",
                    style=1,
                ))
            if nav_btns:
                rows.append({"buttons": nav_btns})

        if sess.raw_torrents:
            rows.append({
                "buttons": [
                    self._make_cmd_button("sub_chs", "簡體", "簡體", style=0),
                    self._make_cmd_button("sub_cht", "繁體", "繁體", style=0),
                    self._make_cmd_button("sub_all", "全部字幕", "全部字幕", style=0),
                ]
            })

        if self.cloudreve is not None and end > start:
            dl_btns = [
                self._make_cmd_button(f"dl_{idx}", f"⬇️ #{idx}", f"下載 #{idx}", style=0)
                for idx in range(start + 1, min(end + 1, start + 6))
            ]
            if dl_btns:
                rows.append({"buttons": dl_btns})

        if not rows:
            return None
        return {"content": {"rows": rows[:5]}}

    def _build_tasks_keyboard(self, has_active: bool) -> dict[str, Any] | None:
        if not has_active:
            return None
        return {
            "content": {
                "rows": [
                    {
                        "buttons": [
                            self._make_cmd_button("refresh_tasks", "🔄 刷新進度", "進度", style=1),
                        ]
                    }
                ]
            }
        }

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

    _EP_TOKEN_RE = re.compile(
        r"^(?:第\s*0*(\d{1,4})\s*[集话話回期]|0*(\d{1,4})\s*[集话話]|ep?\.?\s*0*(\d{1,4}))$",
        re.IGNORECASE,
    )
    _EP_SUFFIX_RE = re.compile(r"^(.*?)\s*第\s*0*(\d{1,4})\s*[集话話回期]$")

    @classmethod
    def extract_episode_from_tokens(cls, tokens: list[str]) -> tuple[list[str], int | None]:
        """從詞條列表中提取集數標記（如 第5集、ep05、e5、5集、番名第5集）。"""
        remaining: list[str] = []
        episode: int | None = None
        for tok in tokens:
            if episode is None:
                m = cls._EP_TOKEN_RE.fullmatch(tok)
                if m:
                    num = next(g for g in m.groups() if g is not None)
                    episode = int(num)
                    continue
                ms = cls._EP_SUFFIX_RE.fullmatch(tok)
                if ms and ms.group(1).strip():
                    remaining.append(ms.group(1).strip())
                    episode = int(ms.group(2))
                    continue
            remaining.append(tok)
        return remaining, episode

    @classmethod
    def extract_subtitle_from_tokens(cls, tokens: list[str]) -> tuple[list[str], str | None]:
        """從詞條列表中提取簡體／繁體字幕篩選標記（如 簡體、繁體、簡中、繁中、chs、cht）。"""
        remaining: list[str] = []
        sub: str | None = None
        for tok in tokens:
            if sub is None:
                norm = normalize_subtitle(tok)
                if norm is not None:
                    sub = norm
                    continue
            remaining.append(tok)
        return remaining, sub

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

    def format_page_reply(self, sess: SearchSession, page: int) -> BotReply:
        total = len(sess.torrents)
        if total == 0:
            lines = [f"未找到與「{sess.label}」匹配的資源。"]
            if sess.cached_records:
                lines.append("\n📦 本群已下載（可直接打開分享）：")
                for i, rec in enumerate(sess.cached_records[:5], 1):
                    lines.append(f"  {i}. {rec.display_name}")
                    lines.append(f"     分享：{rec.share_url}")
            if sess.bangumis:
                lines.append("\n匹配到的番劇條目：")
                for b in sess.bangumis[:5]:
                    lines.append(f"  [{b.id}] {b.title}")
                lines.append("可發送「番劇 <ID>」嘗試按番劇 RSS 獲取。")
            kb = self._build_page_keyboard(sess, 1, 1, 0, 0) if sess.raw_torrents else None
            rkey = f"search:{sess.scope_id}" if sess.scope_id else ""
            return BotReply("\n".join(lines), keyboard=kb, replace_key=rkey)

        total_pages = (total + self.page_size - 1) // self.page_size
        page = max(1, min(page, total_pages))
        sess.page = page

        start = (page - 1) * self.page_size
        end = min(start + self.page_size, total)

        lines: list[str] = [f"🔍 {sess.label}（共 {total} 條，第 {page}/{total_pages} 頁）"]
        if page == 1 and sess.cached_records:
            lines.append("📦 本群已下載（可直接打開分享）：")
            for i, rec in enumerate(sess.cached_records[:3], 1):
                meta_s = f" ({rec.size})" if rec.size else ""
                lines.append(f"  ★ {rec.display_name}{meta_s}")
                lines.append(f"     分享：{rec.share_url}")
        if page == 1 and sess.bangumis:
            bgm_str = " | ".join(f"[{b.id}]{b.title}" for b in sess.bangumis[:4])
            lines.append(f"📺 番劇ID：{bgm_str}")

        for idx in range(start, end):
            t = sess.torrents[idx]
            meta = " · ".join(x for x in (t.size, t.pub_date) if x)
            lines.append(f"\n[{idx + 1}] {t.title}")
            if meta:
                lines.append(f"    {meta}")
            existing = (
                self.history.find_by_hash(sess.scope_id, t.info_hash)
                if (self.history and sess.scope_id and t.info_hash) else None
            )
            if existing:
                lines.append(f"    ✅ 本群已有分享：{existing.share_url}")
            else:
                lines.append(f"    {self.short_magnet(t)}")

        if total_pages > 1:
            lines.append("\n💡 點擊下方按鈕或回覆「下一頁」/「p頁碼」翻頁，回覆「#序號」看詳情，回覆「下載 #序號」離線下載。")
        elif self.cloudreve:
            lines.append("\n💡 回覆「下載 #序號」可推送到 Cloudreve 離線下載並自動回傳分享鏈接。")
        kb = self._build_page_keyboard(sess, page, total_pages, start, end)
        rkey = f"search:{sess.scope_id}" if sess.scope_id else ""
        return BotReply("\n".join(lines), keyboard=kb, replace_key=rkey)

    def format_page(self, sess: SearchSession, page: int) -> str:
        return self.format_page_reply(sess, page).text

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

    def _complete_and_notify_task(self, task: dict[str, Any], task_id: str, display_title: str,
                                  reply_fn: Callable[[str], Any] | None,
                                  *,
                                  scope_id: str = "",
                                  info_hash: str = "",
                                  search_keyword: str = "",
                                  user_id: str = "",
                                  recovered: bool = False) -> None:
        assert self.cloudreve is not None
        if self.quota:
            self.quota.release_task(task_id)
        if self.pending_tasks:
            self.pending_tasks.remove(task_id)
        try:
            target_uri, target_name = self.cloudreve.resolve_task_target_uri(task)
            share_url = self.cloudreve.create_share_link(target_uri)
            dl = ((task.get("summary") or {}).get("props") or {}).get("download") or {}
            total_size = format_size(dl.get("total", 0)) if dl.get("total") else ""
            if self.history and scope_id:
                dl_hash = info_hash or str(dl.get("hash") or "").strip().lower()
                self.history.record(DownloadRecord(
                    scope_id=scope_id,
                    share_url=share_url,
                    title=display_title,
                    target_name=target_name or display_title,
                    target_uri=target_uri,
                    info_hash=dl_hash,
                    task_id=task_id,
                    size=total_size,
                    keyword=search_keyword,
                    downloaded_by=user_id,
                ))
            header = "🎉 離線下載已完成（重啟後自動恢復檢測）！" if recovered else "🎉 離線下載完成！"
            lines = [
                header,
                f"名稱：{target_name or display_title}",
            ]
            if total_size:
                lines.append(f"大小：{total_size}")
            lines.append(f"位置：{target_uri}")
            lines.append(f"分享鏈接：{share_url}")
            if reply_fn:
                reply_fn("\n".join(lines))
        except Exception as exc:
            LOG.exception("任務 [%s] 完成後建立分享鏈接失敗", task_id)
            if reply_fn:
                reply_fn(
                    f"✅ 離線下載完成（任務 ID: {task_id}），但自動創建分享鏈接失敗：{exc}\n"
                    f"可稍後發送「分享 {task_id}」重試。"
                )

    def _fail_and_notify_task(self, task: dict[str, Any], task_id: str, display_title: str,
                              reply_fn: Callable[[str], Any] | None,
                              *, recovered: bool = False) -> None:
        if self.quota:
            self.quota.release_task(task_id)
        if self.pending_tasks:
            self.pending_tasks.remove(task_id)
        status = str(task.get("status", "")).lower()
        err_msg = str(task.get("error") or "未知錯誤")
        prefix = "❌ 離線下載失敗（重啟後恢復檢測，狀態：" if recovered else "❌ 離線下載失敗（狀態："
        if reply_fn:
            reply_fn(
                f"{prefix}{status}）\n"
                f"任務 ID：{task_id}\n"
                f"名稱：{display_title}\n"
                f"原因：{err_msg}"
            )

    def _start_download_watcher(self, task_id: str, display_title: str,
                                reply_fn: Callable[[str], Any] | None,
                                *,
                                scope_id: str = "",
                                info_hash: str = "",
                                search_keyword: str = "",
                                user_id: str = "") -> None:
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
                        # 機器人正在停機/重啟：保留 pending_tasks 記錄，留待重啟後自動恢復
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
                        self._complete_and_notify_task(
                            task, task_id, display_title, reply_fn,
                            scope_id=scope_id, info_hash=info_hash,
                            search_keyword=search_keyword, user_id=user_id,
                            recovered=False,
                        )
                        return

                    if status in ("error", "canceled"):
                        self._fail_and_notify_task(
                            task, task_id, display_title, reply_fn, recovered=False,
                        )
                        return

                if not self._stop_event.is_set():
                    if self.pending_tasks:
                        self.pending_tasks.remove(task_id)
                    reply_fn(
                        f"⏳ 離線任務 [{task_id}] 仍在下載中（已超過自動跟蹤時長）。\n"
                        f"稍後可發送「進度 {task_id}」查看狀態，完成後發送「分享 {task_id}」獲取分享鏈接。"
                    )
            except Exception:
                LOG.exception("離線下載任務跟蹤線程異常: task_id=%s", task_id)
            finally:
                with self._watch_lock:
                    self._watching_tasks.discard(task_id)

        t = threading.Thread(target=_watch, name=f"cr-watch-{task_id}", daemon=True)
        t.start()

    def recover_pending_tasks(self, reply_fn_factory: Callable[[PendingTask], Callable[[str], Any]]) -> dict[str, int]:
        """重啟後恢復重啟前仍在進行的離線下載任務（重新掛載進度跟蹤、恢復群並發配額，並對停機期間已結束的任務補發通知）。"""
        stats = {"resumed": 0, "completed": 0, "failed": 0, "cleaned": 0}
        if not self.cloudreve or not self.pending_tasks:
            return stats
        pending = self.pending_tasks.list_all()
        if not pending:
            return stats

        try:
            active_list = self.cloudreve.list_tasks(category="downloading", page_size=50)
            done_list = self.cloudreve.list_tasks(category="downloaded", page_size=50)
        except Exception as exc:
            LOG.warning("重啟恢復任務時查詢 Cloudreve 失敗（保留待恢復列表）: %s", exc)
            return stats

        active_map = {str(t.get("id", "")): t for t in active_list if t.get("id")}
        done_map = {str(t.get("id", "")): t for t in done_list if t.get("id")}

        for pt in pending:
            rfn = reply_fn_factory(pt)
            if pt.task_id in active_map:
                if pt.title and not pt.title.lower().startswith(("magnet:", "http://", "https://")):
                    self._task_titles.set(pt.task_id, pt.title)
                if self.quota and pt.scope_id:
                    self.quota.restore_task(pt.scope_id, pt.task_id)
                self._start_download_watcher(
                    pt.task_id, pt.title or pt.task_id, rfn,
                    scope_id=pt.scope_id, info_hash=pt.info_hash,
                    search_keyword=pt.search_keyword, user_id=pt.user_id,
                )
                stats["resumed"] += 1
                LOG.info("已恢復重啟前進行中的離線任務: task_id=%s scope=%s title=%s", pt.task_id, pt.scope_id, pt.title)
            elif pt.task_id in done_map:
                task = done_map[pt.task_id]
                status = str(task.get("status", "")).lower()
                if status == "completed":
                    self._complete_and_notify_task(
                        task, pt.task_id, pt.title or pt.task_id, rfn,
                        scope_id=pt.scope_id, info_hash=pt.info_hash,
                        search_keyword=pt.search_keyword, user_id=pt.user_id,
                        recovered=True,
                    )
                    stats["completed"] += 1
                else:
                    self._fail_and_notify_task(task, pt.task_id, pt.title or pt.task_id, rfn, recovered=True)
                    stats["failed"] += 1
            else:
                self.pending_tasks.remove(pt.task_id)
                stats["cleaned"] += 1

        LOG.info(
            "重啟任務恢復完成: resumed=%d completed=%d failed=%d cleaned=%d",
            stats["resumed"], stats["completed"], stats["failed"], stats["cleaned"],
        )
        return stats

    @staticmethod
    def _format_duration(seconds: float) -> str:
        secs = max(0, int(round(seconds)))
        if secs < 60:
            return f"{secs}秒"
        mins, rem_s = divmod(secs, 60)
        if mins < 60:
            return f"{mins}分{rem_s:02d}秒" if rem_s else f"{mins}分鐘"
        hours, rem_m = divmod(mins, 60)
        return f"{hours}小時{rem_m:02d}分" if rem_m else f"{hours}小時"

    @staticmethod
    def _render_progress_bar(pct: float, width: int = 10) -> str:
        clamped = max(0.0, min(100.0, pct))
        filled = int(round(clamped * width / 100.0))
        filled = max(0, min(width, filled))
        return "█" * filled + "░" * (width - filled)

    @staticmethod
    def _classify_task_state(task: dict[str, Any]) -> tuple[str, str, str]:
        """將 Cloudreve 任務狀態與階段轉為 (圖標, 中文狀態名, 分組類型)。"""
        status = str(task.get("status", "")).lower()
        summary = task.get("summary") or {}
        phase = str(summary.get("phase") or "").lower()
        dl = (summary.get("props") or {}).get("download") or {}
        total = int(dl.get("total") or 0)
        done = int(dl.get("downloaded") or 0)

        if status == "completed":
            return "✅", "已完成", "completed"
        if status == "error":
            return "❌", "下載失敗", "error"
        if status == "canceled":
            return "🚫", "已取消", "canceled"
        if status == "queued":
            return "🕒", "排隊等待中", "queued"
        if status == "suspending":
            return "⏸️", "暫停／等待重試", "suspending"
        if status == "processing":
            if phase in ("transfer", "upload", "seeding", "await_seeding"):
                return "☁️", "轉存網盤中", "transferring"
            if total <= 0 and done <= 0:
                return "🔎", "解析種子元數據", "queued"
            if total > 0 and done >= total:
                return "☁️", "下載完成·轉存中", "transferring"
            return "⬇️", "下載中", "downloading"
        return "⏳", status or "處理中", "queued"

    def _resolve_task_display_name(self, task: dict[str, Any], max_len: int = 58) -> str:
        tid = str(task.get("id", ""))
        summary = task.get("summary") or {}
        props = summary.get("props") or {}
        dl = props.get("download") or {}
        raw_name = str(dl.get("name") or "").strip()
        if not raw_name and tid:
            cached_title = self._task_titles.get(tid)
            if cached_title:
                raw_name = str(cached_title).strip()
        if not raw_name:
            raw_name = str(props.get("src_str") or props.get("src") or "未命名任務").strip()
        if max_len > 0 and len(raw_name) > max_len:
            return raw_name[: max_len - 3] + "..."
        return raw_name

    @staticmethod
    def _extract_file_counts(dl: dict[str, Any]) -> tuple[int, int]:
        files = dl.get("files") or []
        selected = [f for f in files if isinstance(f, dict) and f.get("selected", True)]
        if not selected:
            return 0, 0
        finished = sum(1 for f in selected if float(f.get("progress") or 0) >= 0.999)
        return finished, len(selected)

    def _fetch_transfer_progress_hint(self, task_id: str) -> str:
        """對處於轉存階段的任務嘗試查詢 Cloudreve 實時轉存進度（失敗靜默降級）。"""
        if not self.cloudreve or not task_id or not hasattr(self.cloudreve, "get_task_progress"):
            return ""
        try:
            prog = self.cloudreve.get_task_progress(task_id)
        except Exception:
            return ""
        if not isinstance(prog, dict) or not prog:
            return ""
        # Cloudreve v4 /workflow/progress/{id} 可能返回 {"upload": {"current": ..., "total": ...}, ...}
        for key in ("upload", "transfer", "upload_count", "imported"):
            item = prog.get(key)
            if isinstance(item, dict):
                cur = int(item.get("current") or 0)
                tot = int(item.get("total") or 0)
                if tot > 0:
                    pct = min(100.0, cur * 100.0 / tot)
                    if key in ("upload_count", "imported"):
                        return f"（已轉存 {cur}/{tot} 個文件）"
                    return f"（轉存 {pct:.1f}%）"
        return ""

    def _format_active_task_card(self, idx: int, task: dict[str, Any],
                                 is_current_group: bool = False) -> str:
        tid = str(task.get("id", ""))
        icon, label, bucket = self._classify_task_state(task)
        name = self._resolve_task_display_name(task, max_len=56)
        summary = task.get("summary") or {}
        dl = (summary.get("props") or {}).get("download") or {}
        total = int(dl.get("total") or 0)
        done = int(dl.get("downloaded") or 0)
        speed = int(dl.get("download_speed") or 0)
        done_files, total_files = self._extract_file_counts(dl)

        group_tag = " [本群]" if is_current_group else ""
        lines = [
            f"[{idx}] {icon} {label}{group_tag} ｜ ID: {tid}",
            f"    {name}",
        ]

        if bucket == "transferring":
            extra_hint = self._fetch_transfer_progress_hint(tid)
            size_part = f" · {format_size(total)}" if total > 0 else ""
            file_part = f" · 共 {total_files} 個文件" if total_files > 1 else ""
            lines.append(f"    [{self._render_progress_bar(100.0)}] 100.0%{size_part}{file_part}")
            lines.append(f"    ☁️ 正在寫入網盤{extra_hint}")
        elif total > 0:
            pct = min(100.0, done * 100.0 / total)
            remain = max(0, total - done)
            bar = self._render_progress_bar(pct)
            lines.append(
                f"    [{bar}] {pct:.1f}% · {format_size(done)} / {format_size(total)}（剩餘 {format_size(remain)}）"
            )
            stat_parts: list[str] = []
            if speed > 0:
                stat_parts.append(f"⚡ {format_size(speed)}/s")
                if remain > 0:
                    stat_parts.append(f"預計剩餘 {self._format_duration(remain / speed)}")
            elif bucket == "suspending":
                stat_parts.append("⏸️ 已暫停／等待重試")
            else:
                stat_parts.append("⏳ 速度 0 B/s（等待連接節點）")
            if total_files > 1:
                stat_parts.append(f"文件 {done_files}/{total_files}")
            lines.append("    " + " · ".join(stat_parts))
        else:
            if bucket == "suspending":
                lines.append("    ⏸️ 任務暫停或等待重試中...")
            elif bucket == "queued":
                lines.append("    ⏳ 等待下載器調度／解析磁力元數據...")
            else:
                lines.append("    ⏳ 任務初始化中...")

        if task.get("error"):
            lines.append(f"    ⚠️ {str(task['error'])[:60]}")
        return "\n".join(lines)

    def _format_finished_task_line(self, task: dict[str, Any]) -> str:
        tid = str(task.get("id", ""))
        icon, label, bucket = self._classify_task_state(task)
        name = self._resolve_task_display_name(task, max_len=46)
        dl = ((task.get("summary") or {}).get("props") or {}).get("download") or {}
        total = int(dl.get("total") or 0)
        suffix_parts: list[str] = []
        if total > 0:
            suffix_parts.append(format_size(total))
        if bucket == "error":
            err = str(task.get("error") or "失敗")[:40]
            suffix_parts.append(err)
        elif bucket == "canceled":
            suffix_parts.append("已取消")
        elif not suffix_parts:
            suffix_parts.append(label)
        return f"  {icon} [{tid}] {name} · {' · '.join(suffix_parts)}"

    def _format_task_line(self, task: dict[str, Any]) -> str:
        _, _, bucket = self._classify_task_state(task)
        if bucket in ("completed", "error", "canceled"):
            return self._format_finished_task_line(task)
        return self._format_active_task_card(1, task)

    @staticmethod
    def _quota_scope(ctx: CommandContext) -> str:
        if ctx.group_id:
            return ctx.group_id
        if ctx.channel_id:
            return f"CHANNEL:{ctx.channel_id}"
        if ctx.user_id:
            return f"C2C:{ctx.user_id}"
        return "GLOBAL"

    def _handle_quota_command(self, text: str, ctx: CommandContext) -> str | None:
        """處理群任務並發與冷卻間隔的查詢及管理員配置指令；非限額指令返回 None。"""
        if not self.quota:
            return None

        scope = self._quota_scope(ctx)
        if re.fullmatch(r"/?(?:限額|限额|任務限制|任务限制|配額|配额|quota)(?:\s*(?:查看|狀態|状态|status))?", text, re.IGNORECASE):
            return self.quota.summary(scope)

        m_set_both = re.fullmatch(
            r"/?(?:限額|限额|任務限制|任务限制|配額|配额|quota)\s+(?:(全局|global)\s+)?(\d+)\s+(\d+)",
            text, re.IGNORECASE,
        )
        m_set_conc = re.fullmatch(
            r"/?(?:(?:設置|设置)?(?:並發|并发)|(?:限額|限额|quota)\s+(?:並發|并发|max))\s+(?:(全局|global)\s+)?(\d+)",
            text, re.IGNORECASE,
        )
        m_set_int = re.fullmatch(
            r"/?(?:(?:設置|设置)?(?:間隔|间隔|冷卻|冷却)|(?:限額|限额|quota)\s+(?:間隔|间隔|冷卻|冷却|interval))\s+(?:(全局|global)\s+)?(\d+)",
            text, re.IGNORECASE,
        )
        m_reset = re.fullmatch(
            r"/?(?:限額|限额|任務限制|任务限制|配額|配额|quota)\s+(?:重置|恢復默認|恢复默认|reset)",
            text, re.IGNORECASE,
        )

        if not any((m_set_both, m_set_conc, m_set_int, m_reset)):
            return None

        if self.whitelist and not self.whitelist.is_admin(ctx.user_id):
            return "⛔ 僅管理員可修改任務並發與提交間隔配置。"

        def fmt_c(n: int) -> str:
            return f"{n} 個" if n > 0 else "不限"

        def fmt_i(n: int) -> str:
            return f"{n} 秒" if n > 0 else "無間隔"

        if m_reset:
            removed = self.quota.reset_scope_limits(scope)
            mc, iv, _ = self.quota.get_limits(scope)
            if removed:
                return f"✅ 已重置本群自定義限額，恢復跟隨全局默認（同時最多 {fmt_c(mc)}，提交間隔 {fmt_i(iv)}）。"
            return f"本群當前本就跟隨全局默認（同時最多 {fmt_c(mc)}，提交間隔 {fmt_i(iv)}）。"

        if m_set_both:
            is_global = bool(m_set_both.group(1))
            mc_val = int(m_set_both.group(2))
            iv_val = int(m_set_both.group(3))
            if is_global:
                mc, iv = self.quota.set_global_limits(mc_val, iv_val)
                return f"✅ 已更新全局默認限額：每個群同時最多 {fmt_c(mc)}，兩次提交間隔 {fmt_i(iv)}。"
            mc, iv = self.quota.set_scope_limits(scope, mc_val, iv_val)
            return f"✅ 已更新本群限額：同時最多 {fmt_c(mc)}，兩次提交間隔 {fmt_i(iv)}。"

        if m_set_conc:
            is_global = bool(m_set_conc.group(1))
            mc_val = int(m_set_conc.group(2))
            if is_global:
                mc, iv = self.quota.set_global_limits(max_concurrent=mc_val)
                return f"✅ 已更新全局並發上限：每個群同時最多 {fmt_c(mc)}（當前提交間隔 {fmt_i(iv)}）。"
            mc, iv = self.quota.set_scope_limits(scope, max_concurrent=mc_val)
            return f"✅ 已更新本群並發上限：同時最多 {fmt_c(mc)}（當前提交間隔 {fmt_i(iv)}）。"

        if m_set_int:
            is_global = bool(m_set_int.group(1))
            iv_val = int(m_set_int.group(2))
            if is_global:
                mc, iv = self.quota.set_global_limits(interval_seconds=iv_val)
                return f"✅ 已更新全局提交間隔：{fmt_i(iv)}（當前並發上限 {fmt_c(mc)}）。"
            mc, iv = self.quota.set_scope_limits(scope, interval_seconds=iv_val)
            return f"✅ 已更新本群提交間隔：{fmt_i(iv)}（當前並發上限 {fmt_c(mc)}）。"

        return None

    def _handle_download_command(self, session_key: str, arg: str,
                                 reply_fn: Callable[[str], Any] | None,
                                 ctx: CommandContext,
                                 force: bool = False) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤，請先在 config.json 填寫 cloudreve 節點（base_url / email / password）。"

        target_arg = arg.strip()
        magnet_or_url = ""
        title = ""
        info_hash = ""
        search_keyword = ""

        # 支援「下載 #1」或「下載 1」從上次搜索結果提取
        m_num = re.fullmatch(r"#?(\d+)", target_arg)
        if m_num:
            idx = int(m_num.group(1))
            sess: SearchSession | None = self._get_session(session_key, ctx)
            if not sess or not sess.torrents:
                return "暫無搜索記錄，請先搜索番劇後再發送「下載 #序號」，或直接發送「下載 magnet:?xt=...」。"
            if idx < 1 or idx > len(sess.torrents):
                return f"序號 #{idx} 超出範圍（1~{len(sess.torrents)}）。"
            item = sess.torrents[idx - 1]
            magnet_or_url = self.short_magnet(item)
            title = item.title
            info_hash = item.info_hash or DownloadHistoryStore.extract_hash(magnet_or_url)
            search_keyword = sess.base_keyword
        elif target_arg.lower().startswith(("magnet:", "http://", "https://")):
            magnet_or_url = target_arg
            title = target_arg[:60]
            info_hash = DownloadHistoryStore.extract_hash(target_arg)
        else:
            return "用法：下載 #序號（從上次搜索結果選擇）或 下載 magnet:?xt=urn:btih:..."

        scope = self._quota_scope(ctx)
        # 若本群已下載過相同 hash 且非強制重下，直接返回已有分享鏈接
        if not force and self.history and info_hash:
            existing = self.history.find_by_hash(scope, info_hash)
            if existing:
                lines = [
                    "⚡ 本群已下載過該資源，直接為你奉上已有分享鏈接：",
                    f"名稱：{existing.display_name}",
                ]
                if existing.size:
                    lines.append(f"大小：{existing.size}")
                if existing.target_uri:
                    lines.append(f"位置：{existing.target_uri}")
                lines.append(f"分享鏈接：{existing.share_url}")
                lines.append("（若分享鏈接已過期，可發送「強制下載 " + target_arg + "」重新提交）")
                return "\n".join(lines)

        lease: tuple[str, float | None] | None = None
        if self.quota:
            try:
                running = self.cloudreve.list_tasks(category="downloading", page_size=50)
                self.quota.sync_active_tasks({str(t.get("id", "")) for t in running if t.get("id")})
            except Exception as exc:
                LOG.debug("同步 Cloudreve 進行中任務列表失敗（忽略繼續）: %s", exc)

            bypass = bool(self.whitelist and self.whitelist.is_admin(ctx.user_id) and self.quota.admin_bypass)
            ok, reject_msg, lease = self.quota.acquire_slot(scope, bypass=bypass)
            if not ok:
                return reject_msg

        try:
            task = self.cloudreve.create_remote_download(magnet_or_url)
        except Exception as exc:
            if self.quota and lease:
                self.quota.rollback_slot(scope, lease[0], lease[1])
            LOG.exception("提交 Cloudreve 離線下載失敗")
            return f"提交離線下載失敗：{exc}"

        task_id = str(task.get("id", ""))
        if task_id and title and not title.lower().startswith(("magnet:", "http://", "https://")):
            self._task_titles.set(task_id, title)
        if self.quota and lease:
            self.quota.commit_slot(scope, lease[0], task_id)
        if self.pending_tasks and task_id:
            if ctx.group_id:
                p_chat, p_target = "group", ctx.group_id
            elif ctx.channel_id:
                p_chat, p_target = "channel", ctx.channel_id
            elif ctx.user_id:
                p_chat, p_target = "c2c", ctx.user_id
            else:
                p_chat, p_target = "", ""
            if p_target:
                self.pending_tasks.upsert(PendingTask(
                    task_id=task_id,
                    title=title,
                    scope_id=scope,
                    chat_type=p_chat,
                    target_id=p_target,
                    msg_id=ctx.msg_id,
                    info_hash=info_hash,
                    search_keyword=search_keyword,
                    user_id=ctx.user_id,
                    created_at=time.time(),
                ))
        dst = normalize_cloudreve_uri(self.cloudreve.config.dst_uri)
        self._start_download_watcher(
            task_id, title, reply_fn,
            scope_id=scope, info_hash=info_hash, search_keyword=search_keyword, user_id=ctx.user_id,
        )
        return (
            f"✅ 已提交離線下載到 {dst}\n"
            f"任務 ID：{task_id}\n"
            f"資源：{title}\n"
            f"下載完成後將自動建立分享鏈接並回覆（發送「進度」或「進度 {task_id}」可查看實時狀態）。"
        )

    def _handle_list_tasks_reply(self, ctx: CommandContext | None = None) -> BotReply:
        if not self.cloudreve:
            return BotReply("尚未配置 Cloudreve 網盤。")
        try:
            active = self.cloudreve.list_tasks(category="downloading", page_size=50)
            done = self.cloudreve.list_tasks(category="downloaded", page_size=10)
        except Exception as exc:
            return BotReply(f"查詢 Cloudreve 離線任務失敗：{exc}")

        scope = self._quota_scope(ctx) if ctx else ""
        group_tids: set[str] = set()
        if self.quota:
            self.quota.sync_active_tasks({str(t.get("id", "")) for t in active if t.get("id")})
            if scope:
                group_tids = self.quota.get_scope_task_ids(scope)

        # 按狀態優先級排序：下載中 > 轉存中 > 排隊/解析 > 暫停，同狀態下本群任務排前面
        bucket_order = {"downloading": 0, "transferring": 1, "queued": 2, "suspending": 3}
        bucket_counts = {"downloading": 0, "transferring": 0, "queued": 0, "suspending": 0}
        total_speed = 0
        total_remain_bytes = 0
        known_size_tasks = 0

        enriched: list[tuple[int, int, dict[str, Any], bool]] = []
        for t in active:
            tid = str(t.get("id", ""))
            _, _, bucket = self._classify_task_state(t)
            if bucket in bucket_counts:
                bucket_counts[bucket] += 1
            dl = ((t.get("summary") or {}).get("props") or {}).get("download") or {}
            tot = int(dl.get("total") or 0)
            dn = int(dl.get("downloaded") or 0)
            spd = int(dl.get("download_speed") or 0)
            if bucket == "downloading":
                total_speed += max(0, spd)
                if tot > 0:
                    known_size_tasks += 1
                    total_remain_bytes += max(0, tot - dn)
            elif bucket in ("queued", "suspending") and tot > 0:
                known_size_tasks += 1
                total_remain_bytes += max(0, tot - dn)
            is_grp = tid in group_tids
            enriched.append((bucket_order.get(bucket, 9), 0 if is_grp else 1, t, is_grp))

        enriched.sort(key=lambda x: (x[0], x[1]))

        lines: list[str] = ["📊 離線下載進度總覽"]
        if active:
            breakdown: list[str] = []
            if bucket_counts["downloading"]:
                breakdown.append(f"⬇️ 下載中 {bucket_counts['downloading']}")
            if bucket_counts["transferring"]:
                breakdown.append(f"☁️ 轉存中 {bucket_counts['transferring']}")
            if bucket_counts["queued"]:
                breakdown.append(f"🕒 排隊/解析 {bucket_counts['queued']}")
            if bucket_counts["suspending"]:
                breakdown.append(f"⏸️ 暫停 {bucket_counts['suspending']}")
            summary_tail = f"（{' · '.join(breakdown)}）" if breakdown else ""
            lines.append(f"剩餘未完成：{len(active)} 個{summary_tail}")

            agg_parts: list[str] = []
            if total_speed > 0:
                agg_parts.append(f"總速度 {format_size(total_speed)}/s")
            if known_size_tasks > 0 and total_remain_bytes > 0:
                rem_txt = f"總剩餘 {format_size(total_remain_bytes)}"
                if total_speed > 0:
                    rem_txt += f"（約 {self._format_duration(total_remain_bytes / total_speed)}）"
                agg_parts.append(rem_txt)
            if agg_parts:
                lines.append(" ｜ ".join(agg_parts))
        else:
            lines.append("✨ 當前無剩餘未完成任務（下載隊列空閒）")

        if self.quota and scope:
            cur_cnt, max_c, cd_rem = self.quota.get_scope_status(scope)
            if max_c > 0:
                avail = max(0, max_c - cur_cnt)
                q_line = f"本群配額：進行中 {cur_cnt}/{max_c}（還可提交 {avail} 個）"
            else:
                q_line = f"本群配額：進行中 {cur_cnt}（並發不限）"
            if cd_rem > 0:
                q_line += f" · 提交冷卻剩餘 {cd_rem}秒"
            lines.append(q_line)

        if enriched:
            show_limit = 8
            lines.append(f"\n━━ 剩餘任務狀態 ({len(enriched)}) ━━")
            for idx, (_, _, task, is_grp) in enumerate(enriched[:show_limit], 1):
                if idx > 1:
                    lines.append("")
                lines.append(self._format_active_task_card(idx, task, is_current_group=is_grp))
            if len(enriched) > show_limit:
                lines.append(f"\n…… 另有 {len(enriched) - show_limit} 個剩餘任務排隊／進行中（發送「進度 <任務ID>」查看任意任務詳情）")

        if done:
            show_done = min(5, len(done))
            lines.append(f"\n━━ 最近已完成／結束 ({show_done}/{len(done)}) ━━")
            for t in done[:show_done]:
                lines.append(self._format_finished_task_line(t))
        elif not enriched:
            lines.append("\n（暫無歷史離線任務記錄）")

        lines.append("\n💡 「進度 <任務ID>」看詳情 ｜ 「分享 <任務ID>」建分享 ｜ 「取消 <任務ID>」取消任務")
        rkey = f"tasks:{scope}" if scope else ""
        return BotReply("\n".join(lines), keyboard=self._build_tasks_keyboard(bool(enriched)), replace_key=rkey)

    def _handle_list_tasks(self, ctx: CommandContext | None = None) -> str:
        return self._handle_list_tasks_reply(ctx).text

    def _handle_task_detail(self, task_id: str, ctx: CommandContext) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤。"
        try:
            task = self.cloudreve.get_task(task_id)
        except Exception as exc:
            return f"查詢任務 [{task_id}] 失敗：{exc}"
        if not task:
            return f"未找到任務 ID：{task_id}（請發送「進度」查看當前任務列表）。"

        icon, label, bucket = self._classify_task_state(task)
        name = self._resolve_task_display_name(task, max_len=120)
        summary = task.get("summary") or {}
        phase = str(summary.get("phase") or "")
        props = summary.get("props") or {}
        dst = str(props.get("dst") or self.cloudreve.config.dst_uri)
        dl = props.get("download") or {}
        total = int(dl.get("total") or 0)
        done = int(dl.get("downloaded") or 0)
        speed = int(dl.get("download_speed") or 0)

        phase_txt = f"（階段：{phase}）" if phase else ""
        lines = [
            f"📋 任務進度詳情 [{task_id}]",
            f"狀態：{icon} {label}{phase_txt}",
            f"名稱：{name}",
        ]
        if bucket == "transferring":
            extra_hint = self._fetch_transfer_progress_hint(task_id)
            lines.append(f"進度：[{self._render_progress_bar(100.0)}] 100.0% · 正在寫入網盤{extra_hint}")
            if total > 0:
                lines.append(f"大小：{format_size(total)}")
        elif total > 0:
            pct = 100.0 if bucket == "completed" else min(100.0, done * 100.0 / total)
            remain = 0 if bucket == "completed" else max(0, total - done)
            lines.append(f"進度：[{self._render_progress_bar(pct)}] {pct:.1f}%")
            if bucket == "completed":
                lines.append(f"大小：{format_size(total)}")
            else:
                lines.append(f"大小：已下 {format_size(done)} / 總計 {format_size(total)}（剩餘 {format_size(remain)}）")
                if speed > 0:
                    eta_str = self._format_duration(remain / speed) if remain > 0 else "即將完成"
                    lines.append(f"速度：⚡ {format_size(speed)}/s ｜ 預計剩餘：{eta_str}")
                elif bucket not in ("error", "canceled"):
                    lines.append("速度：0 B/s（等待連接節點或排隊調度）")
        elif bucket not in ("completed", "error", "canceled"):
            lines.append("進度：等待解析種子元數據／分配下載節點...")

        if dst:
            lines.append(f"目標：{normalize_cloudreve_uri(dst)}")
        if task.get("error"):
            lines.append(f"錯誤：{str(task['error'])[:120]}")

        files = [f for f in (dl.get("files") or []) if isinstance(f, dict) and f.get("selected", True)]
        if files:
            done_cnt = sum(1 for f in files if float(f.get("progress") or 0) >= 0.999)
            lines.append(f"文件進度 ({done_cnt}/{len(files)})：")
            for f in files[:8]:
                fname = str(f.get("name") or "未命名文件")
                if len(fname) > 48:
                    fname = "..." + fname[-45:]
                fpct = min(100.0, max(0.0, float(f.get("progress") or 0) * 100.0))
                fsize = format_size(int(f.get("size") or 0)) if f.get("size") else ""
                ficon = "✅" if fpct >= 99.9 else "⬇️"
                meta = f"{fpct:.1f}% · {fsize}" if fsize else f"{fpct:.1f}%"
                lines.append(f"  {ficon} {fname} ({meta})")
            if len(files) > 8:
                lines.append(f"  …… 等共 {len(files)} 個文件")

        if bucket == "completed":
            lines.append(f"\n💡 發送「分享 {task_id}」可立即生成網盤分享鏈接。")
        elif bucket in ("downloading", "transferring", "queued", "suspending"):
            lines.append(f"\n💡 發送「取消 {task_id}」可取消該任務，發送「進度」返回全部任務總覽。")
        return "\n".join(lines)

    def _handle_share_task(self, task_id: str, ctx: CommandContext) -> str:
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
            if self.history:
                dl = ((task.get("summary") or {}).get("props") or {}).get("download") or {}
                total_size = format_size(dl.get("total", 0)) if dl.get("total") else ""
                self.history.record(DownloadRecord(
                    scope_id=self._quota_scope(ctx),
                    share_url=share_url,
                    title=target_name,
                    target_name=target_name,
                    target_uri=target_uri,
                    info_hash=str(dl.get("hash") or "").strip().lower(),
                    task_id=task_id,
                    size=total_size,
                    downloaded_by=ctx.user_id,
                ))
            return (
                f"🔗 已為任務 [{task_id}] 生成分享鏈接：\n"
                f"名稱：{target_name}\n"
                f"位置：{target_uri}\n"
                f"分享鏈接：{share_url}"
            )
        except Exception as exc:
            return f"為任務 [{task_id}] 生成分享鏈接失敗：{exc}"

    def _handle_history_command(self, query: str, ctx: CommandContext) -> str:
        if not self.history:
            return "尚未啟用下載歷史記錄功能。"
        scope = self._quota_scope(ctx)
        raw_q = (query or "").strip()
        if not raw_q:
            recs = self.history.list_recent(scope, limit=10)
            if not recs:
                return "本群暫無已下載的番劇記錄。"
            lines = [f"📦 本群最近已下載番劇（共 {len(recs)} 條）："]
            for i, r in enumerate(recs, 1):
                meta = f" ({r.size})" if r.size else ""
                lines.append(f"\n[{i}] {r.display_name}{meta}")
                lines.append(f"    分享：{r.share_url}")
            lines.append("\n💡 可發送「已下載 <關鍵詞> [第N集] [簡體/繁體]」精準檢索已有分享。")
            return "\n".join(lines)

        tokens, inc, exc = self.split_filters(raw_q.split())
        tokens, ep_num = self.extract_episode_from_tokens(tokens)
        tokens, sub_lang = self.extract_subtitle_from_tokens(tokens)
        kw = " ".join(tokens).strip()
        recs = self.history.search(
            scope, kw, episode=ep_num, subtitle=sub_lang, include=inc, exclude=exc, limit=10,
        )
        if not recs:
            return f"本群已下載記錄中未找到與「{raw_q}」匹配的番劇，可直接發送番劇名從蜜柑計劃搜索。"
        lines = [f"📦 本群已下載匹配結果「{raw_q}」（共 {len(recs)} 條）："]
        for i, r in enumerate(recs, 1):
            meta = f" ({r.size})" if r.size else ""
            lines.append(f"\n[{i}] {r.display_name}{meta}")
            lines.append(f"    分享：{r.share_url}")
        return "\n".join(lines)

    def _handle_cancel_task(self, task_id: str) -> str:
        if not self.cloudreve:
            return "尚未配置 Cloudreve 網盤。"
        try:
            self.cloudreve.cancel_download(task_id)
            if self.quota:
                self.quota.release_task(task_id)
            if self.pending_tasks:
                self.pending_tasks.remove(task_id)
            return f"🛑 已取消離線下載任務：{task_id}"
        except Exception as exc:
            return f"取消任務 [{task_id}] 失敗：{exc}"

    def _handle_whitelist_command(self, text: str, ctx: CommandContext) -> str | None:
        """處理身份查詢與管理員白名單控制指令；非白名單指令時返回 None。"""
        # 所有人都可查詢自己的 ID，便於向管理員申請加白
        if re.fullmatch(r"/?(?:我的id|我的ID|查看id|查看ID|whoami|id)", text, re.IGNORECASE):
            wl = self.whitelist
            lines = [f"你的用戶 ID：{ctx.user_id or '（未知）'}"]
            if ctx.group_id:
                lines.append(f"當前群 ID：{ctx.group_id}")
            if ctx.channel_id:
                lines.append(f"當前子頻道 ID：{ctx.channel_id}")
            if wl:
                role = "管理員" if wl.is_admin(ctx.user_id) else (
                    "已授權" if wl.is_allowed(ctx.user_id, ctx.group_id, ctx.channel_id) else "未授權"
                )
                lines.append(f"權限狀態：{role}")
            return "\n".join(lines)

        if not self.whitelist:
            return None

        # 識別白名單管理指令
        m_enable = re.fullmatch(
            r"/?(?:開啟白名單|开启白名单|啟用白名單|启用白名单|開啟本群|开启本群|白名單\s*開|白名单\s*开)(?:\s+([A-Za-z0-9_-]+))?",
            text, re.IGNORECASE,
        )
        m_disable = re.fullmatch(
            r"/?(?:關閉白名單|关闭白名单|禁用白名單|禁用白名单|關閉本群|关闭本群|白名單\s*關|白名单\s*关)(?:\s+([A-Za-z0-9_-]+))?",
            text, re.IGNORECASE,
        )
        m_list = re.fullmatch(r"/?(?:白名單|白名单|whitelist)(?:\s*(?:列表|狀態|状态|list|status))?", text, re.IGNORECASE)
        m_add = re.match(r"^/?(?:加白|添加白名單|添加白名单|白名單\s*添加|白名单\s*添加)(?:\s+(.*))?$", text, re.IGNORECASE)
        m_del = re.match(r"^/?(?:刪白|删白|移除白名單|移除白名单|刪除白名單|删除白名单|白名單\s*移除|白名单\s*移除|白名單\s*刪除|白名单\s*删除)(?:\s+(.*))?$", text, re.IGNORECASE)

        if not any((m_enable, m_disable, m_list, m_add, m_del)):
            return None

        if not self.whitelist.is_admin(ctx.user_id):
            return "⛔ 僅管理員可執行白名單管理指令。"

        if m_list:
            return self.whitelist.summary(current_group=ctx.group_id, current_channel=ctx.channel_id)

        if m_enable:
            explicit_id = (m_enable.group(1) or "").strip()
            if explicit_id:
                self.whitelist.add_group(explicit_id)
                return f"✅ 已將群組 {explicit_id.upper()} 加入白名單。"
            if ctx.group_id:
                self.whitelist.add_group(ctx.group_id)
                return f"✅ 已開啟本群白名單（群 ID：{ctx.group_id.upper()}），現在本群成員均可使用機器人。"
            if ctx.channel_id:
                self.whitelist.add_channel(ctx.channel_id)
                return f"✅ 已開啟當前子頻道白名單（ID：{ctx.channel_id.upper()}）。"
            return "請在群內發送「開啟白名單」，或指定群 ID：「開啟白名單 <群ID>」，或使用「加白 <用戶ID>」。"

        if m_disable:
            explicit_id = (m_disable.group(1) or "").strip()
            if explicit_id:
                removed = self.whitelist.remove_group(explicit_id)
                return f"🛑 已從白名單移除群組 {explicit_id.upper()}。" if removed else f"群組 {explicit_id.upper()} 原本不在白名單中。"
            if ctx.group_id:
                removed = self.whitelist.remove_group(ctx.group_id)
                return (
                    f"🛑 已關閉本群白名單（群 ID：{ctx.group_id.upper()}），非管理員將無法繼續使用。"
                    if removed else "本群原本尚未開啟白名單。"
                )
            if ctx.channel_id:
                removed = self.whitelist.remove_channel(ctx.channel_id)
                return "🛑 已關閉當前子頻道白名單。" if removed else "當前子頻道原本尚未開啟白名單。"
            return "請在群內發送「關閉白名單」，或指定群 ID：「關閉白名單 <群ID>」。"

        if m_add:
            arg = (m_add.group(1) or "").strip()
            m_grp = re.match(r"^(?:群|group)\s+([A-Za-z0-9_-]+)$", arg, re.IGNORECASE)
            if m_grp:
                gid = m_grp.group(1)
                self.whitelist.add_group(gid)
                return f"✅ 已將群組 {gid.upper()} 加入白名單。"
            targets = [t for t in re.findall(r"[A-Za-z0-9_-]{6,}", arg)] or list(ctx.mentioned_ids)
            if not targets:
                return "用法：加白 <用戶ID>（群內可直接 @某人），或 加白 群 <群ID>"
            for uid in targets:
                self.whitelist.add_user(uid)
            return f"✅ 已將以下用戶加入白名單：{', '.join(t.upper() for t in targets)}"

        if m_del:
            arg = (m_del.group(1) or "").strip()
            m_grp = re.match(r"^(?:群|group)\s+([A-Za-z0-9_-]+)$", arg, re.IGNORECASE)
            if m_grp:
                gid = m_grp.group(1)
                removed = self.whitelist.remove_group(gid)
                return f"🛑 已從白名單移除群組 {gid.upper()}。" if removed else f"群組 {gid.upper()} 不在白名單中。"
            targets = [t for t in re.findall(r"[A-Za-z0-9_-]{6,}", arg)] or list(ctx.mentioned_ids)
            if not targets:
                return "用法：刪白 <用戶ID>（群內可直接 @某人），或 刪白 群 <群ID>"
            removed_list = [uid.upper() for uid in targets if self.whitelist.remove_user(uid)]
            if not removed_list:
                return "指定用戶不在白名單中。"
            return f"🛑 已從白名單移除用戶：{', '.join(removed_list)}"

        return None

    def build_help_menu(self, ctx: CommandContext, topic: str = "") -> str:
        """生成分組清晰、按身份（普通用戶／管理員）適配的幫助菜單。"""
        t = topic.strip().lower()
        if t in ("搜索", "搜", "search", "番劇", "番剧"):
            return HELP_SEARCH_TEXT
        if t in ("下載", "下载", "download", "dl", "任務", "任务", "網盤", "网盘"):
            return HELP_DOWNLOAD_TEXT
        if t in ("管理", "管理員", "管理员", "admin", "白名單", "白名单", "限額", "限额"):
            return HELP_ADMIN_TEXT

        is_admin = bool(self.whitelist and self.whitelist.is_admin(ctx.user_id))
        is_allowed = (not self.whitelist) or self.whitelist.is_allowed(ctx.user_id, ctx.group_id, ctx.channel_id)

        sections: list[str] = ["📖 【番劇搜索與離線下載機器人 · 指令菜單】"]
        if not is_allowed:
            if ctx.group_id:
                sections.append("⚠️ 本群尚未開啟白名單，請聯繫管理員發送「開啟白名單」後即可使用以下功能。")
            else:
                sections.append("⚠️ 你尚未在白名單中，請先發送「我的ID」並交由管理員加白。")

        sections.append(
            "\n🔍 番劇搜索\n"
            "  • <番名> [第N集/epN] [簡體/繁體] [+包含] [-排除]\n"
            "  • 簡體 / 繁體 / 全部字幕 — 在當前結果中即時切換字幕語言\n"
            "  • 第N集 / epN — 在上次搜索的番劇中篩選指定集數\n"
            "  • 下一頁 / 上一頁 / p2 — 翻頁瀏覽 ｜ #序號 — 查看詳情與磁力\n"
            "  • 字幕組 <番劇ID> ｜ 番劇 <番劇ID> [字幕組ID] [第N集] [簡體/繁體]"
        )

        if self.cloudreve is not None or self.quota is not None or self.history is not None:
            sections.append(
                "\n⬇️ 離線下載（Cloudreve）\n"
                "  • 下載 #序號 或 下載 <磁力鏈接> — 離線下載並自動回傳分享\n"
                "  • 已下載 [番名/集數/簡繁] — 查看或檢索本群已有分享鏈接\n"
                "  • 任務 / 進度 [任務ID] — 查看剩餘任務進度總覽或單任務詳情\n"
                "  • 分享 <任務ID> ｜ 取消 <任務ID>"
            )

        sections.append(
            "\n⚙️ 狀態與身份\n"
            "  • 限額 — 查看當前群任務並發上限與冷卻間隔\n"
            "  • 版本 / 更新日誌 — 查看當前運行 Commit 版本與更新內容\n"
            "  • 我的ID — 查看自身 OpenID 與當前群 ID"
        )

        if is_admin:
            sections.append(
                "\n🛡️ 管理員指令\n"
                "  • 開啟白名單 / 關閉白名單 / 白名單\n"
                "  • 加白 <ID或@某人> / 刪白 <ID或@某人>\n"
                "  • 設置並發 [全局] <數> ｜ 設置間隔 [全局] <秒>\n"
                "  • 限額 [全局] <並發> <間隔> ｜ 限額 重置\n"
                "  • 推送更新提醒 — 立即向白名單群推送本次版本更新說明"
            )
            sections.append("\n💡 發送「幫助 搜索」「幫助 下載」「幫助 管理」查看詳細示例。")
        else:
            sections.append("\n💡 發送「幫助 搜索」「幫助 下載」查看詳細示例。")

        return "\n".join(sections)

    def _handle_help_command(self, text: str, ctx: CommandContext) -> str | None:
        if not text:
            return self.build_help_menu(ctx)
        m_help = re.fullmatch(
            r"/?(?:help|menu|\?|幫助|帮助|菜單|菜单|指令|命令|功能)(?:\s+(\S+))?",
            text, re.IGNORECASE,
        )
        if m_help:
            return self.build_help_menu(ctx, m_help.group(1) or "")
        return None

    def handle_command(self, session_key: str, raw_content: str,
                       reply_fn: Callable[[str], Any] | None = None,
                       ctx: CommandContext | None = None) -> str:
        return self.handle_command_reply(session_key, raw_content, reply_fn=reply_fn, ctx=ctx).text

    def handle_command_reply(self, session_key: str, raw_content: str,
                             reply_fn: Callable[[str], Any] | None = None,
                             ctx: CommandContext | None = None) -> BotReply:
        res = self._dispatch_command(session_key, raw_content, reply_fn=reply_fn, ctx=ctx)
        return res if isinstance(res, BotReply) else BotReply(res)

    def _dispatch_command(self, session_key: str, raw_content: str,
                          reply_fn: Callable[[str], Any] | None = None,
                          ctx: CommandContext | None = None) -> BotReply | str:
        text = self.clean_query_text(raw_content)
        context = ctx or CommandContext()

        # 優先處理幫助菜單（未開啟白名單時也可查看菜單並提示授權狀態）
        help_reply = self._handle_help_command(text, context)
        if help_reply is not None:
            return help_reply

        # 處理身份查詢與管理員白名單控制指令
        wl_reply = self._handle_whitelist_command(text, context)
        if wl_reply is not None:
            return wl_reply

        # 白名單權限校驗：需管理員開啟本群白名單或將用戶加白後方可使用
        if self.whitelist and not self.whitelist.is_allowed(context.user_id, context.group_id, context.channel_id):
            if context.group_id:
                return (
                    "🔒 本群尚未開啟白名單權限，請聯繫管理員在群內發送「@機器人 開啟白名單」後再使用。\n"
                    f"（你的用戶 ID：{context.user_id}，發送「菜單」可查看功能說明）"
                )
            if context.channel_id:
                return "🔒 當前子頻道尚未開啟白名單權限，請聯繫管理員發送「@機器人 開啟白名單」後再使用。"
            return (
                "🔒 你尚未在白名單中，無法使用機器人。\n"
                f"請將你的用戶 ID 發送給管理員加白：{context.user_id}"
            )

        # 0) 版本查詢與管理員手動推送更新提醒
        if re.fullmatch(r"/?(?:版本|更新日誌|更新日志|version|changelog)", text, re.IGNORECASE):
            if self.notifier:
                return self.notifier.format_version_text(is_startup_notice=False)
            return "ℹ️ 當前未啟用版本資訊模組。"

        if re.fullmatch(r"/?(?:推送更新提醒|測試更新提醒|测试更新提醒|發送更新提醒|发送更新提醒)", text, re.IGNORECASE):
            if self.whitelist and not self.whitelist.is_admin(context.user_id):
                return "⛔ 僅管理員可手動推送更新提醒。"
            if not self.notifier:
                return "未啟用更新提醒模組。"
            _, summary = self.notifier.notify_if_updated(force=True)
            return summary

        # 0.5) 任務並發與冷卻限額管理指令
        quota_reply = self._handle_quota_command(text, context)
        if quota_reply is not None:
            return quota_reply

        # 1) Cloudreve 離線下載、已下載記錄與任務管理指令
        m_hist = re.match(r"^/?(?:已下載|已下载|下載記錄|下载记录|歷史|历史|history)(?:\s+(.*))?$", text, re.IGNORECASE)
        if m_hist:
            return self._handle_history_command(m_hist.group(1) or "", context)

        m_force_dl = re.match(r"^/?(?:強制下載|强制下载|force[-_]?dl)\s+(.+)$", text, re.IGNORECASE)
        if m_force_dl:
            return self._handle_download_command(session_key, m_force_dl.group(1), reply_fn, context, force=True)

        m_dl = re.match(r"^/?(?:下載|下载|dl|download)\s+(.+)$", text, re.IGNORECASE)
        if m_dl:
            return self._handle_download_command(session_key, m_dl.group(1), reply_fn, context, force=False)

        m_tasks = re.fullmatch(r"/?(?:任務|任务|進度|进度|tasks?|status)(?:\s+([A-Za-z0-9_\u4e00-\u9fff-]+))?", text, re.IGNORECASE)
        if m_tasks:
            arg_tid = (m_tasks.group(1) or "").strip()
            if arg_tid and arg_tid.lower() not in ("list", "all", "列表", "全部"):
                return self._handle_task_detail(arg_tid, context)
            return self._handle_list_tasks_reply(context)

        m_share = re.fullmatch(r"/?(?:分享|share)\s+([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        if m_share:
            return self._handle_share_task(m_share.group(1), context)

        m_cancel = re.fullmatch(r"/?(?:取消|cancel)\s+([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        if m_cancel:
            return self._handle_cancel_task(m_cancel.group(1))

        # 1) 分頁指令：下一頁 / 上一頁 / p2 / 頁 2
        if text in ("下一頁", "下一页", "next", "/next"):
            sess: SearchSession | None = self._get_session(session_key, context)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page_reply(sess, sess.page + 1)

        if text in ("上一頁", "上一页", "prev", "/prev"):
            sess = self._get_session(session_key, context)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page_reply(sess, sess.page - 1)

        m_page = re.fullmatch(r"/?(?:p|page|頁|页)\s*(\d+)", text, re.IGNORECASE)
        if m_page:
            sess = self._get_session(session_key, context)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            return self.format_page_reply(sess, int(m_page.group(1)))

        # 2) 單條/多條磁力詳情：#1 / #1 #2 / 磁力 1
        m_pick = re.fullmatch(r"/?(?:磁力|magnet|#)\s*([#\d\s,，]+)", text, re.IGNORECASE)
        if m_pick:
            sess = self._get_session(session_key, context)
            if not sess:
                return "暫無搜索記錄，請先發送番劇名稱搜索。"
            nums = [int(n) for n in re.findall(r"\d+", text)]
            if not nums:
                return "請指定有效序號，例如：#1"
            return self.format_item_detail(sess, nums)

        # 2.4) 單獨切換簡繁字幕（如「簡體」「繁體」「chs」「cht」「全部字幕」）：即時篩選上次搜索結果
        scope = self._quota_scope(context)
        if re.fullmatch(r"/?(?:全部字幕|不限字幕|重置字幕|all\s*sub)", text, re.IGNORECASE):
            prev_sub: SearchSession | None = self._get_session(session_key, context)
            if not prev_sub or not (prev_sub.raw_torrents or prev_sub.torrents):
                return "暫無搜索記錄，請先搜索番劇。"
            base_items = list(prev_sub.raw_torrents or prev_sub.torrents)
            base_lbl = prev_sub.base_label or prev_sub.label
            cached = self.history.search(scope, prev_sub.base_keyword, limit=5) if (self.history and prev_sub.base_keyword) else []
            sess = SearchSession(
                label=base_lbl, bangumis=prev_sub.bangumis, torrents=base_items, page=1,
                base_keyword=prev_sub.base_keyword, bangumi_id=prev_sub.bangumi_id,
                subgroup_id=prev_sub.subgroup_id, base_label=base_lbl, raw_torrents=base_items,
                scope_id=scope, cached_records=cached,
            )
            self._save_session(session_key, sess, context)
            return self.format_page_reply(sess, 1)

        sub_only = normalize_subtitle(text.lstrip("/"))
        if sub_only is not None:
            prev_sub = self._get_session(session_key, context)
            if not prev_sub or not (prev_sub.raw_torrents or prev_sub.torrents):
                return f"暫無搜索記錄，請直接發送「番劇名 {SUBTITLE_LABELS[sub_only]}」進行搜索。"
            base_items = list(prev_sub.raw_torrents or prev_sub.torrents)
            base_lbl = prev_sub.base_label or prev_sub.label
            filtered = filter_by_subtitle(base_items, sub_only)
            cached = self.history.search(scope, prev_sub.base_keyword, subtitle=sub_only, limit=5) if (self.history and prev_sub.base_keyword) else []
            sess = SearchSession(
                label=f"{base_lbl} [{SUBTITLE_LABELS[sub_only]}]",
                bangumis=prev_sub.bangumis, torrents=filtered, page=1,
                base_keyword=prev_sub.base_keyword, bangumi_id=prev_sub.bangumi_id,
                subgroup_id=prev_sub.subgroup_id, base_label=base_lbl, raw_torrents=base_items,
                scope_id=scope, cached_records=cached,
            )
            self._save_session(session_key, sess, context)
            return self.format_page_reply(sess, 1)

        # 2.5) 單獨發送集數（如「第5集」「ep5」「第5集 簡體」）：在當前用戶上次搜索的番劇中篩選指定集數
        ep_only_tokens, ep_only_inc, ep_only_exc = self.split_filters(text.split())
        ep_rem, ep_only = self.extract_episode_from_tokens(ep_only_tokens)
        ep_rem, ep_only_sub = self.extract_subtitle_from_tokens(ep_rem)
        if ep_only is not None and not ep_rem:
            prev: SearchSession | None = self._get_session(session_key, context)
            if not prev or (not prev.base_keyword and prev.bangumi_id is None):
                return f"暫無最近的番劇搜索記錄，請直接發送「番劇名 第{ep_only}集」進行搜索。"
            try:
                if prev.bangumi_id is not None:
                    torrents = filter_by_episode(
                        self.spider.bangumi_torrents(prev.bangumi_id, prev.subgroup_id),
                        ep_only,
                    )
                    bangumis = prev.bangumis
                    base_label = f"番劇#{prev.bangumi_id}" + (f" 字幕組#{prev.subgroup_id}" if prev.subgroup_id else "") + f" 第{ep_only}集"
                else:
                    res = self.spider.search_episode(prev.base_keyword, ep_only)
                    bangumis, torrents = res.bangumis, res.torrents
                    base_label = f"{prev.base_keyword} 第{ep_only}集"
            except Exception as err:
                return f"搜索第 {ep_only} 集失敗：{err}"
            raw_torrents = filter_torrents(torrents, ep_only_inc, ep_only_exc)
            if ep_only_inc or ep_only_exc:
                base_label += f" ({' '.join(['+' + x for x in ep_only_inc] + ['-' + x for x in ep_only_exc])})"
            final_torrents = filter_by_subtitle(raw_torrents, ep_only_sub) if ep_only_sub else raw_torrents
            label = base_label + (f" [{SUBTITLE_LABELS[ep_only_sub]}]" if ep_only_sub else "")
            cached = (
                self.history.search(
                    scope, prev.base_keyword, episode=ep_only, subtitle=ep_only_sub,
                    include=ep_only_inc, exclude=ep_only_exc, limit=5,
                )
                if (self.history and prev.base_keyword) else []
            )
            sess = SearchSession(
                label=label, bangumis=bangumis, torrents=final_torrents, page=1,
                base_keyword=prev.base_keyword, bangumi_id=prev.bangumi_id, subgroup_id=prev.subgroup_id,
                base_label=base_label, raw_torrents=raw_torrents,
                scope_id=scope, cached_records=cached,
            )
            self._save_session(session_key, sess, context)
            return self.format_page_reply(sess, 1)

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

        # 4) 按番劇 ID (+可選字幕組 ID +可選集數 +可選簡繁 +可選過濾詞) 抓取
        m_bgm = re.match(r"^/?(?:番劇|番剧|bangumi|bgm)\s+(\d+)(?:\s+(.*))?$", text, re.IGNORECASE)
        if m_bgm:
            bgm_id = int(m_bgm.group(1))
            rest_str = (m_bgm.group(2) or "").strip()
            rest_tokens = rest_str.split() if rest_str else []
            subgroup_id: int | None = None
            if rest_tokens and rest_tokens[0].isdigit():
                subgroup_id = int(rest_tokens.pop(0))
            other_tokens, inc, exc = self.split_filters(rest_tokens)
            other_tokens, ep_num = self.extract_episode_from_tokens(other_tokens)
            _, sub_lang = self.extract_subtitle_from_tokens(other_tokens)
            try:
                torrents = self.spider.bangumi_torrents(bgm_id, subgroup_id)
            except Exception as err:
                return f"獲取番劇 [{bgm_id}] 資源失敗：{err}"
            if ep_num is not None:
                torrents = filter_by_episode(torrents, ep_num)
            raw_torrents = filter_torrents(torrents, inc, exc)
            base_label = f"番劇#{bgm_id}" + (f" 字幕組#{subgroup_id}" if subgroup_id else "")
            if ep_num is not None:
                base_label += f" 第{ep_num}集"
            if inc or exc:
                base_label += f" ({' '.join(['+' + x for x in inc] + ['-' + x for x in exc])})"
            final_torrents = filter_by_subtitle(raw_torrents, sub_lang) if sub_lang else raw_torrents
            label = base_label + (f" [{SUBTITLE_LABELS[sub_lang]}]" if sub_lang else "")
            sess = SearchSession(
                label=label, torrents=final_torrents, page=1,
                bangumi_id=bgm_id, subgroup_id=subgroup_id,
                base_label=base_label, raw_torrents=raw_torrents,
                scope_id=scope,
            )
            self._save_session(session_key, sess, context)
            return self.format_page_reply(sess, 1)

        # 5) 關鍵字搜索：支持「搜 xxx [第5集/ep5] [簡體/繁體]」或直接發送「番劇名 [第5集] [簡體/繁體]」
        m_search = re.match(r"^/?(?:搜索?|search|s|find|番)\s+(.+)$", text, re.IGNORECASE)
        query_raw = m_search.group(1).strip() if m_search else text
        kw_tokens, inc, exc = self.split_filters(query_raw.split())
        kw_tokens, ep_num = self.extract_episode_from_tokens(kw_tokens)
        kw_tokens, sub_lang = self.extract_subtitle_from_tokens(kw_tokens)
        keyword = " ".join(kw_tokens).strip()
        if not keyword:
            return "請輸入要搜索的番劇關鍵字，例如：葬送的芙莉蓮 第5集 簡體"

        cached_records = (
            self.history.search(
                scope, keyword, episode=ep_num, subtitle=sub_lang,
                include=inc, exclude=exc, limit=5,
            )
            if self.history else []
        )

        try:
            if ep_num is not None:
                res = self.spider.search_episode(keyword, ep_num)
            else:
                res = self.spider.search(keyword)
        except Exception as err:
            LOG.exception("爬取 mikanani 失敗: keyword=%s ep=%s", keyword, ep_num)
            if cached_records:
                lines = [f"⚠️ 訪問蜜柑計劃失敗，但本群已有「{keyword}」的已下載分享："]
                for i, rec in enumerate(cached_records, 1):
                    lines.append(f"  {i}. {rec.display_name}\n     分享：{rec.share_url}")
                return "\n".join(lines)
            return f"搜索「{keyword}」時訪問蜜柑計劃失敗：{err}"

        raw_torrents = filter_torrents(res.torrents, inc, exc)
        base_label = keyword + (f" 第{ep_num}集" if ep_num is not None else "")
        if inc or exc:
            base_label += f" ({' '.join(['+' + x for x in inc] + ['-' + x for x in exc])})"
        final_torrents = filter_by_subtitle(raw_torrents, sub_lang) if sub_lang else raw_torrents
        label = base_label + (f" [{SUBTITLE_LABELS[sub_lang]}]" if sub_lang else "")
        sess = SearchSession(
            label=label, bangumis=res.bangumis, torrents=final_torrents, page=1,
            base_keyword=keyword, base_label=base_label, raw_torrents=raw_torrents,
            scope_id=scope, cached_records=cached_records,
        )
        self._save_session(session_key, sess, context)
        return self.format_page_reply(sess, 1)


# ---------------------------------------------------------------------------
# Webhook 服務器與事件分發
# ---------------------------------------------------------------------------
class QQBotWebhookApp:
    def __init__(self, config: BotConfig,
                 client: QQBotClient | None = None,
                 spider: MikanSpider | None = None,
                 cloudreve: CloudreveClient | None = None,
                 whitelist: WhitelistManager | None = None,
                 quota: TaskQuotaManager | None = None,
                 notifier: UpdateNotifier | None = None,
                 history: DownloadHistoryStore | None = None,
                 pending_tasks: PendingTaskStore | None = None):
        if not config.app_id or not config.app_secret:
            raise ValueError("必須配置 app_id 與 app_secret（可通過環境變數 QQ_BOT_APP_ID / QQ_BOT_SECRET 或 config.json 設置）")
        self.config = config
        self.signer = QQBotSigner(config.app_secret)
        self.client = client or QQBotClient(config.app_id, config.app_secret, keyboard_config=config.keyboard)
        if client is not None:
            self.client.keyboard_config = config.keyboard
        self.spider = spider or MikanSpider(base_url=config.mikan_base_url, proxy=config.proxy)
        if cloudreve is not None:
            self.cloudreve: CloudreveClient | None = cloudreve
        elif config.cloudreve.enabled:
            self.cloudreve = CloudreveClient(config.cloudreve)
            LOG.info("已啟用 Cloudreve v4 離線下載整合: %s -> %s", config.cloudreve.base_url, config.cloudreve.dst_uri)
        else:
            self.cloudreve = None
        if whitelist is not None:
            self.whitelist: WhitelistManager | None = whitelist
        else:
            self.whitelist = WhitelistManager(
                enabled=config.whitelist_enabled,
                admin_ids=config.admin_ids,
                storage_path=config.whitelist_file if config.whitelist_enabled else None,
                initial_groups=config.allowed_groups,
                initial_users=config.allowed_users,
            )
            if config.whitelist_enabled:
                LOG.info(
                    "已啟用白名單制度: admins=%d groups=%d users=%d file=%s",
                    len(self.whitelist.admins), len(self.whitelist.groups),
                    len(self.whitelist.users), config.whitelist_file,
                )
        self.quota = quota if quota is not None else TaskQuotaManager(config.task_limits)
        LOG.info(
            "任務限額配置: default_max_concurrent=%d default_interval=%ds admin_bypass=%s",
            self.quota.default_max_concurrent, self.quota.default_interval, self.quota.admin_bypass,
        )
        self.notifier = notifier if notifier is not None else UpdateNotifier(
            config.update_notify, self.client, whitelist=self.whitelist,
        )
        self.history = history if history is not None else DownloadHistoryStore(config.download_history_file)
        self.pending_tasks = pending_tasks if pending_tasks is not None else PendingTaskStore(config.pending_tasks_file)
        self.handler = AnimeBotHandler(
            self.spider, page_size=config.page_size,
            cloudreve=self.cloudreve, whitelist=self.whitelist,
            quota=self.quota, notifier=self.notifier, history=self.history,
            keyboard_config=config.keyboard, pending_tasks=self.pending_tasks,
        )
        self.dedup = TTLCache(maxsize=4096, ttl=3600.0)
        self._panel_messages = TTLCache(maxsize=1024, ttl=120.0)
        self._recover_lock = threading.Lock()
        self._recovered_tasks = False
        self.executor = ThreadPoolExecutor(max_workers=config.workers, thread_name_prefix="qqbot-worker")

    def _make_recovery_reply_fn(self, pt: PendingTask) -> Callable[[str], Any]:
        """構造重啟恢復任務用的回覆函數：仍在 60 分鐘被動回覆有效期內優先被動回覆，失敗或超期自動降級為主動發送。"""
        def _send(text: str) -> Any:
            can_passive = bool(pt.msg_id and pt.created_at > 0 and (time.time() - pt.created_at) < 3500)
            if can_passive:
                # 跳過重啟前提交確認已佔用的 msg_seq=1，降低序號衝突風險
                if self.client._seq_cache.get(pt.msg_id) is None:
                    self.client._seq_cache.next_seq(pt.msg_id)
                try:
                    if pt.chat_type == "group":
                        return self.client.reply_group(pt.target_id, text, msg_id=pt.msg_id)
                    if pt.chat_type == "c2c":
                        return self.client.reply_c2c(pt.target_id, text, msg_id=pt.msg_id)
                    if pt.chat_type == "channel":
                        return self.client.reply_channel(pt.target_id, text, msg_id=pt.msg_id)
                except Exception as exc:
                    LOG.warning("恢復任務 [%s] 被動回覆失敗，自動降級為主動推送: %s", pt.task_id, exc)
            if pt.chat_type == "group":
                return self.client.reply_group(pt.target_id, text)
            if pt.chat_type == "c2c":
                return self.client.reply_c2c(pt.target_id, text)
            if pt.chat_type == "channel":
                return self.client.reply_channel(pt.target_id, text)
            return None
        return _send

    def recover_pending_tasks(self, force: bool = False) -> dict[str, int]:
        with self._recover_lock:
            if self._recovered_tasks and not force:
                return {"resumed": 0, "completed": 0, "failed": 0, "cleaned": 0}
            self._recovered_tasks = True
        try:
            return self.handler.recover_pending_tasks(self._make_recovery_reply_fn)
        except Exception:
            LOG.exception("重啟恢復離線任務異常")
            return {"resumed": 0, "completed": 0, "failed": 0, "cleaned": 0}

    def _send_reply_with_replace(self, chat_type: str, target_id: str, bot_reply: BotReply,
                                 *, msg_id: str | None = None, event_id: str | None = None) -> dict[str, Any]:
        """發送回覆；若為可替換面板且啟用 replace_previous，則在發送新頁後自動撤回 2 分鐘內的舊面板消息。"""
        panel_key = f"{chat_type}:{target_id}:{bot_reply.replace_key}" if bot_reply.replace_key else ""
        prev_entry: tuple[str, float] | None = None
        if panel_key and self.config.keyboard.replace_previous:
            prev_entry = self._panel_messages.get(panel_key)

        if chat_type == "group":
            resp = self.client.reply_group(
                target_id, bot_reply.text, msg_id=msg_id, event_id=event_id, keyboard=bot_reply.keyboard,
            )
        elif chat_type == "c2c":
            resp = self.client.reply_c2c(
                target_id, bot_reply.text, msg_id=msg_id, event_id=event_id, keyboard=bot_reply.keyboard,
            )
        else:
            resp = self.client.reply_channel(
                target_id, bot_reply.text, msg_id=msg_id, keyboard=bot_reply.keyboard,
            )

        new_msg_id = str((resp or {}).get("id") or "")
        now = time.monotonic()
        if prev_entry is not None:
            old_msg_id, old_ts = prev_entry
            if old_msg_id and old_msg_id != new_msg_id and (now - old_ts) < 115.0:
                if chat_type == "group":
                    self.client.recall_group_message(target_id, old_msg_id)
                elif chat_type == "c2c":
                    self.client.recall_c2c_message(target_id, old_msg_id)

        if panel_key and new_msg_id:
            self._panel_messages.set(panel_key, (new_msg_id, now))
        return resp

    def notify_update_if_needed(self) -> None:
        if not self.notifier:
            return
        try:
            self.notifier.notify_if_updated(force=False)
        except Exception:
            LOG.exception("發送啟動更新提醒異常")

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
                mentioned_ids = [
                    str(m.get("member_openid") or m.get("id") or "")
                    for m in (d.get("mentions") or [])
                    if isinstance(m, dict) and not m.get("is_you") and (m.get("member_openid") or m.get("id"))
                ]
                session_key = f"group:{group_openid}:{member_openid}"
                ctx = CommandContext(user_id=member_openid, group_id=group_openid, mentioned_ids=mentioned_ids, msg_id=msg_id)
                LOG.info("收到群消息 [%s] group=%s user=%s content=%r", event_type, group_openid, member_openid, content)
                reply_fn = lambda text, gid=group_openid, mid=(msg_id or None): self.client.reply_group(gid, text, msg_id=mid)
                bot_reply = self.handler.handle_command_reply(session_key, content, reply_fn=reply_fn, ctx=ctx)
                self._send_reply_with_replace("group", group_openid, bot_reply, msg_id=(msg_id or None))

            elif event_type == "C2C_MESSAGE_CREATE":
                user_openid = str(author.get("user_openid") or author.get("id") or "")
                if not user_openid:
                    return
                session_key = f"c2c:{user_openid}"
                ctx = CommandContext(user_id=user_openid, msg_id=msg_id)
                LOG.info("收到單聊消息 user=%s content=%r", user_openid, content)
                reply_fn = lambda text, uid=user_openid, mid=(msg_id or None): self.client.reply_c2c(uid, text, msg_id=mid)
                bot_reply = self.handler.handle_command_reply(session_key, content, reply_fn=reply_fn, ctx=ctx)
                self._send_reply_with_replace("c2c", user_openid, bot_reply, msg_id=(msg_id or None))

            elif event_type == "AT_MESSAGE_CREATE":
                channel_id = str(d.get("channel_id", ""))
                user_id = str(author.get("id", ""))
                if not channel_id:
                    return
                session_key = f"channel:{channel_id}:{user_id}"
                ctx = CommandContext(user_id=user_id, channel_id=channel_id, msg_id=msg_id)
                LOG.info("收到頻道@消息 channel=%s user=%s content=%r", channel_id, user_id, content)
                reply_fn = lambda text, cid=channel_id, mid=(msg_id or None): self.client.reply_channel(cid, text, msg_id=mid)
                bot_reply = self.handler.handle_command_reply(session_key, content, reply_fn=reply_fn, ctx=ctx)
                self._send_reply_with_replace("channel", channel_id, bot_reply, msg_id=(msg_id or None))

            elif event_type == "INTERACTION_CREATE":
                interaction_id = str(d.get("id") or "")
                data_obj = d.get("data") or {}
                resolved = data_obj.get("resolved") or {}
                button_data = str(
                    resolved.get("button_data")
                    or data_obj.get("button_data")
                    or resolved.get("button_id")
                    or ""
                ).strip()
                if interaction_id:
                    try:
                        self.client.ack_interaction(interaction_id, code=0)
                    except Exception as exc:
                        LOG.warning("響應 INTERACTION_CREATE 失敗 (id=%s): %s", interaction_id, exc)
                if not button_data:
                    return
                group_openid = str(d.get("group_openid") or "")
                user_openid = str(d.get("group_member_openid") or d.get("user_openid") or "")
                channel_id = str(d.get("channel_id") or "")
                chat_type = int(d.get("chat_type") or 0)
                if group_openid or chat_type == 1:
                    if not group_openid:
                        return
                    session_key = f"group:{group_openid}:{user_openid}"
                    ctx = CommandContext(user_id=user_openid, group_id=group_openid)
                    LOG.info("收到群按鈕回調 group=%s user=%s data=%r", group_openid, user_openid, button_data)
                    reply_fn = lambda text, gid=group_openid, eid=(interaction_id or None): self.client.reply_group(gid, text, event_id=eid)
                    bot_reply = self.handler.handle_command_reply(session_key, button_data, reply_fn=reply_fn, ctx=ctx)
                    self._send_reply_with_replace("group", group_openid, bot_reply, event_id=(interaction_id or None))
                elif user_openid or chat_type == 2:
                    if not user_openid:
                        return
                    session_key = f"c2c:{user_openid}"
                    ctx = CommandContext(user_id=user_openid)
                    LOG.info("收到單聊按鈕回調 user=%s data=%r", user_openid, button_data)
                    reply_fn = lambda text, uid=user_openid, eid=(interaction_id or None): self.client.reply_c2c(uid, text, event_id=eid)
                    bot_reply = self.handler.handle_command_reply(session_key, button_data, reply_fn=reply_fn, ctx=ctx)
                    self._send_reply_with_replace("c2c", user_openid, bot_reply, event_id=(interaction_id or None))
                elif channel_id:
                    session_key = f"channel:{channel_id}:{user_openid}"
                    ctx = CommandContext(user_id=user_openid, channel_id=channel_id)
                    reply_fn = lambda text, cid=channel_id: self.client.reply_channel(cid, text)
                    bot_reply = self.handler.handle_command_reply(session_key, button_data, reply_fn=reply_fn, ctx=ctx)
                    self._send_reply_with_replace("channel", channel_id, bot_reply)

            elif event_type == "GROUP_ADD_ROBOT":
                group_openid = str(d.get("group_openid", ""))
                if group_openid and event_id:
                    if self.whitelist and self.whitelist.enabled and not self.whitelist.is_allowed("", group_id=group_openid):
                        welcome = "大家好！我是番劇搜索機器人。本群目前尚未開啟白名單，請管理員在群內發送「@我 開啟白名單」後即可使用。"
                    else:
                        welcome = "大家好！我是番劇搜索機器人，在群裡 @我 並輸入番劇名稱即可搜索磁力鏈接（發送「@我 幫助」查看完整用法）。"
                    self.client.reply_group(group_openid, welcome, event_id=event_id)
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
            "/幫助", "/帮助", "/help", "/菜單", "/菜单", "/menu", "/指令", "/命令",
            "/下載", "/下载", "/dl",
            "/任務", "/任务", "/進度", "/进度", "/分享", "/share", "/取消", "/cancel",
            "/已下載", "/已下载", "/下載記錄", "/下载记录", "/歷史", "/历史", "/history",
            "/強制下載", "/强制下载", "/版本", "/更新日誌", "/更新日志",
            "/開啟白名單", "/开启白名单", "/關閉白名單", "/关闭白名单",
            "/白名單", "/白名单", "/加白", "/刪白", "/删白", "/我的id", "/我的ID",
            "/限額", "/限额", "/設置並發", "/设置并发", "/設置間隔", "/设置间隔",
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
                            self.app.executor.submit(self.app.notify_update_if_needed)
                            self.app.executor.submit(self.app.recover_pending_tasks)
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
                    if self.intents & INTENT_INTERACTION:
                        self.intents &= ~INTENT_INTERACTION
                        self.session_id = None
                        self.should_resume = False
                        LOG.warning("intents 包含互動事件 (1<<26) 但無權限 (code=%s)，自動移除並重試 (intents=%d)", code, self.intents)
                        continue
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
        app.executor.submit(app.notify_update_if_needed)
        app.executor.submit(app.recover_pending_tasks)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            LOG.info("正在關閉服務...")
        finally:
            server.server_close()
            app.shutdown()


if __name__ == "__main__":
    main()
