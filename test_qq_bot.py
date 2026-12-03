"""
qq_bot.py 本地端到端模擬測試：
1. 官方文檔 Ed25519 測試向量驗證（OpCode 13 回調驗證 + 公鑰派生 + 請求驗簽）
2. 啟動真實 ThreadingHTTPServer Webhook + 模擬 QQ OpenAPI 服務端
3. 測試 OpCode 13、非法簽名攔截 (401)、GROUP_AT_MESSAGE_CREATE 搜索/過濾/翻頁/#序號詳情、重複推送去重、304003 URL 未報備自動降級重試
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlparse

import requests

from cloudreve_client import CloudreveClient, CloudreveConfig, normalize_cloudreve_uri
from mikan_spider import Bangumi, SearchResult, Torrent, filter_by_episode, match_episode, match_subtitle
from qq_bot import (
    AnimeBotHandler,
    BotConfig,
    BuildInfo,
    CommandContext,
    DownloadHistoryStore,
    DownloadRecord,
    KeyboardConfig,
    PendingTask,
    PendingTaskStore,
    QQBotClient,
    QQBotSigner,
    QQBotWebhookApp,
    TaskLimitsConfig,
    TaskQuotaManager,
    UpdateNotifier,
    UpdateNotifyConfig,
    WhitelistManager,
    create_server,
)


class FakeSpider:
    def search(self, keyword: str) -> SearchResult:
        torrents = [
            Torrent(
                title=f"[喵萌奶茶屋] {keyword} [0{i}][1080p][簡日雙語]",
                size="650.0MB",
                pub_date=f"2026/10/0{i} 22:00",
                torrent_url=f"https://mikanani.me/Download/{i:040x}.torrent",
                magnet=f"magnet:?xt=urn:btih:{i:040x}&tr=http://tracker.example.com/announce",
                info_hash=f"{i:040x}",
            )
            for i in range(1, 8)
        ]
        torrents.append(
            Torrent(
                title=f"[LoliHouse] {keyword} [01-12 合集][1080p][繁日]",
                size="8.5GB",
                pub_date="2026/11/01 12:00",
                info_hash="f" * 40,
                magnet="magnet:?xt=urn:btih:" + ("f" * 40),
            )
        )
        return SearchResult(
            keyword=keyword,
            bangumis=[Bangumi(id=3821, title=f"{keyword} 第二季", url="https://mikanani.me/Home/Bangumi/3821")],
            torrents=torrents,
        )

    def search_episode(self, keyword: str, episode: int, include_batch: bool = True) -> SearchResult:
        res = self.search(keyword)
        return SearchResult(keyword, res.bangumis, filter_by_episode(res.torrents, episode, include_batch=include_batch))

    def bangumi_subgroups(self, bangumi_id: int) -> list[dict]:
        return [{"id": 233, "name": "喵萌奶茶屋"}, {"id": 223, "name": "LoliHouse"}]

    def bangumi_torrents(self, bangumi_id: int, subgroup_id: int | None = None) -> list[Torrent]:
        return [
            Torrent(
                title=f"[Sub#{subgroup_id or 0}] 番劇#{bangumi_id} [01][1080p]",
                size="512.0MB",
                pub_date="2026/11/20 20:00",
                info_hash="a" * 40,
                magnet="magnet:?xt=urn:btih:" + ("a" * 40),
            )
        ]


class MockQQPlatform:
    """模擬 QQ 開放平台的 getAppAccessToken 與發消息接口。"""

    def __init__(self) -> None:
        self.token_calls = 0
        self.sent_messages: list[tuple[str, dict]] = []
        self.acked_interactions: list[tuple[str, dict]] = []
        self.recalled_messages: list[str] = []
        self.reject_url_once = False
        self.reject_markdown_code = 0
        self.markdown_reject_calls = 0
        self.event = threading.Event()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/app/getAppAccessToken":
                    parent.token_calls += 1
                    self._json(200, {"access_token": "MOCK_TOKEN_123", "expires_in": "7200"})
                    return

                auth = self.headers.get("Authorization", "")
                if auth != "QQBot MOCK_TOKEN_123":
                    self._json(401, {"err_code": 11243, "message": "invalid token"})
                    return

                if parent.reject_markdown_code and body.get("msg_type") == 2:
                    parent.markdown_reject_calls += 1
                    self._json(200, {
                        "err_code": parent.reject_markdown_code,
                        "message": "no markdown permission",
                        "trace_id": "tr_md",
                    })
                    return

                if parent.reject_url_once and "magnet:?xt=" in body.get("content", ""):
                    parent.reject_url_once = False
                    self._json(200, {"err_code": 304003, "message": "URL_NOT_ALLOWED", "trace_id": "tr_1"})
                    return

                parent.sent_messages.append((self.path, body))
                parent.event.set()
                self._json(200, {"id": f"MSG_{len(parent.sent_messages)}", "timestamp": "2026-12-01T17:45:00+08:00"})

            def do_PUT(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                auth = self.headers.get("Authorization", "")
                if auth != "QQBot MOCK_TOKEN_123":
                    self._json(401, {"err_code": 11243, "message": "invalid token"})
                    return
                if self.path.startswith("/interactions/"):
                    iid = self.path.rsplit("/", 1)[-1]
                    parent.acked_interactions.append((iid, body))
                    self._json(200, {})
                    return
                self._json(404, {"err_code": 404, "message": "not found"})

            def do_DELETE(self) -> None:
                auth = self.headers.get("Authorization", "")
                if auth != "QQBot MOCK_TOKEN_123":
                    self._json(401, {"err_code": 11243, "message": "invalid token"})
                    return
                parent.recalled_messages.append(self.path)
                self._json(200, {})

            def _json(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class QQBotWebhookTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_qq = MockQQPlatform()
        self.app_id = "11111111"
        self.secret = "DG5g3B4j9X2KOErG"

        cfg = BotConfig(
            app_id=self.app_id,
            app_secret=self.secret,
            host="127.0.0.1",
            port=0,
            webhook_path="/webhook",
            page_size=3,
            workers=2,
            whitelist_enabled=False,
            update_notify=UpdateNotifyConfig(enabled=False, state_file=""),
            download_history_file="",
            pending_tasks_file="",
            keyboard=KeyboardConfig(enabled=False, replace_previous=False),
        )
        base = f"http://127.0.0.1:{self.mock_qq.port}"
        client = QQBotClient(
            self.app_id,
            self.secret,
            api_base=base,
            token_url=f"{base}/app/getAppAccessToken",
        )
        self.bot_app = QQBotWebhookApp(cfg, client=client, spider=FakeSpider())
        self.bot_server = create_server(self.bot_app)
        self.bot_port = self.bot_server.server_address[1]
        self.bot_url = f"http://127.0.0.1:{self.bot_port}/webhook"
        self.bot_thread = threading.Thread(target=self.bot_server.serve_forever, daemon=True)
        self.bot_thread.start()

    def tearDown(self) -> None:
        self.bot_server.shutdown()
        self.bot_server.server_close()
        self.bot_app.shutdown()
        self.mock_qq.close()

    def _post_signed_event(self, payload: dict, ts: str = "1725442341") -> requests.Response:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        sig = self.bot_app.signer.sign_body(ts, raw)
        return requests.post(
            self.bot_url,
            data=raw,
            headers={
                "Content-Type": "application/json",
                "X-Signature-Timestamp": ts,
                "X-Signature-Ed25519": sig,
            },
            timeout=5,
        )

    def test_01_official_ed25519_vectors(self) -> None:
        # 向量1：官方 OpCode 13 回調地址驗證示例
        s1 = QQBotSigner("DG5g3B4j9X2KOErG")
        res = s1.sign_callback_validation("1725442341", "Arq0D5A61EgUu4OxUvOp")
        self.assertEqual(
            res["signature"],
            "87befc99c42c651b3aac0278e71ada338433ae26fcb24307bdc5ad38c1adc2d01bcfcadc0842edac85e85205028a1132afe09280305f13aa6909ffc2d652c706",
        )
        # 向量2：官方 sign.html 公鑰派生字節完全一致
        s2 = QQBotSigner("naOC0ocQE3shWLAfffVLB1rhYPG7")
        expected_pub = bytes([
            215, 195, 98, 254, 120, 174, 248, 31, 242, 50, 135, 180, 147, 98, 139, 93,
            176, 42, 60, 79, 227, 11, 33, 94, 77, 25, 96, 155, 93, 118, 103, 58,
        ])
        self.assertEqual(s2.public_key_bytes, expected_pub)

    def test_02_op13_callback_validation_and_401_reject(self) -> None:
        # 無簽名頭的官方 OpCode 13 回調地址驗證請求
        r = requests.post(
            self.bot_url,
            json={"op": 13, "d": {"plain_token": "Arq0D5A61EgUu4OxUvOp", "event_ts": "1725442341"}},
            headers={"User-Agent": "QQBot-Callback", "X-Bot-Appid": self.app_id},
            timeout=5,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(
            r.json()["signature"],
            "87befc99c42c651b3aac0278e71ada338433ae26fcb24307bdc5ad38c1adc2d01bcfcadc0842edac85e85205028a1132afe09280305f13aa6909ffc2d652c706",
        )

        # 偽造簽名的普通事件必須被 401 攔截
        r_bad = requests.post(
            self.bot_url,
            json={"op": 0, "t": "GROUP_AT_MESSAGE_CREATE", "d": {"id": "m1"}},
            headers={"X-Signature-Timestamp": "1725442341", "X-Signature-Ed25519": "00" * 64},
            timeout=5,
        )
        self.assertEqual(r_bad.status_code, 401)

    def test_03_group_at_search_pagination_dedup_and_fallback(self) -> None:
        # 1. 群內 @機器人 搜索 + 過濾 (-合集)
        self.mock_qq.event.clear()
        ev1 = {
            "id": "EV_1",
            "op": 0,
            "s": 1,
            "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "ROBOT1.0_MSG_001",
                "group_openid": "GROUP_OPENID_ABC",
                "content": " 搜 葬送的芙莉蓮 +1080 -合集 ",
                "author": {"id": "USER_1", "member_openid": "MEMBER_1"},
            },
        }
        r1 = self._post_signed_event(ev1)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json(), {"op": 12})
        self.assertTrue(self.mock_qq.event.wait(timeout=5))

        path, msg_body = self.mock_qq.sent_messages[-1]
        self.assertEqual(path, "/v2/groups/GROUP_OPENID_ABC/messages")
        self.assertEqual(msg_body["msg_id"], "ROBOT1.0_MSG_001")
        self.assertEqual(msg_body["msg_seq"], 1)
        self.assertIn("共 7 條，第 1/3 頁", msg_body["content"])
        self.assertIn("magnet:?xt=urn:btih:0000000000000000000000000000000000000001", msg_body["content"])
        self.assertNotIn("tracker.example.com", msg_body["content"])

        # 2. 重複推送同一 msg_id，應自動去重不再發送
        r_dup = self._post_signed_event(ev1)
        self.assertEqual(r_dup.status_code, 200)
        time.sleep(0.15)
        self.assertEqual(len(self.mock_qq.sent_messages), 1)

        # 3. 群內翻頁「下一頁」，並模擬觸發一次 304003 URL 未報備自動降級為 BTIH
        self.mock_qq.reject_url_once = True
        self.mock_qq.event.clear()
        ev2 = {
            "id": "EV_2",
            "op": 0,
            "s": 2,
            "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "ROBOT1.0_MSG_002",
                "group_openid": "GROUP_OPENID_ABC",
                "content": " 下一頁 ",
                "author": {"id": "USER_1", "member_openid": "MEMBER_1"},
            },
        }
        r2 = self._post_signed_event(ev2)
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(self.mock_qq.event.wait(timeout=5))

        _, msg2 = self.mock_qq.sent_messages[-1]
        self.assertEqual(msg2["msg_id"], "ROBOT1.0_MSG_002")
        # 第一次 msg_seq=1 觸發 304003，重試時自動遞增為 msg_seq=2
        self.assertEqual(msg2["msg_seq"], 2)
        self.assertIn("第 2/3 頁", msg2["content"])
        self.assertIn("BTIH: 0000000000000000000000000000000000000004", msg2["content"])

        # 4. 查詢單條詳情「#2」
        self.mock_qq.event.clear()
        ev3 = {
            "id": "EV_3",
            "op": 0,
            "s": 3,
            "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "ROBOT1.0_MSG_003",
                "group_openid": "GROUP_OPENID_ABC",
                "content": " #2 ",
                "author": {"id": "USER_1", "member_openid": "MEMBER_1"},
            },
        }
        self._post_signed_event(ev3)
        self.assertTrue(self.mock_qq.event.wait(timeout=5))
        _, msg3 = self.mock_qq.sent_messages[-1]
        self.assertIn("[2] [喵萌奶茶屋] 葬送的芙莉蓮 [02]", msg3["content"])

        # access_token 應被緩存複用，只請求過 1 次
        self.assertEqual(self.mock_qq.token_calls, 1)


class MockCloudreveServer:
    """模擬 Cloudreve v4 社群版 API（登錄、建目錄、離線下載、輪詢完成、建立分享）。"""

    def __init__(self) -> None:
        self.created_folders: set[str] = set()
        self.existing_files: set[str] = set()
        self.tasks: dict[str, dict] = {}
        self.poll_count = 0
        self.shares: list[dict] = []
        self.canceled: list[str] = []

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, obj: dict, code: int = 200) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict:
                n = int(self.headers.get("Content-Length", "0") or 0)
                return json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != "Bearer CR_ACCESS_TOKEN":
                    self._json({"code": 401, "msg": "unauthorized"}, 401)
                    return False
                return True

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                body = self._read_json()
                if path == "/api/v4/session/token":
                    self._json({
                        "code": 0,
                        "msg": "",
                        "data": {
                            "user": {"id": "lpua", "email": body.get("email")},
                            "token": {
                                "access_token": "CR_ACCESS_TOKEN",
                                "refresh_token": "CR_REFRESH_TOKEN",
                                "access_expires": "2099-01-01T00:00:00+08:00",
                                "refresh_expires": "2099-06-01T00:00:00+08:00",
                            },
                        },
                    })
                    return
                if not self._check_auth():
                    return
                if path == "/api/v4/file/create":
                    uri = body["uri"]
                    parent.created_folders.add(uri)
                    parent.existing_files.add(uri)
                    self._json({"code": 0, "msg": "", "data": {"uri": uri}})
                elif path == "/api/v4/workflow/download":
                    dst = body["dst"]
                    src = body["src"][0]
                    assert "tr=" not in src.lower(), f"magnet tr= should have been stripped: {src}"
                    tid = "agr0hj"
                    folder_name = "[喵萌奶茶屋] 葬送的芙莉蓮 [01][1080p][簡日雙語].mkv"
                    task_obj = {
                        "id": tid,
                        "status": "queued",
                        "type": "remote_download",
                        "summary": {
                            "phase": "monitor",
                            "props": {
                                "dst": dst,
                                "src_str": src,
                                "download": {
                                    "name": folder_name,
                                    "total": 681574400,
                                    "downloaded": 104857600,
                                    "download_speed": 10485760,
                                    "files": [
                                        {"index": 1, "name": folder_name, "size": 681574400, "progress": 0.2, "selected": True}
                                    ],
                                },
                            },
                        },
                    }
                    parent.tasks[tid] = task_obj
                    self._json({"code": 0, "msg": "", "data": [task_obj]})
                else:
                    self._json({"code": 404, "msg": "not found"}, 404)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)
                if not self._check_auth():
                    return
                if path == "/api/v4/file/info":
                    uri = (qs.get("uri") or [""])[0]
                    if uri in parent.existing_files:
                        self._json({"code": 0, "msg": "", "data": {"uri": uri}})
                    else:
                        self._json({"code": 40004, "msg": "file not found"})
                elif path == "/api/v4/workflow":
                    cat = (qs.get("category") or [""])[0]
                    page_size = int((qs.get("page_size") or ["0"])[0])
                    assert 10 <= page_size <= 100, f"invalid page_size={page_size}"
                    parent.poll_count += 1
                    # 第二次輪詢起自動標記下載完成並將目標文件入庫
                    if parent.poll_count >= 2 and "agr0hj" in parent.tasks:
                        t = parent.tasks["agr0hj"]
                        t["status"] = "completed"
                        dl = t["summary"]["props"]["download"]
                        dl["downloaded"] = dl["total"]
                        dl["files"][0]["progress"] = 1
                        from cloudreve_client import join_cloudreve_uri
                        parent.existing_files.add(join_cloudreve_uri(t["summary"]["props"]["dst"], dl["name"]))
                    items = []
                    for t in parent.tasks.values():
                        if cat == "downloading" and t["status"] in ("queued", "processing", "suspending"):
                            items.append(t)
                        elif cat == "downloaded" and t["status"] in ("completed", "error", "canceled"):
                            items.append(t)
                    self._json({"code": 0, "msg": "", "data": {"tasks": items}})
                else:
                    self._json({"code": 404, "msg": "not found"}, 404)

            def do_PUT(self) -> None:
                path = urlparse(self.path).path
                body = self._read_json()
                if not self._check_auth():
                    return
                if path == "/api/v4/share":
                    parent.shares.append(body)
                    self._json({"code": 0, "msg": "", "data": "https://pan.example.com/s/g2guA"})
                else:
                    self._json({"code": 404, "msg": "not found"}, 404)

            def do_DELETE(self) -> None:
                path = urlparse(self.path).path
                if not self._check_auth():
                    return
                if path.startswith("/api/v4/workflow/download/"):
                    tid = path.rsplit("/", 1)[-1]
                    parent.canceled.append(tid)
                    self._json({"code": 0, "msg": "", "data": None})
                else:
                    self._json({"code": 404, "msg": "not found"}, 404)

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class CloudreveIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_qq = MockQQPlatform()
        self.mock_cr = MockCloudreveServer()
        cr_cfg = CloudreveConfig(
            enabled=True,
            base_url=f"http://127.0.0.1:{self.mock_cr.port}",
            email="bot@example.com",
            password="secret",
            dst_uri=normalize_cloudreve_uri("cloudreve://anime"),
            poll_interval=1,
            watch_timeout=30,
        )
        # 直接繞過 poll_interval>=5 限制加快單元測試速度
        cr_cfg.poll_interval = 0.2  # type: ignore[assignment]
        self.cr_client = CloudreveClient(cr_cfg)

        bot_cfg = BotConfig(
            app_id="11111111",
            app_secret="DG5g3B4j9X2KOErG",
            host="127.0.0.1",
            port=0,
            webhook_path="/webhook",
            page_size=3,
            workers=2,
            whitelist_enabled=False,
            task_limits=TaskLimitsConfig(max_concurrent_per_group=0, submit_interval_seconds=0, limits_file=""),
            update_notify=UpdateNotifyConfig(enabled=False, state_file=""),
            download_history_file="",
            pending_tasks_file="",
            keyboard=KeyboardConfig(enabled=False, replace_previous=False),
            cloudreve=cr_cfg,
        )
        qq_base = f"http://127.0.0.1:{self.mock_qq.port}"
        qq_client = QQBotClient("11111111", "DG5g3B4j9X2KOErG", api_base=qq_base, token_url=f"{qq_base}/app/getAppAccessToken")
        self.bot_app = QQBotWebhookApp(bot_cfg, client=qq_client, spider=FakeSpider(), cloudreve=self.cr_client)
        self.bot_server = create_server(self.bot_app)
        self.bot_url = f"http://127.0.0.1:{self.bot_server.server_address[1]}/webhook"
        self.bot_thread = threading.Thread(target=self.bot_server.serve_forever, daemon=True)
        self.bot_thread.start()

    def tearDown(self) -> None:
        self.bot_server.shutdown()
        self.bot_server.server_close()
        self.bot_app.shutdown()
        self.mock_cr.close()
        self.mock_qq.close()

    def _post_event(self, ev: dict) -> requests.Response:
        raw = json.dumps(ev, ensure_ascii=False).encode("utf-8")
        ts = "1725442341"
        sig = self.bot_app.signer.sign_body(ts, raw)
        return requests.post(
            self.bot_url,
            data=raw,
            headers={"Content-Type": "application/json", "X-Signature-Timestamp": ts, "X-Signature-Ed25519": sig},
            timeout=5,
        )

    def test_04_cloudreve_download_auto_share_and_task_commands(self) -> None:
        self.assertEqual(normalize_cloudreve_uri("cloudreve://anime"), "cloudreve://my/anime")
        self.assertEqual(normalize_cloudreve_uri("cloudreve://my/anime/"), "cloudreve://my/anime")

        # 1. 先搜索番劇
        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_1", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "MSG_SEARCH_1", "group_openid": "GRP_1",
                "content": " 葬送的芙莉蓮 ", "author": {"member_openid": "MEM_1"},
            },
        })
        self.assertTrue(self.mock_qq.event.wait(timeout=5))

        # 2. 發送「下載 #1」提交 Cloudreve 離線下載，驗證立即回覆 + 自動監控完成後回傳分享鏈接
        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_2", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "MSG_DL_1", "group_openid": "GRP_1",
                "content": " 下載 #1 ", "author": {"member_openid": "MEM_1"},
            },
        })
        # 等待兩條回覆：第1條為已提交確認 (msg_seq=1)，第2條為下載完成自動分享 (msg_seq=2)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            dl_msgs = [m for _, m in self.mock_qq.sent_messages if m.get("msg_id") == "MSG_DL_1"]
            if len(dl_msgs) >= 2:
                break
            time.sleep(0.1)

        dl_msgs = [m for _, m in self.mock_qq.sent_messages if m.get("msg_id") == "MSG_DL_1"]
        self.assertEqual(len(dl_msgs), 2, f"期望收到提交確認+完成分享共2條回覆，實際: {dl_msgs}")
        self.assertIn("cloudreve://my/anime", dl_msgs[0]["content"])
        self.assertIn("agr0hj", dl_msgs[0]["content"])
        self.assertEqual(dl_msgs[0]["msg_seq"], 1)

        self.assertIn("離線下載完成", dl_msgs[1]["content"])
        self.assertIn("https://pan.example.com/s/g2guA", dl_msgs[1]["content"])
        self.assertEqual(dl_msgs[1]["msg_seq"], 2)
        self.assertIn("cloudreve://my/anime", self.mock_cr.created_folders)
        self.assertEqual(len(self.mock_cr.shares), 1)
        self.assertTrue(self.mock_cr.shares[0]["uri"].startswith("cloudreve://my/anime/"))

        # 自動完成分享後應已記入該群的下載歷史，後續再搜「葬送的芙莉蓮」會直接顯示已有分享鏈接
        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_HIST_1", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": "MSG_SEARCH_AFTER_DL", "group_openid": "GRP_1",
                "content": " 葬送的芙莉蓮 ", "author": {"member_openid": "MEM_2"},
            },
        })
        self.assertTrue(self.mock_qq.event.wait(timeout=5))
        after_content = self.mock_qq.sent_messages[-1][1]["content"]
        self.assertIn("本群已下載", after_content)
        self.assertIn("https://pan.example.com/s/g2guA", after_content)

        # 3. 查詢「任務」與手動「分享 agr0hj」以及「取消 agr0hj」
        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_3", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {"id": "MSG_TASK_1", "group_openid": "GRP_1", "content": " 任務 ", "author": {"member_openid": "MEM_1"}},
        })
        self.assertTrue(self.mock_qq.event.wait(timeout=5))
        self.assertIn("agr0hj", self.mock_qq.sent_messages[-1][1]["content"])

        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_4", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {"id": "MSG_SHARE_1", "group_openid": "GRP_1", "content": " 分享 agr0hj ", "author": {"member_openid": "MEM_1"}},
        })
        self.assertTrue(self.mock_qq.event.wait(timeout=5))
        self.assertIn("https://pan.example.com/s/g2guA", self.mock_qq.sent_messages[-1][1]["content"])

        self.mock_qq.event.clear()
        self._post_event({
            "id": "EV_CR_5", "op": 0, "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {"id": "MSG_CANCEL_1", "group_openid": "GRP_1", "content": " 取消 agr0hj ", "author": {"member_openid": "MEM_1"}},
        })
        self.assertTrue(self.mock_qq.event.wait(timeout=5))
        self.assertEqual(self.mock_cr.canceled, ["agr0hj"])


class WhitelistTest(unittest.TestCase):
    def test_05_whitelist_admin_group_user_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            wl_path = Path(tmpdir) / "whitelist.json"
            admin_id = "ADMIN_OPENID_TEST_001"
            user_id = "USER_OPENID_TEST_002"
            group_id = "GROUP_OPENID_TEST_999"

            wl = WhitelistManager(enabled=True, admin_ids=[admin_id], storage_path=wl_path)
            handler = AnimeBotHandler(FakeSpider(), page_size=3, whitelist=wl)

            user_ctx = CommandContext(user_id=user_id, group_id=group_id)
            admin_ctx = CommandContext(user_id=admin_id, group_id=group_id)

            # 1. 未开启白名单前，普通成员被拦截，但可查询「我的ID」
            r_blocked = handler.handle_command("s1", "葬送的芙莉莲", ctx=user_ctx)
            self.assertIn("尚未開啟白名單權限", r_blocked)

            r_id = handler.handle_command("s1", "我的ID", ctx=user_ctx)
            self.assertIn(user_id, r_id)
            self.assertIn(group_id, r_id)

            # 2. 非管理员尝试开启白名单应被拒绝
            r_denied = handler.handle_command("s1", "开启白名单", ctx=user_ctx)
            self.assertIn("僅管理員", r_denied)

            # 3. 管理员开启本群白名单（不区分大小写）
            r_on = handler.handle_command(
                "s_adm", "开启白名单",
                ctx=CommandContext(user_id=admin_id.lower(), group_id=group_id),
            )
            self.assertIn("已開啟本群白名單", r_on)
            self.assertTrue(wl_path.is_file())

            # 4. 开启后普通成员可正常搜索
            r_ok = handler.handle_command("s1", "葬送的芙莉莲", ctx=user_ctx)
            self.assertIn("共 8 條", r_ok)

            # 5. 重载持久化文件后白名单依然生效
            wl_reloaded = WhitelistManager(enabled=True, admin_ids=[admin_id], storage_path=wl_path)
            self.assertTrue(wl_reloaded.is_allowed(user_id, group_id=group_id))

            # 6. 管理员关闭本群白名单后，普通成员再次被拦截
            r_off = handler.handle_command("s_adm", "关闭白名单", ctx=admin_ctx)
            self.assertIn("已關閉本群白名單", r_off)
            self.assertIn("尚未開啟白名單權限", handler.handle_command("s1", "葬送的芙莉莲", ctx=user_ctx))

            # 7. 管理员通过 @某人 或 ID 单独加白用户，再删白
            r_add = handler.handle_command(
                "s_adm", "加白",
                ctx=CommandContext(user_id=admin_id, group_id=group_id, mentioned_ids=[user_id]),
            )
            self.assertIn(user_id, r_add)
            self.assertIn("共 8 條", handler.handle_command("s1", "葬送的芙莉莲", ctx=user_ctx))

            r_list = handler.handle_command("s_adm", "白名单", ctx=admin_ctx)
            self.assertIn(user_id, r_list)

            r_del = handler.handle_command("s_adm", f"删白 {user_id}", ctx=admin_ctx)
            self.assertIn("已從白名單移除用戶", r_del)
            self.assertIn("尚未開啟白名單權限", handler.handle_command("s1", "葬送的芙莉莲", ctx=user_ctx))


class _StubCloudreve:
    def __init__(self) -> None:
        self.config = CloudreveConfig(enabled=True, base_url="https://pan.example.com", dst_uri="cloudreve://my/anime")
        self.running: list[dict] = []
        self.fail_next = False
        self._n = 0

    def list_tasks(self, category: str = "downloading", page_size: int = 20) -> list[dict]:
        return list(self.running) if category == "downloading" else []

    def create_remote_download(self, magnet_or_url: str, dst_uri: str | None = None) -> dict:
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("mock submit failure")
        self._n += 1
        t = {"id": f"T{self._n}", "status": "queued"}
        self.running.append(t)
        return t

    def cancel_download(self, task_id: str) -> None:
        self.running = [t for t in self.running if t["id"] != task_id]


class TaskQuotaTest(unittest.TestCase):
    def test_06_group_concurrency_interval_admin_commands_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lim_path = Path(tmpdir) / "task_limits.json"
            admin_id = "ADMIN_QUOTA_01"
            user_id = "USER_QUOTA_02"
            group_a = "GROUP_A"
            group_b = "GROUP_B"

            wl = WhitelistManager(enabled=True, admin_ids=[admin_id], storage_path=None, initial_groups=[group_a, group_b])
            quota = TaskQuotaManager(
                TaskLimitsConfig(max_concurrent_per_group=1, submit_interval_seconds=60, admin_bypass=True, limits_file=str(lim_path))
            )
            stub_cr = _StubCloudreve()
            handler = AnimeBotHandler(FakeSpider(), page_size=3, cloudreve=stub_cr, whitelist=wl, quota=quota)  # type: ignore[arg-type]

            u_a = CommandContext(user_id=user_id, group_id=group_a)
            u_b = CommandContext(user_id=user_id, group_id=group_b)
            adm_a = CommandContext(user_id=admin_id, group_id=group_a)

            # 1. 非管理员无法修改限额，但可查看当前限额
            self.assertIn("僅管理員", handler.handle_command("s", "设置并发 5", ctx=u_a))
            self.assertIn("同時最多 1 個", handler.handle_command("s", "限额", ctx=u_a))

            # 2. 提交失败时应回滚槽位与冷却时间，不影响下次正常提交
            stub_cr.fail_next = True
            self.assertIn("失敗", handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "1" * 40, ctx=u_a))

            # 3. 首次提交成功（占用 group_a 的 1/1 并发与 60s 冷却）
            r1 = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "1" * 40, ctx=u_a)
            self.assertIn("任務 ID：T1", r1)

            # 4. 立刻再提交被提交冷却拦截
            r_cd = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "2" * 40, ctx=u_a)
            self.assertIn("提交過於頻繁", r_cd)

            # 5. group_b 互不影响，可正常提交
            r_b = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "3" * 40, ctx=u_b)
            self.assertIn("任務 ID：T2", r_b)

            # 6. 管理员将 group_a 冷却改为 0 秒、并发保持 1，测试并发上限拦截与取消后释放
            self.assertIn("無間隔", handler.handle_command("s", "设置间隔 0", ctx=adm_a))
            r_conc = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "4" * 40, ctx=u_a)
            self.assertIn("已達同時任務上限", r_conc)

            # 管理员受 admin_bypass=True 保护，可直接提交
            r_adm = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "5" * 40, ctx=adm_a)
            self.assertIn("任務 ID：T3", r_adm)

            # 取消 T1 与 T3 后，group_a 恢复空槽位，普通成员可再次提交
            handler.handle_command("s", "取消 T1", ctx=u_a)
            handler.handle_command("s", "取消 T3", ctx=adm_a)
            r_after = handler.handle_command("s", "下载 magnet:?xt=urn:btih:" + "6" * 40, ctx=u_a)
            self.assertIn("任務 ID：T4", r_after)

            # 7. 管理员调整全局与本群限额并验证重启持久化
            self.assertIn("已更新全局默認限額", handler.handle_command("s", "限额 全局 4 15", ctx=adm_a))
            self.assertIn("已更新本群限額", handler.handle_command("s", "限额 2 45", ctx=adm_a))

            reloaded = TaskQuotaManager(TaskLimitsConfig(limits_file=str(lim_path)))
            self.assertEqual(reloaded.get_limits(group_b)[:2], (4, 15))
            self.assertEqual(reloaded.get_limits(group_a), (2, 45, True))

            # 重置本群覆盖后恢复全局默认 (4, 15)
            self.assertIn("已重置本群自定義限額", handler.handle_command("s", "限额 重置", ctx=adm_a))
            reloaded2 = TaskQuotaManager(TaskLimitsConfig(limits_file=str(lim_path)))
            self.assertEqual(reloaded2.get_limits(group_a), (4, 15, False))

    def test_07_help_menu_role_aware_and_submenus(self) -> None:
        wl = WhitelistManager(enabled=True, admin_ids=["ADM_1"], storage_path=None)
        handler = AnimeBotHandler(FakeSpider(), page_size=3, cloudreve=_StubCloudreve(), whitelist=wl)  # type: ignore[arg-type]

        # 未授权群成员发送「菜单」仍可看到菜单与未授权提示，且不显示管理员指令
        u_ctx = CommandContext(user_id="USER_1", group_id="GRP_UNAUTH")
        menu_u = handler.handle_command("s", "菜单", ctx=u_ctx)
        self.assertIn("指令菜單", menu_u)
        self.assertIn("尚未開啟白名單", menu_u)
        self.assertNotIn("管理員指令", menu_u)

        # 管理员发送「帮助」显示管理员专属区块
        a_ctx = CommandContext(user_id="ADM_1", group_id="GRP_UNAUTH")
        menu_a = handler.handle_command("s", "帮助", ctx=a_ctx)
        self.assertIn("管理員指令", menu_a)
        self.assertNotIn("尚未開啟白名單", menu_a)

        # 分类子菜单
        self.assertIn("番劇搜索指令詳解", handler.handle_command("s", "帮助 搜索", ctx=u_ctx))
        self.assertIn("網盤離線下載指令詳解", handler.handle_command("s", "菜单 下载", ctx=u_ctx))
        self.assertIn("管理員專屬指令詳解", handler.handle_command("s", "help admin", ctx=a_ctx))

    def test_08_episode_matching_and_search_commands(self) -> None:
        # 1. 精确单集匹配 vs 区间合集匹配 vs 干扰数字排除
        self.assertEqual(match_episode("【喵萌奶茶屋】★01月新番★[葬送的芙莉莲][05][1080p][简日双语]", 5), 2)
        self.assertEqual(match_episode("【喵萌奶茶屋】★01月新番★[葬送的芙莉莲][05][1080p][简日双语]", 1), 0)
        self.assertEqual(match_episode("[LoliHouse] Sousou no Frieren - 05v2 [WebRip 1080p HEVC-10bit AAC]", 5), 2)
        self.assertEqual(match_episode("[LoliHouse] Sousou no Frieren - 05v2 [WebRip 1080p HEVC-10bit AAC]", 10), 0)
        self.assertEqual(match_episode("葬送的芙莉莲 S02E03 1080p OPUS 2.0", 3), 2)
        self.assertEqual(match_episode("葬送的芙莉莲 S02E03 1080p OPUS 2.0", 2), 0)
        self.assertEqual(match_episode("[7³ACG] 葬送的芙莉莲 S01 | 01-28+SPx11 [BDrip 1080p x265 OPUS 2.0]", 5), 1)
        self.assertEqual(match_episode("[7³ACG] 葬送的芙莉莲 S01 | 01-28+SPx11 [BDrip 1080p x265 OPUS 2.0]", 2), 1)
        self.assertEqual(match_episode("[7³ACG] 葬送的芙莉莲 S01 | 01-28+SPx11 [BDrip 1080p x265 OPUS 2.0]", 1080), 0)

        # 2. 机器人指令：番名+集数、无空格紧贴、ep格式、搜索后单独发集数切换、番剧ID+集数
        handler = AnimeBotHandler(FakeSpider(), page_size=5)
        r1 = handler.handle_command("ep_sess", "葬送的芙莉莲 第5集")
        self.assertIn("葬送的芙莉莲 第5集", r1)
        # 单集 [05] 应排在 [01-12 合集] 前面
        self.assertLess(r1.index("[05]"), r1.index("合集"))

        r2 = handler.handle_command("ep_sess", "葬送的芙莉莲第4集 -合集")
        self.assertIn("葬送的芙莉莲 第4集", r2)
        self.assertIn("共 1 條", r2)
        self.assertIn("[04]", r2)
        self.assertNotIn("LoliHouse", r2)

        # 基于当前会话直接发「ep3」切换集数
        r3 = handler.handle_command("ep_sess", "ep3 -合集")
        self.assertIn("葬送的芙莉莲 第3集", r3)
        self.assertIn("[03]", r3)

        # 番剧 ID + 集数
        r4 = handler.handle_command("ep_sess", "番剧 3821 第1集")
        self.assertIn("番劇#3821 第1集", r4)
        self.assertIn("[01]", r4)

    def test_09_update_notifier_restart_dedup_and_commands(self) -> None:
        class _StubQQClient:
            def __init__(self) -> None:
                self.group_msgs: list[tuple[str, str]] = []
                self.c2c_msgs: list[tuple[str, str]] = []

            def reply_group(self, gid: str, text: str, **kwargs) -> dict:
                self.group_msgs.append((gid, text))
                return {"id": "OK"}

            def reply_c2c(self, uid: str, text: str, **kwargs) -> dict:
                self.c2c_msgs.append((uid, text))
                return {"id": "OK"}

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "last_notified_commit.json"
            wl = WhitelistManager(enabled=True, admin_ids=["ADM_1"], storage_path=None, initial_groups=["GRP_WL_1"])
            stub_qq = _StubQQClient()
            cfg = UpdateNotifyConfig(enabled=True, notify_whitelisted_groups=True, state_file=str(state_path))

            # 1. 首次启动（Commit v1）：应自动推送到白名单群并保存状态
            info_v1 = BuildInfo(sha="1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", message="feat: add episode search", committed_at="2026-12-03T19:45:00+08:00")
            notifier1 = UpdateNotifier(cfg, stub_qq, whitelist=wl, build_info=info_v1)  # type: ignore[arg-type]
            sent, _ = notifier1.notify_if_updated()
            self.assertTrue(sent)
            self.assertEqual(len(stub_qq.group_msgs), 1)
            self.assertEqual(stub_qq.group_msgs[0][0], "GRP_WL_1")
            self.assertIn("1111111", stub_qq.group_msgs[0][1])
            self.assertIn("feat: add episode search", stub_qq.group_msgs[0][1])

            # 2. 同版本重启（仍是 Commit v1）：不应重复推送
            notifier1_again = UpdateNotifier(cfg, stub_qq, whitelist=wl, build_info=info_v1)  # type: ignore[arg-type]
            sent2, _ = notifier1_again.notify_if_updated()
            self.assertFalse(sent2)
            self.assertEqual(len(stub_qq.group_msgs), 1)

            # 3. 更新为新版本（Commit v2）后重启：应推送新版本更新内容
            info_v2 = BuildInfo(sha="2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", message="feat: add update notifier", committed_at="2026-12-03T19:50:00+08:00")
            notifier2 = UpdateNotifier(cfg, stub_qq, whitelist=wl, build_info=info_v2)  # type: ignore[arg-type]
            sent3, _ = notifier2.notify_if_updated()
            self.assertTrue(sent3)
            self.assertEqual(len(stub_qq.group_msgs), 2)
            self.assertIn("2222222", stub_qq.group_msgs[1][1])
            self.assertIn("feat: add update notifier", stub_qq.group_msgs[1][1])

            # 4. 指令测试：普通成员可查「版本」但不能「推送更新提醒」；管理员可手动触发
            handler = AnimeBotHandler(FakeSpider(), whitelist=wl, notifier=notifier2)
            u_ctx = CommandContext(user_id="USER_1", group_id="GRP_WL_1")
            a_ctx = CommandContext(user_id="ADM_1", group_id="GRP_WL_1")
            self.assertIn("2222222", handler.handle_command("s", "版本", ctx=u_ctx))
            self.assertIn("僅管理員", handler.handle_command("s", "推送更新提醒", ctx=u_ctx))
            self.assertIn("已推送更新提醒", handler.handle_command("s", "推送更新提醒", ctx=a_ctx))
            self.assertEqual(len(stub_qq.group_msgs), 3)

    def test_10_subtitle_chs_cht_filtering_and_switching(self) -> None:
        # 1. 简繁标签识别与误匹配防护
        self.assertTrue(match_subtitle("[喵萌奶茶屋][葬送的芙莉莲][05][简日双语]", "chs"))
        self.assertFalse(match_subtitle("[喵萌奶茶屋][葬送的芙莉莲][05][简日双语]", "cht"))
        self.assertTrue(match_subtitle("[Nekomoe kissaten][05][JPTC][1080p]", "cht"))
        self.assertFalse(match_subtitle("[Nekomoe kissaten][05][JPTC][1080p]", "chs"))
        self.assertTrue(match_subtitle("[爱恋字幕社][05][GB][MP4]", "chs"))
        self.assertTrue(match_subtitle("[7³ACG] 葬送的芙莉莲 [简繁字幕]", "chs"))
        self.assertTrue(match_subtitle("[7³ACG] 葬送的芙莉莲 [简繁字幕]", "cht"))
        # 文件大小 48GB 不应被误判为 GB 简体标签
        self.assertFalse(match_subtitle("[RAW] Anime BDRip 48GB 1080p", "chs"))

        # 2. 机器人指令：内联简繁搜索 + 会话内即时切换 繁体 <-> 简体 <-> 全部字幕
        handler = AnimeBotHandler(FakeSpider(), page_size=10)
        r_all = handler.handle_command("sub_sess", "葬送的芙莉莲")
        self.assertIn("共 8 條", r_all)

        # FakeSpider 中 7 条为「簡日雙語」，1 条为「繁日」
        r_cht = handler.handle_command("sub_sess", "繁体")
        self.assertIn("[繁體]", r_cht)
        self.assertIn("共 1 條", r_cht)
        self.assertIn("LoliHouse", r_cht)

        # 从「繁体」直接切回「简体」，应基于原始结果筛选出 7 条而非交集为空
        r_chs = handler.handle_command("sub_sess", "简体")
        self.assertIn("[簡體]", r_chs)
        self.assertIn("共 7 條", r_chs)
        self.assertNotIn("LoliHouse", r_chs)

        # 发送「全部字幕」恢复全部 8 条
        r_reset = handler.handle_command("sub_sess", "全部字幕")
        self.assertIn("共 8 條", r_reset)

        # 组合搜索：番名 + 集数 + 简体
        r_combo = handler.handle_command("sub_sess", "葬送的芙莉莲 第5集 简体")
        self.assertIn("第5集 [簡體]", r_combo)
        self.assertIn("共 1 條", r_combo)
        self.assertIn("[05]", r_combo)


class DownloadHistoryTest(unittest.TestCase):
    def test_11_group_download_history_search_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_path = Path(tmpdir) / "download_history.json"
            store = DownloadHistoryStore(hist_path)
            ep1_hash = f"{1:040x}"
            share_url = "https://pan.example.com/s/frieren01"

            # 1. 記錄 GROUP_A 的下載與分享並驗證持久化重載
            store.record(DownloadRecord(
                scope_id="GROUP_A",
                title="[喵萌奶茶屋] 葬送的芙莉莲 [01][1080p][簡日雙語]",
                keyword="葬送的芙莉莲",
                info_hash=ep1_hash,
                task_id="T_OLD_1",
                target_name="[喵萌奶茶屋] 葬送的芙莉莲 [01][1080p][簡日雙語].mkv",
                target_uri="cloudreve://my/anime/[喵萌奶茶屋] 葬送的芙莉莲 [01][1080p][簡日雙語].mkv",
                share_url=share_url,
                downloaded_by="USER_A1",
            ))
            self.assertTrue(hist_path.is_file())

            reloaded = DownloadHistoryStore(hist_path)
            found = reloaded.find_by_hash("GROUP_A", ep1_hash)
            self.assertIsNotNone(found)
            assert found is not None
            self.assertEqual(found.share_url, share_url)

            stub_cr = _StubCloudreve()
            handler = AnimeBotHandler(FakeSpider(), page_size=5, cloudreve=stub_cr, history=reloaded)  # type: ignore[arg-type]
            ctx_a = CommandContext(user_id="USER_A2", group_id="GROUP_A")
            ctx_b = CommandContext(user_id="USER_B1", group_id="GROUP_B")

            # 2. 本群搜索番劇時，頂部與對應條目均直接顯示已有分享鏈接
            r_search_a = handler.handle_command("s_a", "葬送的芙莉莲", ctx=ctx_a)
            self.assertIn("📦 本群已下載", r_search_a)
            self.assertIn(f"✅ 本群已有分享：{share_url}", r_search_a)

            # 按集數與簡體篩選也能命中對應記錄，不匹配的集數/繁體則不誤顯示
            r_ep1 = handler.handle_command("s_a", "葬送的芙莉莲 第1集", ctx=ctx_a)
            self.assertIn("📦 本群已下載", r_ep1)
            self.assertIn(share_url, r_ep1)

            r_chs = handler.handle_command("s_a", "葬送的芙莉莲 简体", ctx=ctx_a)
            self.assertIn("📦 本群已下載", r_chs)
            self.assertIn(share_url, r_chs)

            r_ep5 = handler.handle_command("s_a", "葬送的芙莉莲 第5集", ctx=ctx_a)
            self.assertNotIn("📦 本群已下載", r_ep5)
            self.assertNotIn(share_url, r_ep5)

            r_cht = handler.handle_command("s_a", "葬送的芙莉莲 繁体", ctx=ctx_a)
            self.assertNotIn("📦 本群已下載", r_cht)
            self.assertNotIn(share_url, r_cht)

            # 3. 群組隔離：GROUP_B 搜索不會看到 GROUP_A 的分享記錄
            r_search_b = handler.handle_command("s_b", "葬送的芙莉莲", ctx=ctx_b)
            self.assertNotIn("📦 本群已下載", r_search_b)
            self.assertNotIn(share_url, r_search_b)

            # 4. 本群重複「下載 #1」直接秒回已有分享，不重複觸發 Cloudreve 下載；「強制下載 #1」則真正提交新任務
            handler.handle_command("s_a", "葬送的芙莉莲", ctx=ctx_a)
            r_dup_dl = handler.handle_command("s_a", "下载 #1", ctx=ctx_a)
            self.assertIn("本群已下載過該資源", r_dup_dl)
            self.assertIn(share_url, r_dup_dl)
            self.assertEqual(stub_cr._n, 0)

            r_force_dl = handler.handle_command("s_a", "强制下载 #1", ctx=ctx_a)
            self.assertIn("任務 ID：T1", r_force_dl)
            self.assertEqual(stub_cr._n, 1)

            # 5. 「已下載」與「已下載 番名 集數」直接檢索本群歷史
            r_hist_list = handler.handle_command("s_a", "已下载", ctx=ctx_a)
            self.assertIn(share_url, r_hist_list)
            self.assertIn("葬送的芙莉莲", r_hist_list)

            r_hist_q = handler.handle_command("s_a", "已下载 芙莉莲 第1集", ctx=ctx_a)
            self.assertIn(share_url, r_hist_q)

            r_hist_b = handler.handle_command("s_b", "已下载", ctx=ctx_b)
            self.assertIn("暫無已下載的番劇記錄", r_hist_b)

    def test_12_download_progress_display_and_task_detail(self) -> None:
        class _ProgressStubCloudreve:
            def __init__(self) -> None:
                self.config = CloudreveConfig(enabled=True, base_url="https://pan.example.com", dst_uri="cloudreve://my/anime")
                self.active: list[dict] = []
                self.done: list[dict] = []
                self.progress_map: dict[str, dict] = {}

            def list_tasks(self, category: str = "downloading", page_size: int = 20) -> list[dict]:
                return list(self.active) if category == "downloading" else list(self.done)

            def get_task(self, task_id: str) -> dict | None:
                for t in self.active + self.done:
                    if t.get("id") == task_id:
                        return t
                return None

            def get_task_progress(self, task_id: str) -> dict:
                return dict(self.progress_map.get(task_id) or {})

        stub = _ProgressStubCloudreve()
        # 刻意以亂序放入 4 種進行中狀態：排隊、暫停、轉存、下載中
        stub.active = [
            {
                "id": "q_1",
                "status": "queued",
                "summary": {"phase": "", "props": {"dst": "cloudreve://my/anime", "src_str": "magnet:?xt=urn:btih:" + "9" * 40, "download": {}}},
            },
            {
                "id": "sus_1",
                "status": "suspending",
                "summary": {"phase": "monitor", "props": {"dst": "cloudreve://my/anime", "download": {"name": "暫停番劇.mkv", "total": 100 * 1024 * 1024, "downloaded": 10 * 1024 * 1024, "download_speed": 0}}},
            },
            {
                "id": "tr_1",
                "status": "processing",
                "summary": {"phase": "transfer", "props": {"dst": "cloudreve://my/anime", "download": {"name": "轉存番劇 [02].mkv", "total": 500 * 1024 * 1024, "downloaded": 500 * 1024 * 1024, "download_speed": 0}}},
            },
            {
                "id": "dl_1",
                "status": "processing",
                "summary": {
                    "phase": "monitor",
                    "props": {
                        "dst": "cloudreve://my/anime",
                        "download": {
                            "name": "[喵萌奶茶屋] 葬送的芙莉蓮 [01-02]",
                            "total": 1000 * 1024 * 1024,
                            "downloaded": 500 * 1024 * 1024,
                            "download_speed": 10 * 1024 * 1024,
                            "files": [
                                {"name": "01.mkv", "size": 500 * 1024 * 1024, "progress": 1.0, "selected": True},
                                {"name": "02.mkv", "size": 500 * 1024 * 1024, "progress": 0.0, "selected": True},
                            ],
                        },
                    },
                },
            },
        ]
        stub.done = [
            {
                "id": "done_1",
                "status": "completed",
                "summary": {"phase": "", "props": {"dst": "cloudreve://my/anime", "download": {"name": "已完成番劇.mkv", "total": 600 * 1024 * 1024, "downloaded": 600 * 1024 * 1024}}},
            },
            {
                "id": "err_1",
                "status": "error",
                "error": "tracker timeout",
                "summary": {"phase": "", "props": {"dst": "cloudreve://my/anime", "download": {"name": "失敗番劇.mkv"}}},
            },
        ]
        stub.progress_map["tr_1"] = {"upload": {"current": 60, "total": 100}}

        quota = TaskQuotaManager(TaskLimitsConfig(max_concurrent_per_group=3, submit_interval_seconds=0, limits_file=""))
        ok, _, lease = quota.acquire_slot("GRP_PROGRESS")
        self.assertTrue(ok and lease is not None)
        assert lease is not None
        quota.commit_slot("GRP_PROGRESS", lease[0], "dl_1")

        handler = AnimeBotHandler(FakeSpider(), cloudreve=stub, quota=quota)  # type: ignore[arg-type]
        # 驗證提交時緩存的友好名稱可覆蓋排隊中的原始 magnet 串
        handler._task_titles.set("q_1", "[LoliHouse] 排隊中的新番 [03]")

        ctx = CommandContext(user_id="U1", group_id="GRP_PROGRESS")
        out = handler.handle_command("p_sess", "进度", ctx=ctx)

        # 1. 總覽與狀態分組統計
        self.assertIn("離線下載進度總覽", out)
        self.assertIn("剩餘未完成：4 個", out)
        self.assertIn("下載中 1", out)
        self.assertIn("轉存中 1", out)
        self.assertIn("排隊/解析 1", out)
        self.assertIn("暫停 1", out)
        self.assertIn("總速度 10.0MB/s", out)
        self.assertIn("本群配額：進行中 1/3（還可提交 2 個）", out)

        # 2. 優先順序與各狀態展示細節
        self.assertLess(out.index("ID: dl_1"), out.index("ID: tr_1"))
        self.assertLess(out.index("ID: tr_1"), out.index("ID: q_1"))
        self.assertLess(out.index("ID: q_1"), out.index("ID: sus_1"))
        self.assertIn("[本群] ｜ ID: dl_1", out)
        self.assertIn("[█████░░░░░] 50.0%", out)
        self.assertIn("剩餘 500.0MB", out)
        self.assertIn("預計剩餘 50秒", out)
        self.assertIn("文件 1/2", out)
        self.assertIn("正在寫入網盤（轉存 60.0%）", out)
        self.assertIn("[LoliHouse] 排隊中的新番 [03]", out)
        self.assertNotIn("magnet:?xt=urn:btih:9999", out)
        self.assertIn("✅ [done_1]", out)
        self.assertIn("❌ [err_1]", out)
        self.assertIn("tracker timeout", out)

        # 3. 單任務詳情查詢「進度 dl_1」與「任務 done_1」
        detail_dl = handler.handle_command("p_sess", "进度 dl_1", ctx=ctx)
        self.assertIn("任務進度詳情 [dl_1]", detail_dl)
        self.assertIn("[█████░░░░░] 50.0%", detail_dl)
        self.assertIn("文件進度 (1/2)", detail_dl)
        self.assertIn("01.mkv", detail_dl)
        self.assertIn("取消 dl_1", detail_dl)

        detail_done = handler.handle_command("p_sess", "任务 done_1", ctx=ctx)
        self.assertIn("任務進度詳情 [done_1]", detail_done)
        self.assertIn("已完成", detail_done)
        self.assertIn("分享 done_1", detail_done)

        # 4. 空閒隊列顯示
        stub.active = []
        idle_out = handler.handle_command("p_sess", "任务", ctx=ctx)
        self.assertIn("當前無剩餘未完成任務", idle_out)
        self.assertIn("本群配額：進行中 0/3（還可提交 3 個）", idle_out)

    def test_13_qq_keyboard_pagination_buttons_and_fallback(self) -> None:
        mock_qq = MockQQPlatform()
        try:
            base = f"http://127.0.0.1:{mock_qq.port}"
            kb_cfg = KeyboardConfig(enabled=True, auto_enter=True, fallback_cooldown_seconds=600)
            client = QQBotClient(
                "11111111", "DG5g3B4j9X2KOErG",
                api_base=base, token_url=f"{base}/app/getAppAccessToken",
                keyboard_config=kb_cfg,
            )
            stub_cr = _StubCloudreve()
            handler = AnimeBotHandler(FakeSpider(), page_size=3, cloudreve=stub_cr, keyboard_config=kb_cfg)  # type: ignore[arg-type]

            # 1. 第 1 頁：應生成「下一頁 (2/3)」、簡繁切換與快捷下載 #1~#3 按鈕，並以 msg_type=2 發送
            ctx_u1 = CommandContext(user_id="U_SEARCHER", group_id="GRP_KB")
            r1 = handler.handle_command_reply("group:GRP_KB:U_SEARCHER", "葬送的芙莉莲", ctx=ctx_u1)
            self.assertIsNotNone(r1.keyboard)
            assert r1.keyboard is not None
            rows1 = r1.keyboard["content"]["rows"]
            self.assertEqual([b["action"]["data"] for b in rows1[0]["buttons"]], ["p2"])
            self.assertEqual([b["action"]["data"] for b in rows1[1]["buttons"]], ["簡體", "繁體", "全部字幕"])
            self.assertEqual([b["action"]["data"] for b in rows1[2]["buttons"]], ["下載 #1", "下載 #2", "下載 #3"])
            self.assertTrue(all(b["action"]["type"] == 2 and b["action"]["enter"] is True for b in rows1[0]["buttons"]))
            self.assertTrue(all(b["action"]["unsupport_tips"] for b in rows1[0]["buttons"]))

            client.reply_group("GRP_KB", r1.text, msg_id="M_KB_1", keyboard=r1.keyboard)
            _, sent1 = mock_qq.sent_messages[-1]
            self.assertEqual(sent1["msg_type"], 2)
            self.assertNotIn("content", sent1)
            self.assertIn("第 1/3 頁", sent1["markdown"]["content"])
            self.assertEqual(sent1["keyboard"]["content"]["rows"][0]["buttons"][0]["action"]["data"], "p2")

            # 2. 同群另一位成員點擊「下一頁 (p2)」可透過群共享會話翻到第 2 頁，同時擁有上一頁(p1)與下一頁(p3)
            ctx_u2 = CommandContext(user_id="U_OTHER", group_id="GRP_KB")
            r2 = handler.handle_command_reply("group:GRP_KB:U_OTHER", "p2", ctx=ctx_u2)
            self.assertIn("第 2/3 頁", r2.text)
            assert r2.keyboard is not None
            self.assertEqual([b["action"]["data"] for b in r2.keyboard["content"]["rows"][0]["buttons"]], ["p1", "p3"])

            # 第 3 頁（末頁）顯示「上一頁 (p2)」與「回首頁 (p1)」
            r3 = handler.handle_command_reply("group:GRP_KB:U_OTHER", "p3", ctx=ctx_u2)
            self.assertIn("第 3/3 頁", r3.text)
            assert r3.keyboard is not None
            self.assertEqual([b["action"]["data"] for b in r3.keyboard["content"]["rows"][0]["buttons"]], ["p2", "p1"])

            # 3. 模板模式（markdown_template_id + keyboard_template_id）正確組裝並將 \n 轉 \r
            tpl_client = QQBotClient(
                "11111111", "DG5g3B4j9X2KOErG",
                api_base=base, token_url=f"{base}/app/getAppAccessToken",
                keyboard_config=KeyboardConfig(
                    enabled=True, markdown_template_id="MD_TPL_100",
                    markdown_template_param="body", keyboard_template_id="KB_TPL_200",
                ),
            )
            tpl_client.reply_group("GRP_KB", "line1\nline2", msg_id="M_KB_TPL", keyboard=r1.keyboard)
            _, sent_tpl = mock_qq.sent_messages[-1]
            self.assertEqual(sent_tpl["msg_type"], 2)
            self.assertEqual(sent_tpl["markdown"]["custom_template_id"], "MD_TPL_100")
            self.assertEqual(sent_tpl["markdown"]["params"], [{"key": "body", "values": ["line1\rline2"]}])
            self.assertEqual(sent_tpl["keyboard"], {"id": "KB_TPL_200"})

            # 4. 無權限錯誤 (304036) 自動無縫降級為純文本 msg_type=0，並進入冷卻期避免後續浪費 msg_seq
            mock_qq.reject_markdown_code = 304036
            mock_qq.markdown_reject_calls = 0
            client.reply_group("GRP_KB", r2.text, msg_id="M_KB_FALLBACK", keyboard=r2.keyboard)
            self.assertEqual(mock_qq.markdown_reject_calls, 1)
            _, sent_fb = mock_qq.sent_messages[-1]
            self.assertEqual(sent_fb["msg_type"], 0)
            self.assertEqual(sent_fb["msg_seq"], 2)
            self.assertIn("第 2/3 頁", sent_fb["content"])

            # 冷卻期內下一條直接發純文本，不再觸發 304036
            client.reply_group("GRP_KB", r3.text, msg_id="M_KB_AFTER_CD", keyboard=r3.keyboard)
            self.assertEqual(mock_qq.markdown_reject_calls, 1)
            _, sent_cd = mock_qq.sent_messages[-1]
            self.assertEqual(sent_cd["msg_type"], 0)
            self.assertEqual(sent_cd["msg_seq"], 1)
        finally:
            mock_qq.close()

    def test_14_panel_auto_recall_replace_and_interaction_callback(self) -> None:
        mock_qq = MockQQPlatform()
        try:
            base = f"http://127.0.0.1:{mock_qq.port}"
            cfg = BotConfig(
                app_id="11111111",
                app_secret="DG5g3B4j9X2KOErG",
                page_size=3,
                workers=2,
                whitelist_enabled=False,
                update_notify=UpdateNotifyConfig(enabled=False, state_file=""),
                download_history_file="",
                pending_tasks_file="",
                keyboard=KeyboardConfig(enabled=True, interaction_mode="callback", replace_previous=True),
            )
            client = QQBotClient("11111111", "DG5g3B4j9X2KOErG", api_base=base, token_url=f"{base}/app/getAppAccessToken")
            app = QQBotWebhookApp(cfg, client=client, spider=FakeSpider())
            try:
                # 1. 發起搜索（下發第 1 頁 MSG_1，按鈕為回調型 action.type=1）
                app._process_event("GROUP_AT_MESSAGE_CREATE", {
                    "id": "IN_MSG_1",
                    "group_openid": "GRP_REP",
                    "content": " 葬送的芙莉莲 ",
                    "author": {"member_openid": "U1"},
                }, "EV_1")
                self.assertEqual(len(mock_qq.sent_messages), 1)
                _, m1 = mock_qq.sent_messages[-1]
                self.assertEqual(m1["msg_type"], 2)
                btn_next = m1["keyboard"]["content"]["rows"][0]["buttons"][0]
                self.assertEqual(btn_next["action"]["type"], 1)
                self.assertNotIn("enter", btn_next["action"])
                self.assertEqual(btn_next["action"]["data"], "p2")
                self.assertEqual(mock_qq.recalled_messages, [])

                # 2. 點擊按鈕觸發 INTERACTION_CREATE (p2)：必須回執 PUT /interactions/INT_001，發新頁 MSG_2 並自動撤回舊頁 MSG_1
                app._process_event("INTERACTION_CREATE", {
                    "id": "INT_001",
                    "chat_type": 1,
                    "group_openid": "GRP_REP",
                    "group_member_openid": "U2",
                    "data": {"resolved": {"button_data": "p2", "button_id": "next_2"}},
                }, "EV_INT_1")
                self.assertEqual(mock_qq.acked_interactions, [("INT_001", {"code": 0})])
                self.assertEqual(len(mock_qq.sent_messages), 2)
                _, m2 = mock_qq.sent_messages[-1]
                self.assertEqual(m2["event_id"], "INT_001")
                self.assertIn("第 2/3 頁", m2["markdown"]["content"])
                self.assertEqual(mock_qq.recalled_messages, ["/v2/groups/GRP_REP/messages/MSG_1"])

                # 3. 再次點擊 p3：應自動撤回 MSG_2
                app._process_event("INTERACTION_CREATE", {
                    "id": "INT_002",
                    "chat_type": 1,
                    "group_openid": "GRP_REP",
                    "group_member_openid": "U2",
                    "data": {"resolved": {"button_data": "p3", "button_id": "next_3"}},
                }, "EV_INT_2")
                self.assertEqual(mock_qq.recalled_messages, [
                    "/v2/groups/GRP_REP/messages/MSG_1",
                    "/v2/groups/GRP_REP/messages/MSG_2",
                ])
            finally:
                app.shutdown()
        finally:
            mock_qq.close()

    def test_15_restart_pending_task_recovery_resumed_and_completed(self) -> None:
        mock_qq = MockQQPlatform()
        mock_cr = MockCloudreveServer()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                pending_path = Path(tmpdir) / "pending_tasks.json"
                history_path = Path(tmpdir) / "download_history.json"

                cr_cfg = CloudreveConfig(
                    enabled=True,
                    base_url=f"http://127.0.0.1:{mock_cr.port}",
                    email="bot@example.com",
                    password="secret",
                    dst_uri="cloudreve://my/anime",
                    poll_interval=1,
                    watch_timeout=30,
                )
                cr_cfg.poll_interval = 0.2  # type: ignore[assignment]

                # 場景 A：重啟前有一個仍在下載中的任務 agr0hj 持久化在 pending_tasks.json
                cr_client = CloudreveClient(cr_cfg)
                cr_client.create_remote_download("magnet:?xt=urn:btih:" + "1" * 40)
                pre_store = PendingTaskStore(pending_path)
                pre_store.upsert(PendingTask(
                    task_id="agr0hj",
                    title="[喵萌奶茶屋] 葬送的芙莉蓮 [01][1080p][簡日雙語]",
                    scope_id="GRP_REC",
                    chat_type="group",
                    target_id="GRP_REC",
                    msg_id="MSG_BEFORE_RESTART",
                    info_hash="1" * 40,
                    search_keyword="葬送的芙莉蓮",
                    user_id="U_REC",
                    created_at=time.time(),
                ))

                # 模擬重啟：建立全新 QQBotWebhookApp 並執行 recover_pending_tasks()
                qq_base = f"http://127.0.0.1:{mock_qq.port}"
                bot_cfg = BotConfig(
                    app_id="11111111",
                    app_secret="DG5g3B4j9X2KOErG",
                    whitelist_enabled=False,
                    task_limits=TaskLimitsConfig(max_concurrent_per_group=2, submit_interval_seconds=0, limits_file=""),
                    update_notify=UpdateNotifyConfig(enabled=False, state_file=""),
                    download_history_file=str(history_path),
                    pending_tasks_file=str(pending_path),
                    keyboard=KeyboardConfig(enabled=False, replace_previous=False),
                    cloudreve=cr_cfg,
                )
                qq_client = QQBotClient("11111111", "DG5g3B4j9X2KOErG", api_base=qq_base, token_url=f"{qq_base}/app/getAppAccessToken")
                app1 = QQBotWebhookApp(bot_cfg, client=qq_client, spider=FakeSpider(), cloudreve=cr_client)
                try:
                    stats = app1.recover_pending_tasks()
                    self.assertEqual(stats["resumed"], 1)
                    # 重啟後群並發槽位與友好標題已恢復
                    self.assertIn("agr0hj", app1.quota.get_scope_task_ids("GRP_REC"))
                    self.assertEqual(app1.handler._task_titles.get("agr0hj"), "[喵萌奶茶屋] 葬送的芙莉蓮 [01][1080p][簡日雙語]")

                    # 等待恢復後的監控線程在下次輪詢完成下載、回傳分享鏈接並清理 pending_tasks.json
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not mock_qq.sent_messages:
                        time.sleep(0.1)
                    self.assertEqual(len(mock_qq.sent_messages), 1)
                    _, msg_done = mock_qq.sent_messages[-1]
                    self.assertEqual(msg_done["msg_id"], "MSG_BEFORE_RESTART")
                    self.assertEqual(msg_done["msg_seq"], 2)  # 避開重啟前的 msg_seq=1
                    self.assertIn("https://pan.example.com/s/g2guA", msg_done["content"])

                    # 已寫入群下載歷史，並從 pending_tasks.json 移除且釋放群配額
                    hist_reloaded = DownloadHistoryStore(history_path)
                    self.assertIsNotNone(hist_reloaded.find_by_hash("GRP_REC", "1" * 40))
                    self.assertEqual(PendingTaskStore(pending_path).list_all(), [])
                    self.assertEqual(app1.quota.get_scope_task_ids("GRP_REC"), set())
                finally:
                    app1.shutdown()

                # 場景 B：停機期間任務已經完成 (agr0hj 已處於 completed) + 一個外部已刪除的失效任務 gone_old
                pre_store2 = PendingTaskStore(pending_path)
                pre_store2.upsert(PendingTask(
                    task_id="agr0hj",
                    title="[喵萌奶茶屋] 葬送的芙莉蓮 [01][1080p][簡日雙語]",
                    scope_id="GRP_REC_2",
                    chat_type="group",
                    target_id="GRP_REC_2",
                    msg_id="",
                    info_hash="2" * 40,
                    search_keyword="葬送的芙莉蓮",
                    user_id="U_REC2",
                    created_at=time.time() - 4000,
                ))
                pre_store2.upsert(PendingTask(
                    task_id="gone_old",
                    title="已消失的舊任務",
                    scope_id="GRP_REC_2",
                    chat_type="group",
                    target_id="GRP_REC_2",
                ))
                qq_client2 = QQBotClient("11111111", "DG5g3B4j9X2KOErG", api_base=qq_base, token_url=f"{qq_base}/app/getAppAccessToken")
                app2 = QQBotWebhookApp(bot_cfg, client=qq_client2, spider=FakeSpider(), cloudreve=cr_client)
                try:
                    stats2 = app2.recover_pending_tasks()
                    self.assertEqual(stats2["completed"], 1)
                    self.assertEqual(stats2["cleaned"], 1)
                    self.assertEqual(len(mock_qq.sent_messages), 2)
                    _, msg_rec_done = mock_qq.sent_messages[-1]
                    self.assertNotIn("msg_id", msg_rec_done)  # 超出 60 分鐘自動主動推送
                    self.assertIn("重啟後自動恢復檢測", msg_rec_done["content"])
                    self.assertIn("https://pan.example.com/s/g2guA", msg_rec_done["content"])
                    self.assertEqual(PendingTaskStore(pending_path).list_all(), [])
                finally:
                    app2.shutdown()
        finally:
            mock_cr.close()
            mock_qq.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
