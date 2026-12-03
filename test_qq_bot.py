"""
qq_bot.py 本地端到端模擬測試：
1. 官方文檔 Ed25519 測試向量驗證（OpCode 13 回調驗證 + 公鑰派生 + 請求驗簽）
2. 啟動真實 ThreadingHTTPServer Webhook + 模擬 QQ OpenAPI 服務端
3. 測試 OpCode 13、非法簽名攔截 (401)、GROUP_AT_MESSAGE_CREATE 搜索/過濾/翻頁/#序號詳情、重複推送去重、304003 URL 未報備自動降級重試
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
import unittest
from urllib.parse import parse_qs, urlparse

import requests

from cloudreve_client import CloudreveClient, CloudreveConfig, normalize_cloudreve_uri
from mikan_spider import Bangumi, SearchResult, Torrent
from qq_bot import BotConfig, QQBotClient, QQBotSigner, QQBotWebhookApp, create_server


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
        self.reject_url_once = False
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

                if parent.reject_url_once and "magnet:?xt=" in body.get("content", ""):
                    parent.reject_url_once = False
                    self._json(200, {"err_code": 304003, "message": "URL_NOT_ALLOWED", "trace_id": "tr_1"})
                    return

                parent.sent_messages.append((self.path, body))
                parent.event.set()
                self._json(200, {"id": f"MSG_{len(parent.sent_messages)}", "timestamp": "2026-12-01T17:45:00+08:00"})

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
