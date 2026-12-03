# QQ 官方機器人番劇搜索與 Cloudreve v4 離線下載服務

基於 **QQ 開放平台官方 API v2**、**蜜柑計劃 (`mikanani.me`) 爬蟲** 與 **Cloudreve v4（社群版）API**，實現在 QQ 群內 `@機器人` 搜索番劇、一鍵提交 Cloudreve 離線下載到 `cloudreve://my/anime`，並在下載完成後自動建立分享鏈接回傳至群聊／私聊。

默認使用 **WebSocket 網關模式**（無需公網 IP、域名或 HTTPS 證書，本機直接啟動即可上線），同時保留 `--mode webhook` 模式供有公網 HTTPS 服務器的場景使用。

## 文件結構

- `mikan_spider.py`：蜜柑計劃番劇搜索與 RSS 解析爬蟲（亦可單獨作為命令行工具使用）
- `cloudreve_client.py`：Cloudreve v4 社群版 API 客戶端（JWT 登錄與刷新、自動建目錄、離線下載、進度輪詢、自動定位文件並生成分享鏈接）
- `qq_bot.py`：QQ 官方機器人服務端（WebSocket / Webhook 雙模式、異步爬取、指令處理與離線任務自動回報）
- `config.example.json`：配置文件範本（複製為 `config.json` 並填入憑證）
- `test_qq_bot.py`：本地端到端自動化模擬測試

---

## 快速開始

### 1. 安裝依賴

```powershell
pip install -r requirements.txt
```

### 2. 配置機器人與 Cloudreve v4 憑證

複製 `config.example.json` 為 `config.json`，填入你的 QQ 機器人憑證與 Cloudreve v4 賬號資訊：

```json
{
  "app_id": "1020xxxxxx",
  "app_secret": "你的AppSecret",
  "mode": "websocket",
  "intents": 1107296256,
  "proxy": null,
  "page_size": 5,
  "cloudreve": {
    "enabled": true,
    "base_url": "https://你的網盤域名",
    "email": "你的登錄郵箱",
    "password": "你的密碼",
    "dst_uri": "cloudreve://my/anime",
    "share_is_private": false,
    "share_password": "",
    "share_expire": 0,
    "poll_interval": 10,
    "watch_timeout": 3300
  }
}
```

> **說明**：
> - `dst_uri` 填寫 `cloudreve://anime` 或 `cloudreve://my/anime` 均可，程式會自動規範化為標準 `cloudreve://my/anime`，並在首次下載前自動建立目錄。
> - `watch_timeout` 默認 `3300` 秒（55 分鐘），確保在 QQ 官方 60 分鐘被動回覆有效期內回傳分享鏈接；超時後可手動發送 `@機器人 分享 <任務ID>` 補發。
> - 若需讓回傳的網盤分享鏈接在 QQ 內可直接點擊，請在 **QQ 開放平台 → 開發設置 → 消息 URL 白名單** 中報備你的網盤域名（未報備時程式會自動降級去掉 `https://` 以避免被 `304003` 攔截）。

### 3. 啟動機器人

```powershell
python qq_bot.py
```

看到日誌輸出 `WebSocket 鑑權成功，機器人已上線！` 即表示已成功連上 QQ 網關。

---

## Docker 部署（GitHub Actions 自動構建）

推送代碼至 `main` 分支或發布 `v*` 標籤時，[`.github/workflows/docker.yml`](.github/workflows/docker.yml) 會自動執行單元測試並構建多架構（`linux/amd64`、`linux/arm64`）鏡像推送至 GitHub Container Registry（無需額外配置 Secret）：

```bash
# 方式 1：使用 docker-compose（先準備好同目錄下的 config.json）
docker compose up -d

# 方式 2：直接拉取運行
docker run -d --name anime-download-bot --restart unless-stopped \
  -v $(pwd)/config.json:/app/config.json:ro \
  ghcr.io/whitebearovo/anime-download-bot:latest
```

---

## 群聊使用指令示例

在群內 `@機器人` 即可觸發（私聊機器人時無需 `@`）：

| 功能 | 示例 | 說明 |
|---|---|---|
| 搜索番劇 | `@機器人 葬送的芙莉蓮` | 按關鍵字搜索番劇與磁力鏈接（若本群曾下載過相關資源，頂部與列表會直接顯示已有分享鏈接） |
| **按集數與簡繁篩選** | `@機器人 葬送的芙莉蓮 第5集 簡體` / `ep05 繁體` | 精準篩選指定集數與簡體／繁體字幕（搜完後可直接發 `簡體`、`繁體`、`全部字幕` 或 `第5集` 即時切換） |
| 過濾搜索 | `@機器人 搜 葬送的芙莉蓮 第5集 +1080 +简 -合集` | `+詞` 必須包含，`-詞` 排除 |
| 翻頁瀏覽 | `@機器人 下一頁` / `@機器人 p2` 或直接點擊消息按鈕 | 瀏覽搜索結果（緩存 30 分鐘；翻頁／切換字幕／刷新進度時自動撤回 2 分鐘內的舊面板消息減少刷屏；支持指令按鈕與 `INTERACTION_CREATE` 回調按鈕，無權限時自動降級純文本） |
| 單條詳情 | `@機器人 #1` 或 `@機器人 磁力 1 2` | 查看指定序號的完整信息與 BTIH / 磁力 |
| **離線下載並自動分享** | `@機器人 下載 #1` / `強制下載 #1` / `下載 magnet:?xt=...` | 提交至 Cloudreve `cloudreve://my/anime`，完成後自動建分享鏈接回傳並記入本群歷史；未完成任務持久化至 `data/pending_tasks.json`，機器人重啟後自動恢復跟蹤與補發分享 |
| **查詢本群已下載記錄** | `@機器人 已下載` / `已下載 芙莉蓮 第5集 簡體` | 列出或搜索本群已下載過的番劇並直接給出網盤分享鏈接（持久化至 `data/download_history.json`） |
| **查詢離線任務與進度** | `@機器人 進度` / `任務` / `進度 <任務ID>` | 顯示當前剩餘任務總覽（各狀態數量、總速度、總剩餘量、本群配額）、進度條與預計剩餘耗時，或查看單任務文件明細 |
| **手動生成分享** | `@機器人 分享 <任務ID>` | 為已完成的離線任務建立分享鏈接 |
| **取消離線下載** | `@機器人 取消 <任務ID>` | 取消正在進行的離線下載任務 |
| 查字幕組／按番劇抓取 | `@機器人 字幕組 3821` / `@機器人 番劇 3821 233` | 查看字幕組或按番劇 ID 透過官方 RSS 抓取 |
| 查看個人／群 ID | `@機器人 我的ID` | 任何人均可查詢自身 OpenID 與當前群 ID |
| **開啟／關閉本群白名單** | `@機器人 開啟白名單` / `關閉白名單` | **僅管理員**：開啟後本群成員方可使用機器人（持久化至 `data/whitelist.json`） |
| **管理用戶／群白名單** | `@機器人 加白 <ID或@某人>` / `刪白 <ID>` / `白名單` | **僅管理員**：新增／移除白名單用戶（或 `加白 群 <群ID>`）及查看狀態 |
| **任務並發與提交間隔** | `@機器人 限額` / `設置並發 [全局] <數>` / `設置間隔 [全局] <秒>` / `限額 [全局] <並發> <間隔>` / `限額 重置` | 查看或由**管理員**控制每個群同時最多可建任務數及兩次提交最小冷卻秒數（`0`=不限，持久化至 `data/task_limits.json`） |
| **版本與更新提醒** | `@機器人 版本` / `推送更新提醒` | 查看當前 Commit 版本與更新內容；每次新版本重啟上線後自動向白名單群推送本次 Commit 說明（持久化記錄於 `data/last_notified_commit.json` 避免重複推送） |
| 查看幫助 | `@機器人 幫助` / `菜單` | 顯示分組指令菜單（亦支持 `幫助 搜索`、`幫助 下載`、`幫助 管理`） |
