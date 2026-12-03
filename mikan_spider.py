"""
蜜柑計劃 (mikanani.me) 爬蟲
- 按關鍵字搜索番劇，列出匹配的番劇條目
- 提取資源的標題、大小、發佈時間、種子鏈接與磁力鏈接
- 支持按番劇 ID / 字幕組 ID 獲取資源，支持關鍵字過濾與導出 JSON

用法示例:
    python mikan_spider.py 葬送的芙莉蓮
    python mikan_spider.py 葬送的芙莉蓮 --include 1080 --include 简 --exclude 合集
    python mikan_spider.py --bangumi 3141 --subgroup 382 --json out.json
    python mikan_spider.py 葬送的芙莉蓮 --magnet-only > magnets.txt
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

BASE_URL = "https://mikanani.me"
MIKAN_NS = {"m": "https://mikanani.me/0.1/"}
HASH_RE = re.compile(r"([0-9a-fA-F]{40})")


@dataclass
class Bangumi:
    id: int
    title: str
    url: str
    cover: str = ""


@dataclass
class Torrent:
    title: str
    size: str = ""
    pub_date: str = ""
    torrent_url: str = ""
    magnet: str = ""
    page_url: str = ""
    info_hash: str = ""


@dataclass
class SearchResult:
    keyword: str
    bangumis: list[Bangumi] = field(default_factory=list)
    torrents: list[Torrent] = field(default_factory=list)


class MikanSpider:
    def __init__(self, base_url: str = BASE_URL, timeout: int = 20,
                 retries: int = 3, proxy: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/124.0 Safari/537.36"),
            "Accept-Language": "zh-CN,zh;q=0.9,zh-TW;q=0.8",
        })
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})

    # ------------------------------------------------------------------ HTTP
    def _get(self, path: str, params: dict | None = None) -> requests.Response:
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        last_err: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                resp = self.session.get(url, params=params, timeout=self.timeout)
                if resp.status_code == 404:
                    raise RuntimeError(f"頁面不存在 (404): {resp.url}")
                resp.raise_for_status()
                resp.encoding = "utf-8"
                return resp
            except requests.RequestException as e:
                last_err = e
                time.sleep(1.5 * attempt)
        raise RuntimeError(f"請求失敗: {url} ({last_err})")

    # --------------------------------------------------------------- helpers
    def _abs(self, href: str) -> str:
        return urljoin(self.base_url + "/", href) if href else ""

    @staticmethod
    def magnet_from_hash(info_hash: str, name: str = "") -> str:
        from urllib.parse import quote
        m = f"magnet:?xt=urn:btih:{info_hash.lower()}"
        return m + (f"&dn={quote(name)}" if name else "")

    def _fill_magnet(self, t: Torrent) -> Torrent:
        if not t.info_hash:
            src = t.magnet or t.torrent_url or t.page_url
            m = HASH_RE.search(src or "")
            if m:
                t.info_hash = m.group(1).lower()
        if not t.magnet and t.info_hash:
            t.magnet = self.magnet_from_hash(t.info_hash, t.title)
        return t

    # ------------------------------------------------------------ 解析 RSS
    def _parse_rss(self, xml_text: str) -> list[Torrent]:
        root = ET.fromstring(xml_text)
        items: list[Torrent] = []
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            page = (item.findtext("link") or "").strip()
            enc = item.find("enclosure")
            torrent_url = enc.get("url", "") if enc is not None else ""
            size, pub = "", ""
            tnode = item.find("m:torrent", MIKAN_NS)
            if tnode is not None:
                length = tnode.findtext("m:contentLength", default="", namespaces=MIKAN_NS)
                pub = tnode.findtext("m:pubDate", default="", namespaces=MIKAN_NS)
                if length.isdigit():
                    size = self._human_size(int(length))
            items.append(self._fill_magnet(Torrent(
                title=title, size=size, pub_date=pub,
                torrent_url=torrent_url, page_url=page)))
        return items

    @staticmethod
    def _human_size(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if n < 1024:
                return f"{n:.1f}{unit}"
            n /= 1024
        return f"{n:.1f}PB"

    # ----------------------------------------------------------- 解析 HTML
    def _parse_search_html(self, html: str) -> tuple[list[Bangumi], list[Torrent]]:
        soup = BeautifulSoup(html, "html.parser")

        bangumis: list[Bangumi] = []
        seen = set()
        for a in soup.select('a[href^="/Home/Bangumi/"]'):
            m = re.search(r"/Home/Bangumi/(\d+)", a["href"])
            if not m or m.group(1) in seen:
                continue
            seen.add(m.group(1))
            title_node = a.select_one(".an-text") or a
            title = (title_node.get("title") or title_node.get_text(strip=True)).strip()
            cover = ""
            img = a.select_one("[data-src]")
            if img:
                cover = self._abs(img["data-src"].split("?")[0])
            bangumis.append(Bangumi(int(m.group(1)), title,
                                    self._abs(a["href"]), cover))

        torrents: list[Torrent] = []
        for tr in soup.select("table tbody tr"):
            name_a = tr.select_one("a.magnet-link-wrap")
            if not name_a:
                continue
            tds = tr.find_all("td")
            name_td = name_a.find_parent("td")
            idx = tds.index(name_td) if name_td in tds else 0
            rest = [td.get_text(strip=True) for td in tds[idx + 1:]]
            magnet_a = tr.select_one("a.js-magnet")
            dl_a = tr.select_one('a[href$=".torrent"]')
            torrents.append(self._fill_magnet(Torrent(
                title=name_a.get_text(strip=True),
                size=rest[0] if len(rest) > 0 else "",
                pub_date=rest[1] if len(rest) > 1 else "",
                torrent_url=self._abs(dl_a["href"]) if dl_a else "",
                magnet=magnet_a.get("data-clipboard-text", "") if magnet_a else "",
                page_url=self._abs(name_a.get("href", "")),
            )))
        return bangumis, torrents

    # ---------------------------------------------------------------- APIs
    def search(self, keyword: str) -> SearchResult:
        """搜索番劇：返回匹配的番劇條目 + 資源列表（含磁力鏈接）。"""
        html = self._get("/Home/Search", {"searchstr": keyword}).text
        bangumis, torrents = self._parse_search_html(html)
        if not torrents:  # HTML 結構變化時回退到 RSS
            try:
                xml_text = self._get("/RSS/Search", {"searchstr": keyword}).text
                torrents = self._parse_rss(xml_text)
            except Exception:
                pass
        return SearchResult(keyword, bangumis, torrents)

    def bangumi_torrents(self, bangumi_id: int,
                         subgroup_id: int | None = None) -> list[Torrent]:
        """按番劇 ID（可選字幕組 ID）獲取資源列表，基於官方 RSS。"""
        params = {"bangumiId": bangumi_id}
        if subgroup_id is not None:
            params["subgroupid"] = subgroup_id
        return self._parse_rss(self._get("/RSS/Bangumi", params).text)

    def bangumi_subgroups(self, bangumi_id: int) -> list[dict]:
        """列出某番劇下的字幕組 (id, name)。"""
        soup = BeautifulSoup(self._get(f"/Home/Bangumi/{bangumi_id}").text,
                             "html.parser")
        groups, seen = [], set()
        for a in soup.select('a[href*="/Home/PublishGroup/"], .subgroup-text a'):
            m = re.search(r"/Home/PublishGroup/(\d+)", a.get("href", ""))
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                groups.append({"id": int(m.group(1)),
                               "name": a.get_text(strip=True)})
        return groups


    def search_episode(self, keyword: str, episode: int,
                       include_batch: bool = True) -> SearchResult:
        """按番劇關鍵字 + 集數搜索（自動合併「番名」與「番名 0N」查詢，確保能找到較早集數）。"""
        res = self.search(keyword)
        bangumis = list(res.bangumis)
        merged: list[Torrent] = list(res.torrents)
        seen: set[str] = {(t.info_hash or t.title) for t in merged}

        exact_hits = [t for t in merged if match_episode(t.title, episode) == 2]
        if len(exact_hits) < 5:
            ep_query = f"{keyword} {episode:02d}" if episode < 100 else f"{keyword} {episode}"
            try:
                res2 = self.search(ep_query)
                if not bangumis:
                    bangumis = list(res2.bangumis)
                for t in res2.torrents:
                    key = t.info_hash or t.title
                    if key not in seen:
                        seen.add(key)
                        merged.append(t)
            except Exception:
                pass

        filtered = filter_by_episode(merged, episode, include_batch=include_batch)
        return SearchResult(keyword, bangumis, filtered)


_EP_NOISE_PATTERNS = [
    re.compile(r"0?\d{1,2}\s*月新番", re.IGNORECASE),
    re.compile(r"(?:19|20)\d{2}[/-]\d{1,2}[/-]\d{1,2}"),
    re.compile(r"(?<!\d)(?:19|20)\d{2}(?!\d)"),
    re.compile(r"(?<!\d)(?:2160|1440|1080|720|576|480)[pi](?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z])[xh]\.?26[45](?!\d)", re.IGNORECASE),
    re.compile(r"(?<!\d)(?:8|10|12)\s*-?\s*bit(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<!\d)(?:2\.0|5\.1|7\.1)(?!\d)"),
    re.compile(r"(?<!\d)(?:24|30|60)\s*fps(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z])(?:SP|OVA|OAD)x\d+", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z])(?:hevc|avc|av1|aac|flac|opus|mp4|mkv|ass)(?!\w)", re.IGNORECASE),
]
_EP_SEASON_EP_RE = re.compile(r"(?<![A-Za-z])S\d{1,2}(?=E\d)", re.IGNORECASE)
_EP_SEASON_ONLY_RE = re.compile(r"(?<![A-Za-z])S0*\d{1,2}(?![A-Za-z0-9])", re.IGNORECASE)
_EP_RANGE_RE = re.compile(
    r"(?:^|[\[\(【（\s|第])0*(\d{1,4})\s*(?:-|~|～|至|到)\s*0*(\d{1,4})(?:[集话話回期]|(?:v\d)|\+|[\]\)】）\s|]|$)",
    re.IGNORECASE,
)
_EP_SINGLE_PATTERNS = [
    re.compile(r"第\s*0*(\d{1,4})\s*[集话話回期]"),
    re.compile(r"(?<![A-Za-z0-9])(?:EP?|#)\.?0*(\d{1,4})(?:v\d)?(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<!\d)0*(\d{1,4})\s*[集话話](?!\d)"),
    re.compile(r"[\[\(【（]\s*0*(\d{1,4})(?:v\d|END|FIN|完)?\s*[\]\)】）]", re.IGNORECASE),
    re.compile(r"(?:^|[\s\-_|/])0*(\d{1,4})(?:v\d)?(?=\s*(?:[\[\(【（]|$|END|FIN))", re.IGNORECASE),
]


def match_episode(title: str, episode: int) -> int:
    """
    判斷資源標題是否匹配指定集數：
      2 = 精確單集匹配（如 [05]、- 05 、EP05、S01E05、第5集、[05v2]）
      1 = 區間合集包含該集（如 [01-12]、[01-28]）
      0 = 不匹配
    """
    if episode < 0:
        return 0
    cleaned = title or ""
    cleaned = _EP_SEASON_EP_RE.sub(" ", cleaned)
    cleaned = _EP_SEASON_ONLY_RE.sub(" ", cleaned)
    for pat in _EP_NOISE_PATTERNS:
        cleaned = pat.sub(" ", cleaned)

    range_hit = False

    def _mask_range(m: re.Match) -> str:
        nonlocal range_hit
        start, end = int(m.group(1)), int(m.group(2))
        if start < end <= 2000:
            if start <= episode <= end:
                range_hit = True
            return " "
        return m.group(0)

    no_range = _EP_RANGE_RE.sub(_mask_range, cleaned)

    for pat in _EP_SINGLE_PATTERNS:
        for m in pat.finditer(no_range):
            if int(m.group(1)) == episode:
                return 2

    return 1 if range_hit else 0


def filter_by_episode(items: list[Torrent], episode: int,
                      include_batch: bool = True) -> list[Torrent]:
    """按集數過濾並排序：精確單集結果優先排前，包含該集的合集排後。"""
    exact: list[Torrent] = []
    batch: list[Torrent] = []
    for t in items:
        score = match_episode(t.title, episode)
        if score == 2:
            exact.append(t)
        elif score == 1 and include_batch:
            batch.append(t)
    return exact + batch


_SUB_CHS_RE = re.compile(
    r"[简簡]|(?<![A-Za-z0-9])(?:CHS|JPSC|SC|GB|ZH[-_]?CN|ZH[-_]?HANS)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_SUB_CHT_RE = re.compile(
    r"繁|(?<![A-Za-z0-9])(?:CHT|JPTC|TC|BIG5|ZH[-_]?TW|ZH[-_]?HK|ZH[-_]?HANT)(?![A-Za-z0-9])",
    re.IGNORECASE,
)

SUBTITLE_LABELS = {"chs": "簡體", "cht": "繁體"}


def normalize_subtitle(val: str) -> str | None:
    """將用戶輸入的簡繁標記歸一化為 'chs' 或 'cht'，不識別返回 None。"""
    s = (val or "").strip().lower()
    if s in ("chs", "sc", "gb", "简", "簡", "简体", "簡體", "简中", "簡中", "简日", "簡日", "简体字幕", "簡體字幕"):
        return "chs"
    if s in ("cht", "tc", "big5", "繁", "繁体", "繁體", "繁中", "繁日", "繁体字幕", "繁體字幕"):
        return "cht"
    return None


def match_subtitle(title: str, sub: str) -> bool:
    """
    判斷資源標題是否包含指定中文字幕：
      sub='chs'：匹配簡體 / 簡中 / 簡日 / 簡繁 / CHS / JPSC / SC / GB / ZH-CN
      sub='cht'：匹配繁體 / 繁中 / 繁日 / 簡繁 / CHT / JPTC / TC / BIG5 / ZH-TW / ZH-HK
    """
    norm = normalize_subtitle(sub)
    if norm == "chs":
        return bool(_SUB_CHS_RE.search(title or ""))
    if norm == "cht":
        return bool(_SUB_CHT_RE.search(title or ""))
    return True


def filter_by_subtitle(items: list[Torrent], sub: str | None) -> list[Torrent]:
    """按簡體 ('chs') 或繁體 ('cht') 篩選資源，保留原有排序。"""
    norm = normalize_subtitle(sub or "")
    if not norm:
        return list(items)
    return [t for t in items if match_subtitle(t.title, norm)]


def filter_torrents(items: list[Torrent], include: list[str],
                    exclude: list[str]) -> list[Torrent]:
    def ok(t: Torrent) -> bool:
        name = t.title.lower()
        return (all(k.lower() in name for k in include)
                and not any(k.lower() in name for k in exclude))
    return [t for t in items if ok(t)]


def main() -> None:
    p = argparse.ArgumentParser(description="蜜柑計劃番劇搜索與下載鏈接提取")
    p.add_argument("keyword", nargs="?", help="搜索關鍵字")
    p.add_argument("--bangumi", type=int, help="番劇 ID（/Home/Bangumi/<ID>）")
    p.add_argument("--subgroup", type=int, help="字幕組 ID，配合 --bangumi")
    p.add_argument("--ep", "--episode", type=int, dest="episode",
                   help="按指定集數過濾（如 --ep 5）")
    p.add_argument("--sub", "--subtitle", dest="subtitle",
                   help="篩選字幕語言：chs/簡體 或 cht/繁體")
    p.add_argument("--list-subgroups", action="store_true",
                   help="列出 --bangumi 下的字幕組")
    p.add_argument("--include", action="append", default=[],
                   help="標題必須包含的關鍵字，可多次指定")
    p.add_argument("--exclude", action="append", default=[],
                   help="標題不能包含的關鍵字，可多次指定")
    p.add_argument("--limit", type=int, default=0, help="最多輸出條數")
    p.add_argument("--json", help="導出結果到 JSON 文件")
    p.add_argument("--magnet-only", action="store_true", help="只輸出磁力鏈接")
    p.add_argument("--proxy", help="代理，例如 http://127.0.0.1:7890")
    args = p.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    spider = MikanSpider(proxy=args.proxy)
    bangumis: list[Bangumi] = []

    if args.bangumi:
        if args.list_subgroups:
            for g in spider.bangumi_subgroups(args.bangumi):
                print(f"{g['id']:>6}  {g['name']}")
            return
        torrents = spider.bangumi_torrents(args.bangumi, args.subgroup)
        if args.episode is not None:
            torrents = filter_by_episode(torrents, args.episode)
    elif args.keyword:
        if args.episode is not None:
            res = spider.search_episode(args.keyword, args.episode)
        else:
            res = spider.search(args.keyword)
        bangumis, torrents = res.bangumis, res.torrents
    else:
        p.error("請提供搜索關鍵字或 --bangumi")

    if args.subtitle:
        torrents = filter_by_subtitle(torrents, args.subtitle)
    torrents = filter_torrents(torrents, args.include, args.exclude)
    if args.limit:
        torrents = torrents[: args.limit]

    if args.magnet_only:
        for t in torrents:
            if t.magnet:
                print(t.magnet)
    else:
        if bangumis:
            print(f"== 匹配番劇 ({len(bangumis)}) ==")
            for b in bangumis:
                print(f"  [{b.id}] {b.title}  {b.url}")
            print()
        print(f"== 資源 ({len(torrents)}) ==")
        for i, t in enumerate(torrents, 1):
            print(f"{i:>3}. {t.title}")
            print(f"     大小: {t.size}  時間: {t.pub_date}")
            print(f"     種子: {t.torrent_url}")
            print(f"     磁力: {t.magnet}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"bangumis": [asdict(b) for b in bangumis],
                       "torrents": [asdict(t) for t in torrents]},
                      f, ensure_ascii=False, indent=2)
        print(f"\n已導出到 {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
