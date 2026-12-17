#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
莞工（DGUT）校园网自动认证脚本
协议：Dr.COM ePortal（login.dgut.edu.cn/eportal）
依赖：Python 3.8+，纯标准库，无需 pip 安装任何东西。

常用命令
--------
    python dgut_autologin.py --setup       首次配置：输入学号/密码（密码用 Windows DPAPI 加密保存）
    python dgut_autologin.py --once -v     立即检测并认证一次
    python dgut_autologin.py --daemon      后台常驻：每 N 秒检测，掉线立刻重连
    python dgut_autologin.py --status      查看配置与当前网络状态
    python dgut_autologin.py --probe       只探测网络和认证页（不需要密码，排错用）
    python dgut_autologin.py --install     安装开机自启
    python dgut_autologin.py --uninstall   取消开机自启并结束后台进程

认证流程（逆向自学校登录页 login_bch.js / AuthInterFace.js / security.js）
--------------------------------------------------------------------------
1. 请求 http://connect.rom.miui.com/generate_204，返回 204 说明已联网
2. 离线时请求任意 HTTP 地址，网关 302 跳到 ePortal 登录页，
   跳转地址里带本次会话的加密参数（wlanuserip / mac / nasip …），必须现场抓
3. POST InterFace.do?method=pageInfo 拿到 RSA 公钥（exponent/modulus）
4. 密码处理：明文 + ">" + mac → 反转字符串 → RSA 分段加密 → 256 位十六进制
5. POST InterFace.do?method=login，queryString 需双重 URL 编码
6. 轮询确认联网，失败按指数退避重试
"""

import argparse
import base64
import ctypes
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from ctypes import wintypes
from html import unescape as _unescape
from http.cookiejar import CookieJar
from logging.handlers import RotatingFileHandler

APP_NAME = "DGUTAutoLogin"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_PATH = os.path.join(LOG_DIR, "autologin.log")
PID_PATH = os.path.join(BASE_DIR, "daemon.pid")

DEFAULT_CONFIG = {
    "account": "",           # 由 --setup 填写，不预置任何账号
    "password_dpapi": "",
    "service": "",           # 服务/运营商，学校未启用多服务，留空即可
    "ssid": "",              # 需要自动连 WiFi 时填 SSID；本机为有线，留空
    "interval": 30,          # 在线时的检测间隔（秒）
    "portal_host": "login.dgut.edu.cn",
    "portal_url": "",        # 可选：固定登录页地址，留空则自动从网关跳转获取
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

PROBES = [
    "http://connect.rom.miui.com/generate_204",
    "http://edge-http.microsoft.com/captiveportal/generate_204",
    "http://www.gstatic.com/generate_204",
]

# HTTPS 探测：网关没有公网证书，无法伪造 204，用它做"是否在线"的最终判据。
# 之前用 HTTP 404/403 推断在线会被网关拦截页骗过去。
HTTPS_PROBES = [
    "https://connect.rom.miui.com/generate_204",
    "https://www.gstatic.com/generate_204",
]

_STRICT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)

# 离线时网关可能连 DNS 都屏蔽（日志里的 getaddrinfo failed），域名探针根本发不出去。
# 这几个探针直接打 IP，不依赖 DNS；未认证时网关会劫持 HTTP 并返回跳转存根。
IP_PROBES = [
    "http://1.1.1.1/",
    "http://223.5.5.5/",
]

# 门户域名 -> IP 缓存，离线解析不了域名时用它兜底
PORTAL_IP_CACHE = os.path.join(BASE_DIR, "portal_ip.json")

# 上次成功登录用过的 queryString。同一 IP/MAC 下它是稳定的（实测隔天仍可用），
# 抓不到拦截页时可以拿它兜底。
PORTAL_QS_CACHE = os.path.join(BASE_DIR, "portal_qs.json")

log = logging.getLogger(APP_NAME)


# --------------------------------------------------------------------------
# 日志
# --------------------------------------------------------------------------
def setup_logging(verbose=False):
    os.makedirs(LOG_DIR, exist_ok=True)
    log.setLevel(logging.DEBUG)
    log.handlers.clear()

    # 控制台代码页不支持中文时不要崩，降级成问号即可（日志文件始终是 UTF-8）
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None and hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="replace")
        except Exception:
            pass

    fh = RotatingFileHandler(LOG_PATH, maxBytes=1024 * 512, backupCount=3, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
    log.addHandler(fh)

    if verbose and sys.stdout is not None:
        sh = logging.StreamHandler(sys.stdout)
        sh.setLevel(logging.DEBUG)
        sh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S"))
        log.addHandler(sh)


# --------------------------------------------------------------------------
# DPAPI 加解密（只有当前 Windows 用户能解开）
# --------------------------------------------------------------------------
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)]
_crypt32.CryptProtectData.restype = wintypes.BOOL
_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL


def _make_blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_encrypt(text: str) -> str:
    blob_in, _keep = _make_blob(text.encode("utf-8"))
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(blob_in), APP_NAME, None, None, None, 0, ctypes.byref(blob_out))
    if not ok:
        raise OSError("CryptProtectData 失败，错误码 %d" % ctypes.get_last_error())
    try:
        raw = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))
    return base64.b64encode(raw).decode("ascii")


def dpapi_decrypt(token: str) -> str:
    raw = base64.b64decode(token)
    blob_in, _keep = _make_blob(raw)
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out))
    if not ok:
        raise OSError("CryptUnprotectData 失败，错误码 %d（换电脑/换用户后需重新 --setup）"
                      % ctypes.get_last_error())
    try:
        data = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))
    return data.decode("utf-8")


# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------
def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        except Exception as e:
            log.error("读取配置失败：%s", e)
    return cfg


def save_config(cfg: dict):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


# --------------------------------------------------------------------------
# HTTP 客户端：不走系统代理 + 兼容老旧 TLS
# --------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止自动跟随跳转，用于抓取网关 302 的目标地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass
    try:
        # 校园网关常用 AES128-SHA256 这类老套件，Python 默认会拒绝
        ctx.set_ciphers("DEFAULT@SECLEVEL=1:ALL")
    except Exception:
        pass
    return ctx


_COOKIES = CookieJar()


def _build_opener(follow: bool):
    handlers = [
        urllib.request.ProxyHandler({}),          # 关键：绕过 127.0.0.1:7897 这类本地代理
        urllib.request.HTTPSHandler(context=_ssl_context()),
        urllib.request.HTTPCookieProcessor(_COOKIES),
    ]
    if not follow:
        handlers.append(_NoRedirect())
    return urllib.request.build_opener(*handlers)


_OPENER_FOLLOW = _build_opener(True)
_OPENER_NO_FOLLOW = _build_opener(False)


def _load_ip_cache():
    try:
        with open(PORTAL_IP_CACHE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def remember_portal_ip(host):
    """在线时把门户域名解析结果缓存下来，离线 DNS 挂了也能直连。"""
    if not host:
        return None
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return None
    if not ip:
        return None
    cache = _load_ip_cache()
    if cache.get(host) != ip:
        cache[host] = ip
        try:
            with open(PORTAL_IP_CACHE, "w", encoding="utf-8") as f:
                json.dump(cache, f)
        except Exception:
            pass
    return ip


def _cached_ip(host):
    return _load_ip_cache().get(host or "")


def load_cached_qs():
    try:
        with open(PORTAL_QS_CACHE, "r", encoding="utf-8") as f:
            qs = json.load(f).get("queryString", "")
        return qs if "wlanuserip=" in qs else ""
    except Exception:
        return ""


def clear_cached_qs():
    try:
        os.remove(PORTAL_QS_CACHE)
        log.debug("已清除失效的缓存会话参数")
    except Exception:
        pass


def save_cached_qs(qs):
    if not qs or "wlanuserip=" not in qs:
        return
    try:
        with open(PORTAL_QS_CACHE, "w", encoding="utf-8") as f:
            json.dump({"queryString": qs, "ts": time.time()}, f)
    except Exception:
        pass


def _ip_fallback(url):
    """把 URL 里的域名换成缓存 IP，返回 (新URL, 原Host头)"""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    ip = _cached_ip(host)
    if not ip or ip == host:
        return None, None
    netloc = ip + ((":%d" % parts.port) if parts.port else "")
    new_url = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return new_url, host


def _is_dns_error(err):
    if isinstance(err, socket.gaierror):
        return True
    if isinstance(err, urllib.error.URLError) and isinstance(getattr(err, "reason", None), socket.gaierror):
        return True
    return False


def _open_with_fallback(make_req, url, opener, timeout):
    try:
        return opener.open(make_req(url), timeout=timeout)
    except Exception as e:
        if not _is_dns_error(e):
            raise
        new_url, host = _ip_fallback(url)
        if not new_url:
            raise
        log.debug("DNS 解析失败，改用缓存 IP 访问：%s（Host: %s）", new_url[:90], host)
        return opener.open(make_req(new_url, host), timeout=timeout)


def http_get(url, timeout=8, follow=True, referer=None):
    opener = _OPENER_FOLLOW if follow else _OPENER_NO_FOLLOW

    def make(u, host_header=None):
        req = urllib.request.Request(u, headers={"User-Agent": UA, "Accept": "*/*"})
        if host_header:
            req.add_header("Host", host_header)
        if referer:
            req.add_header("Referer", referer)
        return req

    return _open_with_fallback(make, url, opener, timeout)


def http_post(url, body: str, timeout=12, referer=None, host=None):
    """body 为已拼好的原始字符串，与浏览器 JS 的行为完全一致（不做二次编码）。"""
    data = body.encode("utf-8")

    def make(u, host_header=None):
        req = urllib.request.Request(u, data=data, headers={
            "User-Agent": UA,
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "Accept": "*/*",
        })
        if host_header:
            req.add_header("Host", host_header)
        if host:
            req.add_header("Origin", "https://" + host)
        if referer:
            req.add_header("Referer", referer)
        return req

    return _open_with_fallback(make, url, _OPENER_FOLLOW, timeout)


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "ignore")


def _enc2(value: str) -> str:
    """等价于 JS 的 encodeURIComponent(encodeURIComponent(v))"""
    return urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="")


# --------------------------------------------------------------------------
# 在线检测 / 抓取认证页地址
# --------------------------------------------------------------------------
def check_online(timeout=6):
    """返回 (是否在线, 认证页URL或None, 说明)

    在线判定只认 HTTPS 204：网关没有公网证书，无法伪造。
    HTTP 探针仅用于抓门户地址，不再用 404/403 推断在线。
    """
    for url in HTTPS_PROBES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            resp = _STRICT_OPENER.open(req, timeout=min(timeout, 5))
            code = resp.status
            body = resp.read(2048)
            resp.close()
            if code == 204 or (code == 200 and not body):
                return True, None, "%s -> %d（HTTPS）" % (url, code)
        except Exception:
            continue

    # HTTPS 不通 = 离线。下面只负责找认证入口
    last_err = None
    for url in (PROBES + IP_PROBES):
        try:
            resp = http_get(url, timeout=timeout, follow=False)
            code = resp.status
            body = resp.read(4096)
            resp.close()
            if code == 200 and body:
                return False, url, "%s -> 200 拦截页（%d 字节）" % (url, len(body))
            if code == 200:
                return False, None, "%s -> 200 空响应" % url
            return False, None, "%s -> %d" % (url, code)
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location")
            if 300 <= e.code < 400 and loc:
                return False, urllib.parse.urljoin(url, loc), "%s -> %d 跳转" % (url, e.code)
            last_err = "HTTP %d" % e.code
        except Exception as e:
            last_err = str(e)
            continue
    return False, None, "离线，未抓到门户：%s" % last_err


# 网关拦截页里可能出现的跳转写法，按优先级排列
_REDIRECT_PATTERNS = [
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*content\s*=\s*["\']?[^"\'>]*url\s*=\s*([^"\'>\s]+)',
    r'(?:window\.|top\.|parent\.)?location\s*(?:\.href)?\s*=\s*["\']([^"\']+)["\']',
    r'location\.(?:replace|assign)\s*\(\s*["\']([^"\']+)["\']',
    r'<frame[^>]+src\s*=\s*["\']([^"\']+)["\']',
    r'<iframe[^>]+src\s*=\s*["\']([^"\']+)["\']',
    r'window\.open\s*\(\s*["\']([^"\']+)["\']',
    r'document\.URL\s*=\s*["\']([^"\']+)["\']',
]

_ABS_PORTAL_PATTERNS = [
    r'(https?://[^\s"\'<>]+?/eportal/[^\s"\'<>]*)',
    r'(https?://[^\s"\'<>]*?wlanuserip=[^\s"\'<>]*)',
]

PROBE_HOSTS = {urllib.parse.urlsplit(u).netloc for u in (PROBES + IP_PROBES)}


def _is_probe_url(url):
    try:
        return urllib.parse.urlsplit(url).netloc in PROBE_HOSTS
    except Exception:
        return False


def extract_redirect(body, base_url):
    """从网关拦截页里挖出真正的门户地址"""
    for pat in _REDIRECT_PATTERNS:
        m = re.search(pat, body, re.I | re.S)
        if m:
            target = _unescape(m.group(1).strip().strip('"').strip("'"))
            if target:
                return urllib.parse.urljoin(base_url, target)
    for pat in _ABS_PORTAL_PATTERNS:
        m = re.search(pat, body, re.I)
        if m:
            return _unescape(m.group(1))
    return None


def resolve_portal(probe_url, timeout=8, portal_host="login.dgut.edu.cn"):
    """
    有些网关不用 302，而是直接在探测地址上返回一个跳转存根
    （JS / meta refresh / frameset）。这里把真正的认证页地址解析出来。
    """
    body, code = "", 0
    try:
        resp = http_get(probe_url, timeout=timeout, follow=False)
        code = resp.status
        body = _decode(resp.read())
    except urllib.error.HTTPError as e:
        code = e.code
        loc = e.headers.get("Location")
        if loc:
            return urllib.parse.urljoin(probe_url, loc)
        try:
            body = _decode(e.read() or b"")
        except Exception:
            body = ""
    except Exception as e:
        log.debug("抓取拦截页失败：%s", e)
        return None

    target = extract_redirect(body, probe_url)
    if target:
        # 相对路径会被解析到探测域名上，纠正回真正的门户域名
        if _is_probe_url(target):
            parts = urllib.parse.urlsplit(target)
            target = urllib.parse.urlunsplit(
                (parts.scheme or "https", portal_host, parts.path, parts.query, parts.fragment))
        log.debug("拦截页跳转目标：%s", target[:160])
        try:
            r2 = http_get(target, timeout=timeout, follow=True)
            return r2.geturl()
        except Exception:
            return target

    # 兜底：正文本身可能就是登录页
    if "queryString" in body:
        log.debug("拦截页正文疑似登录页本身（%d 字节）", len(body))
        return probe_url

    # 都解析不出来，把现场存下来供排查
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, "last_intercept.html"), "w", encoding="utf-8") as f:
            f.write(body)
        log.warning("拦截页无法解析（%d 字节，HTTP %d），已存到 logs\\last_intercept.html",
                    len(body), code)
    except Exception:
        pass
    return None


# --------------------------------------------------------------------------
# ePortal 登录（RSA 加密密码）
# --------------------------------------------------------------------------
def eportal_encrypt(text: str, exponent_hex: str, modulus_hex: str) -> str:
    """
    复刻 security.js 的 RSAUtils.encryptedString：
    chunkSize = 2*(模数16位分段数-1)，每段按小端拼成整数，加密后按大端输出4位十六进制/段。
    """
    n = int(modulus_hex, 16)
    e = int(exponent_hex, 16)
    ndigits = (n.bit_length() + 15) // 16
    chunk = 2 * (ndigits - 1)

    a = [ord(c) for c in text]
    while len(a) % chunk:
        a.append(0)

    parts = []
    for i in range(0, len(a), chunk):
        block = int.from_bytes(bytes(a[i:i + chunk]), "little")
        cipher = pow(block, e, n)
        d = max(1, (cipher.bit_length() + 15) // 16)
        parts.append(cipher.to_bytes(2 * d, "big").hex())
    return " ".join(parts)


def fetch_login_page(portal_url: str):
    resp = http_get(portal_url, timeout=10, follow=True)
    html = _decode(resp.read())
    return resp.geturl(), html


def parse_query_string(html: str, portal_url: str) -> str:
    for pat in (r'queryString\s*=\s*["\']([^"\']+)["\']',
                r'name\s*=\s*["\']queryString["\']\s+value\s*=\s*["\']([^"\']*)["\']'):
        m = re.search(pat, html, re.I)
        if m and m.group(1):
            return m.group(1)
    return urllib.parse.urlsplit(portal_url).query


def _portal_dir(url: str) -> str:
    return url.rsplit("/", 1)[0] + "/"


def do_login(cfg: dict, portal_url: str, dry_run=False):
    """执行一次登录，返回 (成功?, 消息)"""
    account = (cfg.get("account") or "").strip()
    if not account:
        return False, "未配置账号，请先运行 --setup"
    try:
        password = dpapi_decrypt(cfg.get("password_dpapi", ""))
    except Exception as e:
        return False, "密码解密失败：%s（请重新 --setup）" % e

    try:
        final_url, html = fetch_login_page(portal_url)
    except Exception as e:
        return False, "打开登录页失败：%s" % e

    log.debug("登录页 %s，长度 %d", final_url, len(html))
    query_string = parse_query_string(html, final_url or portal_url)
    if not query_string:
        return False, "未能解析出 queryString（网关参数抓取失败）"
    save_cached_qs(query_string)

    base = _portal_dir(final_url or portal_url)
    host = urllib.parse.urlsplit(base).netloc

    # 1) 取公钥与加密开关
    info = {}
    try:
        resp = http_post(base + "InterFace.do?method=pageInfo",
                         "queryString=" + urllib.parse.quote(query_string, safe=""),
                         referer=final_url or portal_url, host=host)
        info = json.loads(_decode(resp.read()))
    except Exception as e:
        log.warning("pageInfo 获取失败（继续尝试明文密码）：%s", e)

    need_encrypt = str(info.get("passwordEncrypt", "")).lower() == "true"
    mac = (urllib.parse.parse_qs(query_string).get("mac") or ["111111111"])[0] or "111111111"

    if need_encrypt and info.get("publicKeyExponent") and info.get("publicKeyModulus"):
        payload = password + ">" + mac
        enc_pwd = eportal_encrypt(payload[::-1], info["publicKeyExponent"], info["publicKeyModulus"])
        log.debug("密码已 RSA 加密（原文 %d 字符，密文 %d 字符）", len(payload), len(enc_pwd))
    else:
        enc_pwd = password
        need_encrypt = False

    # 2) 拼请求体：完全照抄 login_bch.js，queryString/账号/密码/服务均双重 URL 编码
    body = (
        "userId=" + _enc2(account) +
        "&password=" + _enc2(enc_pwd) +
        "&service=" + _enc2(cfg.get("service") or "") +
        "&queryString=" + _enc2(query_string) +
        "&operatorPwd=&operatorUserId=&validcode=" +
        "&passwordEncrypt=" + _enc2("true" if need_encrypt else "false")
    )

    if dry_run:
        return True, "DRY-RUN 未发送，请求体长度 %d，密文前 32 位 %s" % (len(body), enc_pwd[:32])

    # 3) 提交
    try:
        resp = http_post(base + "InterFace.do?method=login", body,
                         referer=final_url or portal_url, host=host)
        text = _decode(resp.read())
    except Exception as e:
        return False, "提交登录请求失败：%s" % e

    log.debug("登录响应：%s", text[:600])

    result, message = "", ""
    try:
        data = json.loads(text)
        result = str(data.get("result", ""))
        message = str(data.get("message", ""))
    except Exception:
        if "success" in text.lower():
            result = "success"
        message = text[:200]

    if result.lower() == "success":
        return True, "认证成功"
    if "已在线" in message or "已经在线" in message or "重复" in message:
        return True, "已在线（无需重复认证）"
    # 参数失效（换了 IP / 会话过期）时把缓存丢掉，下次重新抓拦截页
    if "未注册" in message or "参数" in message:
        clear_cached_qs()
    return False, "认证失败：%s" % (message or text[:200])


def wait_online(seconds=15):
    deadline = time.time() + seconds
    while time.time() < deadline:
        ok, _p, _d = check_online(timeout=4)
        if ok:
            return True
        time.sleep(1.5)
    return False


def try_connect_wifi(ssid: str):
    """可选：掉线后自动连回指定 WiFi（本机为有线，一般用不到）"""
    if not ssid:
        return False
    try:
        subprocess.run(["netsh", "wlan", "connect", "name=%s" % ssid, "ssid=%s" % ssid],
                       capture_output=True, timeout=20, creationflags=0x08000000)
        time.sleep(4)
        return True
    except Exception as e:
        log.debug("连接 WiFi 失败：%s", e)
        return False


# --------------------------------------------------------------------------
# 核心：一次完整认证流程
# --------------------------------------------------------------------------
def authenticate_once(cfg: dict, dry_run=False) -> bool:
    online, portal, detail = check_online()
    if online:
        log.debug("已在线（%s）", detail)
        return True

    log.info("检测到离线（%s），开始认证", detail)
    if cfg.get("ssid") and not portal:
        try_connect_wifi(cfg["ssid"])
        online, portal, detail = check_online()

    # 优先使用配置里已验证过的登录页地址：认证参数绑 IP/MAC，
    # 只要没换网就一直有效，完全绕开网关跳转解析（GitHub 上成熟项目的通行做法）
    saved = (cfg.get("portal_url") or "").strip()
    if saved and "wlanuserip=" in saved:
        log.info("优先使用已保存的认证入口：%s", saved[:120])
        ok, msg = do_login(cfg, saved, dry_run=dry_run)
        if dry_run:
            log.info("[DRY-RUN] %s", msg)
            return ok
        if ok and wait_online(20):
            log.info("✅ %s，网络已恢复", msg)
            return True
        log.warning("已保存的入口失败（%s），改用现场探测", msg)

    # 网关直接回内容时，portal 只是探测地址，需要从拦截页里解析真正的入口
    if portal and _is_probe_url(portal):
        resolved = resolve_portal(portal, portal_host=cfg.get("portal_host") or "login.dgut.edu.cn")
        if resolved:
            log.info("从拦截页解析出认证入口：%s", resolved[:140])
            portal = resolved
        else:
            log.warning("拦截页里没找到跳转地址，改用默认入口")
            portal = None

    if not portal:
        portal = cfg.get("portal_url") or ("https://%s/eportal/index.jsp" % cfg.get("portal_host", ""))
        log.debug("未捕获跳转地址，使用默认入口：%s", portal)

    # 兜底：地址里没有会话参数时，用上次成功登录留下的 queryString
    if "wlanuserip=" not in portal:
        cached_qs = load_cached_qs()
        if cached_qs:
            portal = portal + ("&" if "?" in portal else "?") + cached_qs
            log.info("登录地址缺少会话参数，改用上次缓存的参数")

    ok, msg = do_login(cfg, portal, dry_run=dry_run)
    if dry_run:
        log.info("[DRY-RUN] %s", msg)
        return ok
    if ok:
        if wait_online(20):
            log.info("✅ %s，网络已恢复", msg)
            return True
        log.warning("登录返回成功但网络仍不通：%s", msg)
        return False

    log.error("❌ %s", msg)
    return False


# --------------------------------------------------------------------------
# 单实例锁 / 进程管理
# --------------------------------------------------------------------------
_MUTEX = None


def acquire_single_instance() -> bool:
    global _MUTEX
    _MUTEX = _kernel32.CreateMutexW(None, False, "Local\\" + APP_NAME)
    return ctypes.get_last_error() != 183  # 183 = ERROR_ALREADY_EXISTS


def kill_pid(pid: int) -> bool:
    h = _kernel32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if not h:
        return False
    try:
        return bool(_kernel32.TerminateProcess(h, 1))
    finally:
        _kernel32.CloseHandle(h)


def read_pid():
    try:
        with open(PID_PATH, "r") as f:
            pid = int(f.read().strip())
        h = _kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        _kernel32.CloseHandle(h)
        return pid
    except Exception:
        return None


# --------------------------------------------------------------------------
# 命令
# --------------------------------------------------------------------------
def cmd_setup(_args):
    cfg = load_config()
    print("=" * 56)
    print(" 莞工校园网自动认证 · 首次配置")
    print("=" * 56)
    acc = input("学号（明文显示）: ").strip()
    if not acc:
        print("学号不能为空，已取消。")
        return 1
    import getpass
    pwd = getpass.getpass("密码（输入时不显示）: ")
    if not pwd:
        print("密码不能为空")
        return 1
    cfg["account"] = acc
    cfg["password_dpapi"] = dpapi_encrypt(pwd)
    save_config(cfg)
    print("\n已保存到 %s" % CONFIG_PATH)
    print("密码用 Windows DPAPI 加密，只有本机这个 Windows 账户能解开。")
    print("下一步：双击 2-test.bat 试一次。")
    return 0


def cmd_probe(_args):
    online, portal, detail = check_online()
    print("网络状态：%s" % ("已联网" if online else "未联网"))
    print("探测详情：%s" % detail)
    if portal:
        print("认证页  ：%s" % portal)
        try:
            final_url, html = fetch_login_page(portal)
            qs = parse_query_string(html, final_url or portal)
            print("最终地址：%s" % final_url)
            print("页面长度：%d" % len(html))
            print("queryString：%s" % (qs[:120] + ("..." if len(qs) > 120 else "")))
        except Exception as e:
            print("打开登录页失败：%s" % e)
    else:
        print("提示：当前已联网，网关不会跳转，抓不到认证页参数属正常现象。")
    return 0


def cmd_status(_args):
    cfg = load_config()
    print("配置文件：%s" % CONFIG_PATH)
    print("学号    ：%s" % cfg.get("account", "(未设置)"))
    print("密码    ：%s" % ("已加密保存" if cfg.get("password_dpapi") else "未设置"))
    print("检测间隔：%s 秒" % cfg.get("interval"))
    online, _portal, detail = check_online()
    print("当前网络：%s  (%s)" % ("已联网" if online else "未联网", detail))
    pid = read_pid()
    print("后台进程：%s" % ("运行中 PID=%d" % pid if pid else "未运行"))
    return 0


def cmd_once(args):
    cfg = load_config()
    ok = authenticate_once(cfg, dry_run=args.dry_run)
    return 0 if ok else 1


def cmd_daemon(args):
    if not acquire_single_instance():
        log.info("已有实例在运行，本次退出")
        return 0
    try:
        with open(PID_PATH, "w") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass

    cfg = load_config()
    log.info("后台守护启动，间隔 %s 秒，账号 %s", cfg.get("interval"), cfg.get("account"))
    remember_portal_ip(cfg.get("portal_host") or "login.dgut.edu.cn")
    fails = 0
    last_beat = time.time()
    while True:
        try:
            cfg = load_config()
            online, _p, _d = check_online(timeout=5)
            if online:
                fails = 0
                # 每 10 分钟留一条心跳，方便判断进程还活着
                if time.time() - last_beat >= 600:
                    log.info("在线，持续监控中（PID %d）", os.getpid())
                    last_beat = time.time()
                    remember_portal_ip(cfg.get("portal_host") or "login.dgut.edu.cn")
                time.sleep(max(10, int(cfg.get("interval", 30))))
                continue
            if authenticate_once(cfg):
                fails = 0
                time.sleep(max(10, int(cfg.get("interval", 30))))
            else:
                fails += 1
                backoff = min(60, 10 * (2 ** min(fails, 5)))
                log.info("第 %d 次失败，%d 秒后重试", fails, backoff)
                time.sleep(backoff)
        except KeyboardInterrupt:
            break
        except Exception as e:
            log.exception("守护循环异常：%s", e)
            time.sleep(30)
    log.info("后台守护退出")
    return 0


def _startup_dir():
    return os.path.join(os.environ["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup")


def _pythonw():
    exe = sys.executable
    cand = exe.replace("python.exe", "pythonw.exe")
    return cand if os.path.exists(cand) else exe


def cmd_install(_args):
    script = os.path.abspath(__file__)
    pyw = _pythonw()
    vbs_path = os.path.join(_startup_dir(), "DGUT-AutoLogin.vbs")
    cmd = '"%s" "%s" --daemon' % (pyw, script)
    vbs = (
        "' 莞工校园网自动认证 —— 开机静默启动（无窗口）\n"
        'Set sh = CreateObject("WScript.Shell")\n'
        'sh.CurrentDirectory = "%s"\n' % BASE_DIR +
        'sh.Run "%s", 0, False\n' % cmd.replace('"', '""')
    )
    with open(vbs_path, "w", encoding="gbk", errors="ignore") as f:
        f.write(vbs)
    print("已安装开机自启：%s" % vbs_path)

    old = read_pid()
    if old:
        print("重启后台进程（结束旧进程 PID=%d）" % old)
        kill_pid(old)
        time.sleep(1.5)

    DETACHED = 0x00000008 | 0x08000000
    subprocess.Popen([pyw, script, "--daemon"], cwd=BASE_DIR,
                     creationflags=DETACHED, close_fds=True)
    time.sleep(2.5)
    print("已启动后台进程，PID=%s" % read_pid())
    print("日志：%s" % LOG_PATH)
    return 0


def cmd_uninstall(_args):
    vbs_path = os.path.join(_startup_dir(), "DGUT-AutoLogin.vbs")
    if os.path.exists(vbs_path):
        os.remove(vbs_path)
        print("已删除开机自启项")
    pid = read_pid()
    if pid and kill_pid(pid):
        print("已结束后台进程 PID=%d" % pid)
    try:
        os.remove(PID_PATH)
    except Exception:
        pass
    return 0


def cmd_ensure_daemon(_args):
    """看门狗专用：守护进程不在就拉起来，在就什么都不做。"""
    if read_pid():
        return 0
    # PID 文件可能过期（守护进程还活着但文件被写坏），用互斥体再确认一次
    global _MUTEX
    _MUTEX = _kernel32.CreateMutexW(None, False, "Local\\" + APP_NAME)
    if ctypes.get_last_error() == 183:
        log.info("守护进程仍在运行（互斥体存在），本次不拉起")
        _kernel32.CloseHandle(_MUTEX)
        _MUTEX = None
        return 0
    _kernel32.CloseHandle(_MUTEX)
    _MUTEX = None

    pyw = _pythonw()
    script = os.path.abspath(__file__)
    DETACHED = 0x00000008 | 0x08000000
    subprocess.Popen([pyw, script, "--daemon"], cwd=BASE_DIR,
                     creationflags=DETACHED, close_fds=True)
    time.sleep(2.5)
    log.info("看门狗拉起守护进程，PID=%s", read_pid())
    return 0


def main():
    ap = argparse.ArgumentParser(description="莞工校园网自动认证（Dr.COM ePortal）")
    ap.add_argument("--setup", action="store_true", help="首次配置账号密码")
    ap.add_argument("--once", action="store_true", help="认证一次后退出")
    ap.add_argument("--daemon", action="store_true", help="后台常驻守护")
    ap.add_argument("--ensure-daemon", action="store_true", help="看门狗：守护进程不在则拉起")
    ap.add_argument("--status", action="store_true", help="查看状态")
    ap.add_argument("--probe", action="store_true", help="探测网络与认证页")
    ap.add_argument("--install", action="store_true", help="安装开机自启")
    ap.add_argument("--uninstall", action="store_true", help="取消开机自启并停止")
    ap.add_argument("--dry-run", action="store_true", help="只组装请求不真正提交（排错用）")
    ap.add_argument("-v", "--verbose", action="store_true", help="输出详细日志")
    args = ap.parse_args()

    setup_logging(args.verbose)

    if args.setup:
        return cmd_setup(args)
    if args.probe:
        return cmd_probe(args)
    if args.status:
        return cmd_status(args)
    if args.once:
        return cmd_once(args)
    if args.daemon:
        return cmd_daemon(args)
    if args.ensure_daemon:
        return cmd_ensure_daemon(args)
    if args.install:
        return cmd_install(args)
    if args.uninstall:
        return cmd_uninstall(args)

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
