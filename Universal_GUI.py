from __future__ import annotations

import base64
import ctypes
import datetime as _datetime
import json
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import warnings
from collections import deque, defaultdict
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Callable, Optional, Protocol

import ipaddress
import multiprocessing
import psutil
import pydivert
import requests
import win32api
import win32crypt
import win32security

warnings.filterwarnings("ignore", category=DeprecationWarning)

from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QHBoxLayout, QTableWidget, QTableWidgetItem,
                             QPushButton, QLabel, QMessageBox, QHeaderView,
                             QGroupBox, QFormLayout, QLineEdit,
                             QTextEdit, QComboBox, QDialog, QMenu, QSystemTrayIcon,
                             QDialogButtonBox, QCheckBox, QStackedWidget, QFrame, QSizePolicy,
                             QStyle, QToolButton, QAbstractButton, QRadioButton,
                             QKeySequenceEdit)
from PySide6.QtCore import (Qt, QTimer, Signal, QThread, QEvent, QSize, QPoint, QPointF, QRect, QRectF,
                            QPropertyAnimation, QParallelAnimationGroup, QEasingCurve)
from PySide6.QtGui import (QColor, QBrush, QFont, QIcon, QAction, QGuiApplication, QPalette,
                           QPainter, QPen, QPixmap, QFontDatabase, QMouseEvent, QRadialGradient,
                           QCursor, QPainterPath, QRegion, QKeySequence)

SESSION_HOST_RESULT_KEEP = 30

def _prune_session_host_results():
    directory = Store.At("results")
    entries = []
    try:
        with os.scandir(directory) as iterator:
            for entry in iterator:
                try:
                    if entry.is_file() and entry.name.lower().endswith(".json"):
                        entries.append((entry.stat().st_mtime_ns, entry.path))
                except OSError:
                    continue
    except OSError:
        return
    entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
    removed = 0
    for _modified, path in entries[SESSION_HOST_RESULT_KEEP:]:
        try:
            os.remove(path)
            removed += 1
        except OSError as error:
            print(f"[脚本主机] 清理旧操作记录失败: {error}")
    if removed:
        print(f"[脚本主机] 已清理 {removed} 条旧操作记录，仅保留最近 {SESSION_HOST_RESULT_KEEP} 次")

# ====================== 音效初始化 ======================
SOUND_HOTKEY_ON = "sounds/hotkey_on.wav"
SOUND_HOTKEY_OFF = "sounds/hotkey_off.wav"
SOUND_BLOCK_ALERT = "sounds/block_alert.wav"

# ====================== 全局快捷键监听线程 ======================
def _hotkey_key_to_vk(token):
    token = token.strip()
    if not token:
        return None
    lower = token.lower()
    special = {
        "space": 0x20, "tab": 0x09, "backspace": 0x08,
        "return": 0x0D, "enter": 0x0D, "esc": 0x1B, "escape": 0x1B,
        "delete": 0x2E, "del": 0x2E, "insert": 0x2D, "ins": 0x2D,
        "home": 0x24, "end": 0x23, "pageup": 0x21, "pgup": 0x21,
        "pagedown": 0x22, "pgdown": 0x22, "left": 0x25, "up": 0x26,
        "right": 0x27, "down": 0x28, "print": 0x2C, "pause": 0x13,
        "capslock": 0x14, "numlock": 0x90, "scrolllock": 0x91,
    }
    if lower in special:
        return special[lower]
    if lower.startswith("f") and lower[1:].isdigit():
        number = int(lower[1:])
        if 1 <= number <= 24:
            return 0x70 + number - 1
        return None
    if len(token) == 1:
        try:
            user32: Any = ctypes.windll.user32
            scan = user32.VkKeyScanW(ord(token))
        except Exception:
            return None
        if scan == -1:
            return None
        return scan & 0xFF
    return None


def _parse_hotkey(shortcut):
    if not shortcut:
        return None
    tokens = [part.strip() for part in str(shortcut).split("+")]
    if not tokens or not tokens[-1]:
        return None
    key_vk = _hotkey_key_to_vk(tokens[-1])
    if key_vk is None:
        return None
    modifier_groups = []
    for token in tokens[:-1]:
        lower = token.lower()
        if lower == "alt":
            modifier_groups.append((0x12, 0xA4, 0xA5))
        elif lower in ("ctrl", "control"):
            modifier_groups.append((0x11, 0xA2, 0xA3))
        elif lower == "shift":
            modifier_groups.append((0x10, 0xA0, 0xA1))
        elif lower in ("meta", "win"):
            modifier_groups.append((0x5B, 0x5C))
        else:
            return None
    return tuple(modifier_groups), key_vk


def _hotkey_down(spec):
    if spec is None:
        return False
    modifier_groups, key_vk = spec
    user32: Any = ctypes.windll.user32
    for group in modifier_groups:
        if not any(user32.GetAsyncKeyState(code) & 0x8000 for code in group):
            return False
    return bool(user32.GetAsyncKeyState(key_vk) & 0x8000)


class HotkeyMonitorThread(threading.Thread):
    def __init__(self, main_window):
        super().__init__(daemon=True)
        self.main_window = main_window
        self.running = True
        self.solo_pressed = False
        self.lock_pressed = False
        self._solo_shortcut = None
        self._lock_shortcut = None
        self._solo_spec = None
        self._lock_spec = None

    def run(self):
        while self.running:
            if not self.main_window.enable_hotkeys:
                self.solo_pressed = False
                self.lock_pressed = False
                time.sleep(0.1)
                continue
            try:
                solo_shortcut = getattr(self.main_window, "hotkey_solo", "Alt+,")
                lock_shortcut = getattr(self.main_window, "hotkey_lock", "Alt+.")
                if solo_shortcut != self._solo_shortcut:
                    self._solo_shortcut = solo_shortcut
                    self._solo_spec = _parse_hotkey(solo_shortcut) or _parse_hotkey("Alt+,")
                if lock_shortcut != self._lock_shortcut:
                    self._lock_shortcut = lock_shortcut
                    self._lock_spec = _parse_hotkey(lock_shortcut) or _parse_hotkey("Alt+.")
                solo_down = _hotkey_down(self._solo_spec)
                if solo_down and not self.solo_pressed:
                    self.solo_pressed = True
                    self.main_window.hotkey_signal.emit('solo')
                elif not solo_down:
                    self.solo_pressed = False
                lock_down = _hotkey_down(self._lock_spec)
                if lock_down and not self.lock_pressed:
                    self.lock_pressed = True
                    self.main_window.hotkey_signal.emit('lock')
                elif not lock_down:
                    self.lock_pressed = False
            except Exception as e:
                print(f"[快捷键] 监听异常: {e}")
            time.sleep(0.05)


# ====================== ip2region 导入 ======================
try:
    import ip2region.util as util
    import ip2region.searcher as xdb
except ImportError:
    util = None
    xdb = None
    print("[警告] py-ip2region 库未安装，将仅使用在线API (pip install py-ip2region)")


def _is_onefile_frozen() -> bool:
    """仅 PyInstaller 单文件模式返回 True；源码运行和目录版返回 False。"""
    if not getattr(sys, 'frozen', False):
        return False
    bundle_dir = getattr(sys, '_MEIPASS', None)
    if not bundle_dir:
        return False
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    bundle_dir = os.path.abspath(bundle_dir)
    try:
        return os.path.commonpath([exe_dir, bundle_dir]) != exe_dir
    except ValueError:
        return True


def ensure_persistent_cache():
    if not _is_onefile_frozen():
        return

    exe_dir = os.path.dirname(sys.executable)
    cache_dir = os.path.join(exe_dir, "SessionManagerRuntime")
    if os.path.exists(cache_dir):
        needed = ["WinDivert.dll", "windivertctl.exe", "WinDivert64.sys"]
        if all(os.path.exists(os.path.join(cache_dir, f)) for f in needed):
            return

    if hasattr(sys, '_MEIPASS'):
        temp_dir = sys._MEIPASS
        os.makedirs(cache_dir, exist_ok=True)
        for f in ["WinDivert.dll", "windivertctl.exe", "WinDivert64.sys"]:
            src = os.path.join(temp_dir, f)
            dst = os.path.join(cache_dir, f)
            if os.path.exists(src):
                shutil.copy2(src, dst)
        print(f"[缓存] 已创建持久缓存: {cache_dir}")


# ====================== 路径辅助函数 ======================
def get_base_path():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(relative_path):
    if getattr(sys, 'frozen', False):
        base_path = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
    else:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)


def get_icon_path():
    icon_filename = "ico.ico"
    if getattr(sys, 'frozen', False):
        exe_dir = os.path.dirname(sys.executable)
        icon_path = os.path.join(exe_dir, icon_filename)
        if os.path.exists(icon_path):
            return icon_path
        if hasattr(sys, '_MEIPASS'):
            icon_path = os.path.join(sys._MEIPASS, icon_filename)
            if os.path.exists(icon_path):
                return icon_path
        return icon_path
    else:
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), icon_filename)


# ====================== 字体 ======================
FONT_FILE = "fonts/GTAVEnhancedSimpChinese-Regular.ttf"
APP_FONT_FAMILY = "GTAV Enhanced SimpChinese"


def init_custom_font():
    global APP_FONT_FAMILY
    path = get_resource_path(FONT_FILE)
    if not os.path.exists(path):
        print(f"[字体] 未找到字体文件: {path}，将使用系统默认字体")
        return APP_FONT_FAMILY
    font_id = QFontDatabase.addApplicationFont(str(path))
    if font_id >= 0:
        families = QFontDatabase.applicationFontFamilies(font_id)
        if families:
            APP_FONT_FAMILY = families[0]
            print(f"[字体] 已加载: {APP_FONT_FAMILY} ({path})")
            return APP_FONT_FAMILY
    print(f"[字体] 加载失败: {path}，将使用系统默认字体")
    return APP_FONT_FAMILY


# ====================== 导航图标  ======================
def nav_glyph_icon(glyph, color, size=20):
    dpr = 1.0
    screen = QApplication.primaryScreen()
    if screen is not None:
        dpr = max(1.0, float(screen.devicePixelRatio()))
    pixmap = QPixmap(int(round(size * dpr)), int(round(size * dpr)))
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    font = QFont("Segoe Fluent Icons")
    if not QFontDatabase.hasFamily("Segoe Fluent Icons"):
        font = QFont("Segoe MDL2 Assets")
    font.setPixelSize(max(1, int(round(size * dpr * 0.8))))
    painter.setFont(font)
    painter.setPen(QColor(color))
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, glyph)
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    return QIcon(pixmap)


# ====================== DLL 搜索路径设置 ======================
def set_dll_search_path():
    import ctypes
    if sys.platform != "win32":
        return
    base_dir = get_base_path()
    cache_dir = os.path.join(base_dir, "SessionManagerRuntime")
    for d in [base_dir, cache_dir]:
        if os.path.exists(d):
            path_env = os.environ.get('PATH', '')
            if d not in path_env.split(os.pathsep):
                os.environ['PATH'] = d + os.pathsep + path_env
            if hasattr(os, 'add_dll_directory'):
                os.add_dll_directory(d)
            else:
                import ctypes
                kernel32: Any = ctypes.windll.kernel32
                kernel32.SetDllDirectoryW(d)
            dll_path = os.path.join(d, 'WinDivert.dll')
            if os.path.exists(dll_path):
                try:
                    ctypes.CDLL(dll_path)
                    print(f"[DLL] 已从 {d} 加载")
                except:
                    pass


# ====================== ip2region ======================
HAS_IP2REGION = False
ip2region_searcher: Any = None
IP2REGION_DB_PATH = get_resource_path("ip2region.xdb")
IP_VERSION = util.IPv4 if util else None


def init_ip2region():
    global HAS_IP2REGION, ip2region_searcher
    if util is None or xdb is None:
        print("[ip2region] 依赖库未安装，跳过本地查询")
        return
    if not os.path.exists(IP2REGION_DB_PATH):
        print(f"[ip2region] 未找到数据库文件: {IP2REGION_DB_PATH}，将使用在线API")
        return
    try:
        util.verify_from_file(str(IP2REGION_DB_PATH))
        ip2region_searcher = xdb.new_with_file_only(
            IP_VERSION, str(IP2REGION_DB_PATH))
        HAS_IP2REGION = True
        print("[ip2region] 官方库初始化成功")
    except Exception as e:
        print(f"[ip2region] 初始化失败: {e}，将使用在线API")
        ip2region_searcher = None
        HAS_IP2REGION = False


# ====================== WinDivert 驱动安装 ======================
def ensure_windivert_driver():
    if sys.platform != "win32":
        return True
    if check_driver_available():
        print("[驱动] 驱动已就绪")
        return True
    try:
        if not pydivert.WinDivert.is_registered():
            pydivert.WinDivert.register()
        if check_driver_available():
            return True
    except:
        pass

    try:
        base = get_base_path()
        candidates = [
            os.path.join(base, "windivertctl.exe"),
            os.path.join(base, "SessionManagerRuntime", "windivertctl.exe"),
        ]
        if hasattr(sys, "_MEIPASS"):
            candidates.append(os.path.join(sys._MEIPASS, "windivertctl.exe"))
        ctl_path = next((path for path in candidates if os.path.exists(path)), None)
        if ctl_path is None:
            print("[驱动] windivertctl.exe 未找到")
            return False
        subprocess.run([ctl_path, "uninstall"], capture_output=True, timeout=5)
        time.sleep(0.5)
        subprocess.run([ctl_path, "install"], capture_output=True, timeout=10)
        subprocess.run(["sc", "start", "windivert"], capture_output=True, timeout=5)
        time.sleep(2)
        return check_driver_available()
    except:
        return False


def check_driver_available():
    try:
        w = pydivert.WinDivert("false")
        w.open()
        w.close()
        return True
    except Exception as e:
        return False


# ====================== 配置常量 ======================
SAMPLE_INTERVAL = 2
UI_REFRESH_RATE = 10
HISTORY_SIZE = 10
GEO_CACHE_TTL = 3600

UDP_PORTS_TO_MONITOR = {6672, 61455, 61456, 61457, 61458}
TARGET_PROCESS_KEYWORDS = ["GTA5", "GTA5_Enhanced", "RDR2"]

TRADE_SERVER_IPS = {"192.81.245.200", "192.81.245.201"}
CLOUD_SAVE_SERVER_IPS = {"192.81.241.171", "192.81.241.191"}
ROCKSTAR_DOMAINS = {
    "conductor-prod.ros.rockstargames.com",
    "patches.rockstargames.com",
    "prod.cloud.rockstargames.com",
    "prod.cs.ros.rockstargames.com",
    "prod.ros.rockstargames.com",
    "prod.telemetry.ros.rockstargames.com"
}
ROCKSTAR_IP_RANGES = ["52.139."]

# ====================== 辅助函数 ======================
geo_cache = {}
dns_cache = {}
data_lock = threading.Lock()
geo_lock = threading.Lock()
dns_lock = threading.Lock()


def get_str_width(s):
    width = 0
    for char in s:
        width += 2 if '\u4e00' <= char <= '\u9fff' else 1
    return width


def truncate_mixed_string(text, max_width):
    current_width = 0
    result = ""
    for char in text:
        char_width = 2 if '\u4e00' <= char <= '\u9fff' else 1
        if current_width + char_width > max_width:
            return result + ".."
        result += char
        current_width += char_width
    return result


def pad_text(text, width, align='left'):
    text = str(text)
    w = get_str_width(text)
    if w > width:
        return truncate_mixed_string(text, width - 2)
    if align == 'left':
        return text + " " * (width - w)
    elif align == 'right':
        return " " * (width - w) + text
    else:
        left = (width - w) // 2
        right = width - w - left
        return " " * left + text + " " * right


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_global
    except:
        return False


def reverse_dns_lookup(ip):
    with dns_lock:
        if ip in dns_cache:
            return dns_cache[ip]
    try:
        domain = socket.gethostbyaddr(ip)[0]
        with dns_lock:
            dns_cache[ip] = domain
        return domain
    except:
        return None


def get_rockstar_server_type(
        ip: str, domain: str | None = None,
        asn_info: str | None = None) -> str | None:
    if ip in TRADE_SERVER_IPS:
        return "官方-交易服务器"
    elif ip in CLOUD_SAVE_SERVER_IPS:
        return "官方-云存档服务器"
    if domain:
        domain_lower = domain.lower()
        for rd in ROCKSTAR_DOMAINS:
            if rd in domain_lower:
                return "官方-CDN服务器与云服务器"
        if "rockstargames.com" in domain_lower or "take-two" in domain_lower:
            return "官方-其他服务器"
    if any(ip.startswith(r) for r in ROCKSTAR_IP_RANGES):
        return "官方-中转服务器"
    if asn_info and ("take-two" in asn_info.lower() or "take two" in asn_info.lower()):
        return "官方-其他服务器"
    return None


def parse_asn_info(asn_str):
    if not asn_str:
        return None, None
    parts = asn_str.split(' ', 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    return None, asn_str


def get_friendly_isp_name(isp_data, org_data, as_data):
    as_number, as_name = parse_asn_info(as_data)
    if as_number and as_name:
        simplified = as_name
        for kw, short in [("Tencent", "腾讯"), ("Alibaba", "阿里云"), ("China Telecom", "电信"),
                          ("China Mobile", "移动"), ("China Unicom", "联通"), ("Cloudflare", "Cloudflare"),
                          ("Google", "谷歌"), ("Microsoft", "微软"), ("Amazon", "AWS"), ("AWS", "AWS"),
                          ("Take-Two", "Take-Two"), ("Netease", "网易云")]:
            if kw in as_name:
                simplified = short
                break
        return f"{as_number} ({simplified})"
    if org_data:
        org_lower = org_data.lower()
        for kw, short in [("tencent", "腾讯"), ("alibaba", "阿里云"), ("china telecom", "电信"),
                          ("china mobile", "移动"), ("china unicom", "联通"), ("take-two", "Take-Two"),
                          ("cloudflare", "Cloudflare"), ("google", "谷歌"), ("microsoft", "微软"),
                          ("amazon", "亚马逊"), ("aws", "亚马逊"), ("netease", "网易云")]:
            if kw in org_lower:
                return short
        return truncate_mixed_string(org_data, 25)
    return truncate_mixed_string(isp_data, 25) if isp_data else "未知"


# ====================== 地理地区检测 ======================
def decode_ip2region_bytes(data):
    encodings = ['gb18030', 'gbk', 'gb2312', 'big5', 'utf-8', 'latin-1']
    for enc in encodings:
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode('utf-8', errors='replace')


def get_geo_info(ip):
    if ip in geo_cache:
        return geo_cache[ip]
    if not is_public_ip(ip):
        info = ("区域网", "-", False, None, False)
        geo_cache[ip] = info
        return info

    ip2_location = None
    ip2_is_chinese = False
    ip2_isp = None

    searcher = ip2region_searcher
    if searcher is not None:
        try:
            region_raw = searcher.search(ip)
            if region_raw:
                if isinstance(region_raw, bytes):
                    region_str = decode_ip2region_bytes(region_raw)
                else:
                    region_str = region_raw
                parts = region_str.split('|')
                while len(parts) < 5:
                    parts.append('')
                country = parts[0].strip()
                area = parts[1].strip() if len(parts) > 1 else ""
                province = parts[2].strip() if len(parts) > 2 else ""
                city = parts[3].strip() if len(parts) > 3 else ""
                isp = parts[4].strip() if len(parts) > 4 else ""

                def clean(s):
                    return s if s and s not in ("0", "0.0", "未知") else ""

                country = clean(country)
                area = clean(area)
                province = clean(province)
                city = clean(city)
                isp = clean(isp)

                non_mainland = ["香港", "澳门", "台湾", "Hong Kong", "Macau", "Taiwan"]
                is_hk_mo_tw = any(kw in (area + province + city) or kw in country for kw in non_mainland)
                ip2_is_chinese = (country in ("中国", "China")) and not is_hk_mo_tw

                if country in ("中国", "China"):
                    if province and city:
                        if city.startswith(province) or province.startswith(city):
                            location = province
                        else:
                            location = f"{province}{city}"
                    elif province:
                        location = province
                    elif area:
                        location = area
                    elif country:
                        location = country
                    else:
                        location = "未知"
                else:
                    loc_parts = [country] if country else []
                    if province and province != country:
                        loc_parts.append(province)
                    if city and city not in (country, province):
                        loc_parts.append(city)
                    location = " ".join(loc_parts[:2]) if loc_parts else "未知"
                if location:
                    ip2_location = location
                if isp:
                    ip2_isp = isp
        except Exception as e:
            print(f"[ip2region] 查询 {ip} 失败: {e}")
    api_success = False
    api_country = api_region = api_city = api_isp = api_org = api_as = api_domain = ""
    max_retries = 5
    retry_delay = 1
    for attempt in range(max_retries):
        try:
            url = f"http://ip-api.com/json/{ip}?lang=zh-CN&fields=status,country,regionName,city,isp,org,as"
            r = requests.get(url, timeout=8)
            if r.status_code == 200:
                d = r.json()
                if d.get('status') == 'success':
                    api_success = True
                    api_country = d.get('country', '')
                    api_region = d.get('regionName', '')
                    api_city = d.get('city', '')
                    api_isp = d.get('isp', '')
                    api_org = d.get('org', '')
                    api_as = d.get('as', '')
                    api_domain = reverse_dns_lookup(ip)
                    break
        except Exception:
            pass
        if attempt < max_retries - 1:
            time.sleep(retry_delay)
    using_fallback = False
    api_has_region = bool(api_success and (api_country or api_region or api_city))
    if api_has_region:
        if api_country == '中国':
            location = f"{api_region}{api_city}" if api_city else (api_region or api_country)
        else:
            loc_parts = []
            if api_country:
                loc_parts.append(api_country)
            if api_region and api_region != api_city:
                loc_parts.append(api_region)
            if api_city:
                loc_parts.append(api_city)
            location = " ".join(loc_parts[:2]) if loc_parts else api_country
        if not location.strip():
            location = "未知"
        non_mainland = ["香港", "澳门", "台湾", "Hong Kong", "Macau", "Taiwan"]
        is_hk_mo_tw = any(kw in (api_region + api_city) or kw in api_country for kw in non_mainland)
        is_chinese = (api_country == '中国') and not is_hk_mo_tw
    else:
        location = ip2_location if ip2_location else "未知"
        is_chinese = ip2_is_chinese
        using_fallback = True
    if api_success and (api_isp or api_org or api_as):
        friendly_isp = get_friendly_isp_name(api_isp, api_org, api_as)
        isp = friendly_isp
        server_type = get_rockstar_server_type(ip, api_domain, api_as or api_org)
    else:
        isp = ip2_isp if ip2_isp else "未知"
        domain = reverse_dns_lookup(ip) if not api_domain else api_domain
        server_type = get_rockstar_server_type(ip, domain, ip2_isp)
    info = (location, isp, is_chinese, server_type, using_fallback)
    geo_cache[ip] = info
    return info


# ====================== Peer 类 ======================
class Peer:
    def __init__(self, ip):
        self.ip = ip
        self.location = "查询中..."
        self.isp = "-"
        self.is_chinese = False
        self.server_type = None
        self.using_fallback = False
        self.last_total_bytes = 0
        self.last_seen = time.time()
        self.history = deque(maxlen=HISTORY_SIZE)
        threading.Thread(target=self._fetch_geo, daemon=True).start()

    def _fetch_geo(self):
        if not is_public_ip(self.ip):
            self.location = "区域网"
            self.isp = "-"
            self.is_chinese = False
            self.server_type = None
            self.using_fallback = False
            return
        location, isp, is_chinese, server_type, using_fallback = get_geo_info(self.ip)
        self.location = location
        self.isp = isp
        self.is_chinese = is_chinese
        self.server_type = server_type
        self.using_fallback = using_fallback

    def record_sample(self, current_total_bytes):
        delta = current_total_bytes - self.last_total_bytes
        if delta < 0:
            delta = 0
        self.last_total_bytes = current_total_bytes
        if delta > 0:
            self.last_seen = time.time()
        speed = (delta / SAMPLE_INTERVAL) / 1024.0
        self.history.append((speed, None))

    def get_summary(self):
        if not self.history:
            return None
        speeds = [x[0] for x in self.history]
        avg_speed = sum(speeds) / len(speeds)
        max_speed = max(speeds)
        time_since_seen = time.time() - self.last_seen
        is_alive = time_since_seen < (SAMPLE_INTERVAL * HISTORY_SIZE * 1.5)
        is_lagger = avg_speed > 100 or max_speed > 100
        return {
            'avg_speed': avg_speed,
            'max_speed': max_speed,
            'is_alive': is_alive,
            'last_seen_sec': int(time_since_seen),
            'is_lagger': is_lagger
        }


# ====================== 全局抓包变量 ======================
raw_bytes_map = defaultdict(int)
peers_map = {}
gta_ports = set(UDP_PORTS_TO_MONITOR)
running = True
LOCAL_IP = ""


def sniffer(stop_event=None):
    global raw_bytes_map, gta_ports, running
    if ":" in LOCAL_IP:
        local_ip, _ = LOCAL_IP.split(":")
    else:
        local_ip = LOCAL_IP
    local_ips = set()
    for name, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                local_ips.add(addr.address)
    if local_ip and local_ip not in local_ips:
        local_ips.add(local_ip)
    print(f"[嗅探器] 绑定到 IP: {local_ip}")
    print(f"[嗅探器] 本地IP列表: {list(local_ips)}")

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        s.bind((local_ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.settimeout(0.5)
        if hasattr(socket, 'SIO_RCVALL') and psutil.WINDOWS:
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"[嗅探器] 成功绑定到 {local_ip}")
    except Exception as e:
        print(f"嗅探器初始化失败: {e}，请以管理员权限运行")
        return

    while running and not (stop_event is not None and stop_event.is_set()):
        try:
            raw = s.recvfrom(65535)[0]
            iph = struct.unpack('!BBHHHBBH4s4s', raw[0:20])
            if iph[6] != 17:
                continue
            ihl = (iph[0] & 0xF) * 4
            udph = struct.unpack('!HHHH', raw[ihl:ihl + 8])
            src_port = udph[0]
            dst_port = udph[1]
            if not (src_port in gta_ports or dst_port in gta_ports):
                continue
            s_ip = socket.inet_ntoa(iph[8])
            d_ip = socket.inet_ntoa(iph[9])

            if s_ip in local_ips:
                remote = d_ip
            elif d_ip in local_ips:
                remote = s_ip
            else:
                continue

            if remote.startswith(("224.", "239.", "255.")) or remote in local_ips:
                continue

            with data_lock:
                raw_bytes_map[remote] += len(raw)
        except:
            pass


def sampler(stop_event=None):
    global peers_map, raw_bytes_map, running
    while running and not (stop_event is not None and stop_event.is_set()):
        if stop_event is not None:
            if stop_event.wait(SAMPLE_INTERVAL):
                break
        else:
            time.sleep(SAMPLE_INTERVAL)
        if not running or (stop_event is not None and stop_event.is_set()):
            break
        with data_lock:
            current_ips = list(raw_bytes_map.keys())
        for ip in current_ips:
            if ip not in peers_map:
                peers_map[ip] = Peer(ip)
        for ip, peer in list(peers_map.items()):
            with data_lock:
                current_total = raw_bytes_map.get(ip, 0)
            peer.record_sample(current_total)
            stats = peer.get_summary()
            if stats and not stats['is_alive']:
                with data_lock:
                    if ip in peers_map:
                        del peers_map[ip]
                    if ip in raw_bytes_map:
                        del raw_bytes_map[ip]


def port_scanner(stop_event=None):
    global gta_ports, running
    while running and not (stop_event is not None and stop_event.is_set()):
        tmp = set()
        try:
            for p in psutil.process_iter(['name']):
                try:
                    if p.info['name'] and any(x in p.info['name'] for x in TARGET_PROCESS_KEYWORDS):
                        connections = p.net_connections(kind='udp')
                        for conn in connections:
                            if conn.laddr:
                                port = conn.laddr.port
                                if port in UDP_PORTS_TO_MONITOR:
                                    tmp.add(port)
                except:
                    pass
        except:
            pass
        all_ports = UDP_PORTS_TO_MONITOR.union(tmp)
        if all_ports != gta_ports:
            gta_ports = all_ports
        if stop_event is not None:
            stop_event.wait(5)
        else:
            time.sleep(5)


# ====================== 过滤器函数 ======================
def run_solo_filter():
    set_dll_search_path()
    try:
        import pydivert
        filter_str = "(udp.DstPort == 6672 and udp.PayloadLength > 0) and ip"
        solo_filter = pydivert.WinDivert(filter_str)
        solo_filter.open()
    except Exception as e:
        print(f"卡单人战局过滤器启动失败: {e}")
        return
    heartbeat_sizes = {12, 18, 63}
    while True:
        try:
            packet = solo_filter.recv(100)
            if packet is None:
                continue
            size = len(packet.payload)
            if size in heartbeat_sizes:
                solo_filter.send(packet)
                continue
            wrapper = 0
            magic = 0
            if size >= 5:
                wrapper = int.from_bytes(packet.raw[28:30], 'big')
                magic = int.from_bytes([packet.payload[4], packet.payload[4]], 'big')
            if size == wrapper:
                offset = packet.payload[2] ^ packet.payload[4]
                code = 0
                alt = 0
                if offset == 17 and size >= 27:
                    code = int.from_bytes(packet.payload[25:27], 'big')
                    alt = packet.payload[24]
                elif offset == 49 and size >= 91:
                    code = int.from_bytes(packet.payload[89:91], 'big')
                dtls = {0xfeff, 0xfefd}
                if code ^ magic in dtls:
                    solo_filter.send(packet)
                    continue
                if alt ^ packet.payload[4] in {0x39, 0x31, 0x29}:
                    solo_filter.send(packet)
                    continue
                if code ^ magic < 0x10:
                    solo_filter.send(packet)
                    continue
        except Exception:
            pass


def run_locked_filter(counter, msg_queue):
    set_dll_search_path()
    try:
        import pydivert
        filter_str = "udp.DstPort == 6672 and udp.PayloadLength > 0 and ip"
        w = pydivert.WinDivert(filter_str)
        w.open()
        print("战局锁已启动（锁定模式）")
        matchmaking_sizes = {191, 207, 223, 239}
        while True:
            packet = w.recv()
            if packet is None:
                continue
            size = len(packet.payload)
            if size in matchmaking_sizes:
                with counter.get_lock():
                    counter.value += 1
                if packet.is_inbound:
                    blocked_ip = packet.src_addr
                else:
                    blocked_ip = packet.dst_addr
                server_type = get_rockstar_server_type(blocked_ip, None, None)
                try:
                    msg_queue.put((blocked_ip, server_type), timeout=0.1)
                except queue.Full:
                    pass
                continue
            w.send(packet)
    except Exception as e:
        print(f"战局锁过滤器启动失败: {e}")


def run_endpoint_lock_filter(whitelist, msg_queue, counter=None):
    set_dll_search_path()
    try:
        import pydivert
        filter_str = "(udp.DstPort == 6672 and udp.PayloadLength > 0) and ip"
        w = pydivert.WinDivert(filter_str)
        w.open()
        print("战局锁已启动（端点白名单模式）")
        heartbeat_sizes = {12, 18, 63}
        while True:
            packet = w.recv()
            if packet is None:
                continue
            if not packet.is_inbound:
                w.send(packet)
                continue
            size = len(packet.payload)
            if size in heartbeat_sizes:
                w.send(packet)
                continue
            endpoint = (packet.src_addr, packet.src_port)
            if endpoint in whitelist:
                w.send(packet)
            else:
                if counter is not None:
                    with counter.get_lock():
                        counter.value += 1
                ip = packet.src_addr
                server_type = get_rockstar_server_type(ip, None, None)
                if server_type == "官方-中转服务器":
                    try:
                        msg_queue.put((ip, server_type), timeout=0.1)
                    except queue.Full:
                        pass
                continue
    except Exception as e:
        print(f"战局锁过滤器启动失败: {e}")


def run_hybrid_lock_filter(whitelist, counter, msg_queue):
    set_dll_search_path()
    try:
        import pydivert
        filter_str = "(udp.DstPort == 6672 and udp.PayloadLength > 0) and ip"
        w = pydivert.WinDivert(filter_str)
        w.open()
        print("战局锁已启动（握手包+端点白名单模式）")
        heartbeat_sizes = {12, 18, 63}
        matchmaking_sizes = {191, 207, 223, 239}
        whitelist_ips = {ip for ip, _port in whitelist}
        while True:
            packet = w.recv()
            if packet is None:
                continue
            size = len(packet.payload)
            if not packet.is_inbound:
                if size in matchmaking_sizes and packet.dst_addr not in whitelist_ips:
                    with counter.get_lock():
                        counter.value += 1
                    ip = packet.dst_addr
                    server_type = get_rockstar_server_type(ip, None, None)
                    if server_type == "官方-中转服务器":
                        try:
                            msg_queue.put((ip, server_type), timeout=0.1)
                        except queue.Full:
                            pass
                    continue
                w.send(packet)
                continue
            if size in heartbeat_sizes:
                w.send(packet)
                continue
            endpoint = (packet.src_addr, packet.src_port)
            if endpoint in whitelist:
                w.send(packet)
            else:
                with counter.get_lock():
                    counter.value += 1
                ip = packet.src_addr
                server_type = get_rockstar_server_type(ip, None, None)
                if server_type == "官方-中转服务器":
                    try:
                        msg_queue.put((ip, server_type), timeout=0.1)
                    except queue.Full:
                        pass
                continue
    except Exception as e:
        print(f"战局锁过滤器启动失败: {e}")


def blocker_process_func(local_ip, cmd_queue):
    set_dll_search_path()
    import pydivert
    import time
    import queue

    port_list = ' or '.join(f'udp.DstPort == {p}' for p in UDP_PORTS_TO_MONITOR)
    filter_str = f"({port_list}) and ip"
    w = None
    try:
        w = pydivert.WinDivert(filter_str)
        w.open()
        print("[阻断进程] 过滤器已启动")
    except Exception as e:
        print(f"[阻断进程] 启动失败: {e}")
        return

    blocked_ips = set()
    temp_blocked = {}

    while True:
        try:
            cmd = cmd_queue.get_nowait()
            if cmd is None:
                break
            if cmd[0] == 'block':
                _, ip, permanent, duration_sec = cmd
                if permanent:
                    blocked_ips.add(ip)
                    print(f"[阻断进程] 永久阻断: {ip}")
                else:
                    temp_blocked[ip] = time.time() + duration_sec
                    print(f"[阻断进程] 临时阻断: {ip} ({duration_sec}s)")
            elif cmd[0] == 'unblock':
                _, ip = cmd
                if ip in blocked_ips:
                    blocked_ips.discard(ip)
                    print(f"[阻断进程] 解除永久: {ip}")
                if ip in temp_blocked:
                    del temp_blocked[ip]
                    print(f"[阻断进程] 解除临时: {ip}")
        except queue.Empty:
            pass

        now = time.time()
        for ip in list(temp_blocked.keys()):
            if now >= temp_blocked[ip]:
                del temp_blocked[ip]
                print(f"[阻断进程] 临时超时解除: {ip}")

        try:
            packet = w.recv()
            if packet is None:
                continue
            if not packet.is_inbound:
                w.send(packet)
                continue
            src_ip = packet.src_addr
            if local_ip and src_ip == local_ip:
                w.send(packet)
                continue
            if src_ip in blocked_ips or src_ip in temp_blocked:
                continue
            else:
                w.send(packet)
        except Exception as e:
            print(f"[阻断进程] 异常: {e}")
            break

    if w:
        w.close()
    print("[阻断进程] 退出")


# ====================== 按需阻断管理器 ======================
class OnDemandBlocker:
    def __init__(self):
        self.blocked_ips = set()
        self.temp_blocked = {}
        self.process = None
        self.cmd_queue = None
        self.running = False
        self.local_ip = None
        self.lock = threading.Lock()
        self._stop_event = threading.Event()
        self._check_thread = None
        self._check_running = False

    def set_local_ip(self, ip):
        self.local_ip = ip

    def check_driver(self):
        try:
            w = pydivert.WinDivert("false")
            w.open()
            w.close()
            return True
        except Exception as e:
            print(f"[阻断] 驱动检查失败: {e}")
            return False

    def _start_internal(self):
        if self.running:
            return
        if not self.check_driver():
            print("[阻断] WinDivert 驱动不可用，阻断功能将无效")
            return

        self._stop_event.clear()
        self.cmd_queue = multiprocessing.Queue()
        self.process = multiprocessing.Process(
            target=blocker_process_func,
            args=(self.local_ip, self.cmd_queue),
            daemon=True
        )
        self.process.start()
        self.running = True
        self._start_check_thread()
        print("[阻断] 阻断进程已按需启动")

    def _start_check_thread(self):
        if self._check_running:
            return
        self._check_running = True
        self._check_thread = threading.Thread(target=self._check_temp_blocked, daemon=True)
        self._check_thread.start()

    def _check_temp_blocked(self):
        while self._check_running and self.running:
            time.sleep(1)
            now = time.time()
            expired_ips = []
            with self.lock:
                for ip, expire_time in list(self.temp_blocked.items()):
                    if now >= expire_time:
                        expired_ips.append(ip)
            for ip in expired_ips:
                print(f"[阻断] 临时阻断已超时，自动解除: {ip}")
                self.unblock_ip(ip)

    def _stop_check_thread(self):
        self._check_running = False
        if self._check_thread and self._check_thread.is_alive():
            try:
                self._check_thread.join(0.1)
            except RuntimeError:
                pass
        self._check_thread = None

    def _stop_internal(self, timeout=0.5):
        if not self.running:
            return

        self.running = False
        self._stop_event.set()

        if self.cmd_queue:
            try:
                self.cmd_queue.put(None, timeout=0.1)
            except:
                pass

        if self.process is not None:
            try:
                if self.process.is_alive():
                    self.process.join(timeout)
                if self.process.is_alive():
                    self.process.terminate()
                    self.process.join(0.5)
                if self.process.is_alive():
                    try:
                        self.process.kill()
                    except AttributeError:
                        pass
                    self.process.join(0.5)
            except Exception as e:
                print(f"[阻断] 停止进程时出错: {e}")
            finally:
                self.process = None
                self.cmd_queue = None
                self._stop_check_thread()
                print("[阻断] 阻断进程已停止")
        else:
            self.cmd_queue = None
            self._stop_check_thread()
            print("[阻断] 阻断进程已停止")

    def block_ip(self, ip, permanent=True, duration_sec=30):
        if not self.check_driver():
            print("[阻断] 驱动不可用，无法阻断")
            return False
        if self.local_ip and ip == self.local_ip:
            print(f"[阻断] 拒绝阻断本机 IP {ip}")
            return False

        if not self.running:
            self._start_internal()
            if not self.running:
                print("[阻断] 阻断进程启动失败")
                return False

        try:
            self.cmd_queue.put(('block', ip, permanent, duration_sec), timeout=0.5)
            with self.lock:
                if permanent:
                    self.blocked_ips.add(ip)
                else:
                    self.temp_blocked[ip] = time.time() + duration_sec
            print(f"[阻断] 已添加阻断: {ip} ({'永久' if permanent else '临时'})")
            return True
        except queue.Full:
            print("[阻断] 命令队列已满")
            return False

    def unblock_ip(self, ip):
        if self.running:
            try:
                self.cmd_queue.put(('unblock', ip), timeout=0.5)
            except:
                pass

        with self.lock:
            if ip in self.blocked_ips:
                self.blocked_ips.discard(ip)
                print(f"[阻断] 已解除永久阻断: {ip}")
            if ip in self.temp_blocked:
                del self.temp_blocked[ip]
                print(f"[阻断] 已解除临时阻断: {ip}")

        if self.running and not self.blocked_ips and not self.temp_blocked:
            self._stop_internal()

    def kick_ip(self, ip):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            kick_packet = bytearray()
            kick_packet.extend(b'\x00' * 4)
            kick_packet.extend(b'\x01\x00\x00\x00')
            kick_packet.extend(struct.pack('!I', 0xFFFFFFFF))
            kick_packet.extend(b'\x00' * 20)
            sock.sendto(kick_packet, (ip, 6672))
            time.sleep(0.05)
            sock.sendto(kick_packet, (ip, 6672))
            sock.close()
            print(f"[踢人] 已发送踢人包到 {ip}")
            return True
        except Exception as e:
            print(f"[踢人] 失败: {e}")
            return False

    def is_blocked(self, ip):
        with self.lock:
            if ip in self.blocked_ips:
                return True, "永久"
            if ip in self.temp_blocked:
                remaining = int(self.temp_blocked[ip] - time.time())
                return True, f"临时({remaining}s)"
            return False, ""

    def get_blocked(self):
        now = time.time()
        with self.lock:
            result = {}
            for ip in self.blocked_ips:
                result[ip] = -1
            for ip, t in self.temp_blocked.items():
                remaining = max(0, int(t - now))
                result[ip] = remaining
            return result

    def stop(self):
        with self.lock:
            self._stop_check_thread()
            self._stop_internal()
            self.blocked_ips.clear()
            self.temp_blocked.clear()


# ====================== 进程监控线程 ======================
class ProcessMonitorThread(QThread):
    process_exited = Signal(list)

    def __init__(self):
        super().__init__()
        self.running = True
        self.ip_first_seen = {}
        self.enabled = False

    def update_ips(self, peers):
        if not self.enabled:
            return
        now = time.time()
        for ip in peers.keys():
            if ip not in self.ip_first_seen:
                self.ip_first_seen[ip] = now

    def set_enabled(self, enabled):
        self.enabled = enabled
        if not enabled:
            self.ip_first_seen.clear()

    def run(self):
        last_alive = True
        while self.running:
            process_exists = False
            for proc in psutil.process_iter(['name']):
                try:
                    name = proc.info['name']
                    if name and any(kw in name for kw in TARGET_PROCESS_KEYWORDS):
                        process_exists = True
                        break
                except:
                    pass
            if not process_exists and last_alive:
                if self.enabled:
                    now = time.time()
                    recent_ips = [ip for ip, ts in self.ip_first_seen.items() if now - ts <= 3]
                    if recent_ips:
                        self.process_exited.emit(recent_ips)
                last_alive = False
            elif process_exists:
                last_alive = True
            time.sleep(1)

    def stop(self):
        self.running = False


# ====================== 加速器检测线程 ======================
class AcceleratorTestThread(QThread):
    output = Signal(str)
    finished_signal = Signal()

    def __init__(self, phy_ip, virt_ip):
        super().__init__()
        self.phy_ip = phy_ip
        self.virt_ip = virt_ip
        self.running = True

    def stop(self):
        self.running = False

    def run(self):
        w = None
        try:
            import pydivert
            self.output.emit("=" * 70)
            self.output.emit("开始加速器有效性检测")
            self.output.emit(f"物理网卡IP: {self.phy_ip}")
            self.output.emit(f"虚拟网卡IP: {self.virt_ip}")
            self.output.emit("=" * 70)
            self.output.emit("请确保游戏处于在线战局并有其他玩家...")
            self.output.emit("检测将持续10秒...")

            phy_packets = set()
            virt_packets = set()
            official_ips = TRADE_SERVER_IPS | CLOUD_SAVE_SERVER_IPS

            port_list = ' or '.join(f'(udp.SrcPort == {p} or udp.DstPort == {p})' for p in UDP_PORTS_TO_MONITOR)
            filter_str = f"({port_list}) and ip"

            self.output.emit("正在启动网络过滤器...")
            w = pydivert.WinDivert(filter_str)
            w.open()
            self.output.emit("过滤器已启动，开始捕获数据包...")

            start_time = time.time()
            packet_count = 0
            timeout_count = 0

            while self.running and (time.time() - start_time) < 10:
                try:
                    packet = w.recv(100)
                    if packet is None:
                        timeout_count += 1
                        if timeout_count % 10 == 0:
                            self.output.emit(f"等待数据包... (已等待 {int(time.time() - start_time)} 秒)")
                        continue
                    timeout_count = 0

                    packet_count += 1
                    if packet_count % 5 == 0:
                        self.output.emit(f"已捕获 {packet_count} 个数据包...")

                    if packet.udp is None:
                        w.send(packet)
                        continue

                    src_ip = packet.src_addr
                    dst_ip = packet.dst_addr

                    if src_ip == self.phy_ip or src_ip == self.virt_ip:
                        remote = dst_ip
                    else:
                        remote = src_ip

                    if remote in official_ips:
                        w.send(packet)
                        continue

                    is_rockstar = False
                    for r in ROCKSTAR_IP_RANGES:
                        if remote.startswith(r):
                            is_rockstar = True
                            break
                    if is_rockstar:
                        w.send(packet)
                        continue

                    if remote.startswith(('224.', '239.', '255.', '127.', '0.')):
                        w.send(packet)
                        continue

                    if src_ip == self.phy_ip or dst_ip == self.phy_ip:
                        phy_packets.add(remote)
                    if src_ip == self.virt_ip or dst_ip == self.virt_ip:
                        virt_packets.add(remote)

                    w.send(packet)

                except Exception as e:
                    if "timeout" in str(e).lower():
                        continue
                    else:
                        self.output.emit(f"处理数据包时出错: {e}")
                        break

            self.output.emit("")
            self.output.emit("=" * 70)
            self.output.emit("检测结果")
            self.output.emit("=" * 70)
            self.output.emit(f"物理网卡({self.phy_ip}) 检测到 {len(phy_packets)} 个P2P连接")
            self.output.emit(f"虚拟网卡({self.virt_ip}) 检测到 {len(virt_packets)} 个P2P连接")
            self.output.emit(f"总共捕获 {packet_count} 个数据包")
            self.output.emit("")

            if packet_count == 0:
                self.output.emit("⚠️ 警告: 未捕获到任何数据包")
                self.output.emit("可能原因:")
                self.output.emit("  - 游戏未进入在线战局")
                self.output.emit("  - 战局无其他玩家")
                self.output.emit("  - IP地址配置错误")
                self.output.emit("  - 杀毒软件/防火墙阻止了WinDivert")
            elif len(virt_packets) == 0 and len(phy_packets) == 0:
                self.output.emit("⚠️ 警告: 两个网卡均未检测到P2P游戏连接")
                self.output.emit("可能原因: 游戏未进入在线战局 / 战局无其他玩家 / IP地址错误")
            elif len(virt_packets) > 0 and len(phy_packets) > 0:
                self.output.emit("⚠️ 注意：加速器加速可能已失效")
                self.output.emit("P2P连接同时出现在物理网卡和虚拟网卡上")
                if len(virt_packets) > len(phy_packets) * 2:
                    self.output.emit("流量分析: 虚拟网卡流量占优 → 加速器部分工作")
                elif len(phy_packets) > len(virt_packets) * 2:
                    self.output.emit("流量分析: 物理网卡流量占优 → 大部分流量未经过加速器")
                else:
                    self.output.emit("流量分析: 两个网卡流量相当 → 流量严重分流")
                self.output.emit("建议：重启加速器并更换节点，或使用进程模式")
            elif len(virt_packets) > len(phy_packets) * 3:
                self.output.emit("✅ 加速器状态: 正常加速")
            elif len(phy_packets) > len(virt_packets) * 3:
                self.output.emit("⚠️⚠️⚠️ 加速器状态: 可能为假加速 ⚠️⚠️⚠️")
                self.output.emit("建议：更换加速器或联系客服")

            self.output.emit("")
            self.output.emit("=" * 70)

        except Exception as e:
            self.output.emit(f"检测出错: {e}")
            import traceback
            self.output.emit(traceback.format_exc())
        finally:
            if w:
                try:
                    w.close()
                except:
                    pass
            self.finished_signal.emit()


# ====================== 战局管理器 ======================
class RevealOverlay(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self._cursor = None

    def set_cursor(self, pos):
        self._cursor = pos
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        parent = self.parentWidget()
        if parent is not None:
            dpr = self.devicePixelRatioF() or 1.0
            backdrop = QPixmap(int(self.width() * dpr), int(self.height() * dpr))
            backdrop.setDevicePixelRatio(dpr)
            backdrop.fill(Qt.GlobalColor.transparent)
            parent.render(backdrop, QPoint(0, 0), QRegion(), QWidget.RenderFlag.DrawWindowBackground)
            painter.drawPixmap(0, 0, backdrop)
        if self._cursor is None:
            return
        accent = QColor(CURRENT_ACCENT)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        parent = self.parent()
        if parent is not None and parent.objectName() == "NavigationTile":
            radius = 0.0
        elif parent is not None and parent.objectName() == "NavigationToggle":
            radius = 2.0
        else:
            radius = 3.0
        path = QPainterPath()
        path.addRoundedRect(rect, radius, radius)

        glow = QRadialGradient(QPointF(self._cursor), 160.0)
        color = QColor(accent)
        color.setAlpha(32)
        glow.setColorAt(0.0, color)
        edge = QColor(accent)
        edge.setAlpha(0)
        glow.setColorAt(1.0, edge)
        painter.fillPath(path, QBrush(glow))

        border = QRadialGradient(QPointF(self._cursor), 90.0)
        color = QColor(accent).lighter(115)
        color.setAlpha(255)
        border.setColorAt(0.0, color)
        edge = QColor(accent)
        edge.setAlpha(0)
        border.setColorAt(1.0, edge)
        painter.setPen(QPen(QBrush(border), 1.0))
        painter.drawPath(path)


class UwpNavButton(QAbstractButton):
    def __init__(self, glyph, label, checkable=True, parent=None):
        super().__init__(parent)
        self.glyph = glyph
        self.label = label
        self._expanded = False
        self.setObjectName("NavigationTile")
        self.setCheckable(checkable)
        self.setToolTip(label)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedSize(52, 52)

    def set_expanded(self, expanded):
        if expanded == self._expanded:
            return
        self._expanded = expanded
        self.setFixedSize(204 if expanded else 52, 52)
        self.update()

    def paintEvent(self, event):
        tokens = get_theme_tokens()
        accent = QColor(CURRENT_ACCENT)
        text_color = QColor(tokens["text"])
        icon_color = QColor(accent) if self.isChecked() else text_color

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        glyph_font = QFont("Segoe Fluent Icons")
        if not QFontDatabase.hasFamily("Segoe Fluent Icons"):
            glyph_font = QFont("Segoe MDL2 Assets")
        glyph_font.setPixelSize(24)

        if self._expanded:
            painter.setFont(glyph_font)
            painter.setPen(icon_color)
            painter.drawText(QRect(14, 0, 24, self.height()), Qt.AlignmentFlag.AlignCenter, self.glyph)
            text_font = QFont(APP_FONT_FAMILY)
            text_font.setPointSize(10)
            painter.setFont(text_font)
            painter.setPen(text_color)
            width = self.width() - 62
            text = painter.fontMetrics().elidedText(self.label, Qt.TextElideMode.ElideRight, width)
            painter.drawText(QRect(52, 0, width, self.height()),
                             int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), text)
        else:
            painter.setFont(glyph_font)
            painter.setPen(icon_color)
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.glyph)

        if self.hasFocus():
            painter.setPen(QPen(accent, 1.0))
            painter.drawRect(self.rect().adjusted(0, 0, -1, -1))


class SnapPreviewWindow(QWidget):
    def __init__(self):
        super().__init__(None, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
                         | Qt.WindowType.WindowStaysOnTopHint
                         | Qt.WindowType.WindowTransparentForInput)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setObjectName("SnapPreview")

    def show_preview(self, rect):
        self._accent = get_system_accent_color()
        self.setGeometry(rect)
        self.show()
        self.raise_()

    def hide_preview(self):
        self.hide()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        accent = getattr(self, "_accent", None) or get_system_accent_color()
        fill = QColor(accent)
        fill.setAlpha(48)
        pen = QPen(accent)
        pen.setWidth(2)
        painter.setPen(pen)
        painter.setBrush(fill)
        painter.drawRoundedRect(self.rect().adjusted(3, 3, -3, -3), 10, 10)


class SessionManager:
    def __init__(self):
        self.solo_process = None
        self.locked_process = None
        self.solo_running = False
        self.locked_running = False
        self.locked_counter = None
        self.locked_msg_queue = None

    def start_solo_session(self):
        if self.solo_running:
            return False, "卡单人战局已在运行中"
        if self.locked_running:
            return False, "请先关闭战局锁"
        self.solo_running = True
        self.solo_process = multiprocessing.Process(target=run_solo_filter, daemon=True)
        self.solo_process.start()
        return True, "卡单人战局已启动"

    def stop_solo_session(self):
        if not self.solo_running:
            return False, "卡单人战局未运行"
        self.solo_running = False
        proc = self.solo_process
        if proc is not None:
            if proc.is_alive():
                proc.terminate()
                proc.join(1.0)
            if proc.is_alive():
                proc.kill()
                proc.join(0.5)
            self.solo_process = None
        return True, "卡单人战局已停止"

    def start_locked_session(self):
        if self.locked_running:
            return False, "战局锁已在运行中"
        if self.solo_running:
            return False, "请先关闭卡单人战局"
        self.locked_running = True
        self.locked_counter = multiprocessing.Value('i', 0)
        self.locked_msg_queue = multiprocessing.Queue()
        self.locked_process = multiprocessing.Process(
            target=run_locked_filter,
            args=(self.locked_counter, self.locked_msg_queue),
            daemon=True
        )
        self.locked_process.start()
        return True, "握手包战局锁已启动"

    def stop_locked_session(self):
        if not self.locked_running:
            return False, "战局锁未运行"
        self.locked_running = False
        proc = self.locked_process
        if proc is not None:
            if proc.is_alive():
                proc.terminate()
                proc.join(1.0)
            if proc.is_alive():
                proc.kill()
                proc.join(0.5)
            self.locked_process = None
        self.locked_counter = None
        return True, "战局锁已停止"

    def stop_all(self):
        if self.solo_running:
            self.stop_solo_session()
        if self.locked_running:
            self.stop_locked_session()


# ====================== 设置对话框 ======================
class SettingsDialog(QDialog):
    def __init__(self, main_window: "MainWindow" = None):
        super().__init__(main_window)
        self.main_window = main_window
        self.setWindowTitle("软件设置")
        self.setModal(True)
        self.setFixedWidth(460)
        layout = QVBoxLayout(self)
        group_settings = QGroupBox("功能与快捷键设置")
        g_layout = QVBoxLayout(group_settings)
        self.chk_hotkeys = QCheckBox("启用快捷键卡单人战局与战局锁功能")
        self.chk_hotkeys.setChecked(self.main_window.enable_hotkeys)
        self.chk_hotkeys.toggled.connect(self.on_hotkeys_toggled)
        g_layout.addWidget(self.chk_hotkeys)
        self.chk_hotkey_sound = QCheckBox("启用快捷键音效")
        self.chk_hotkey_sound.setChecked(self.main_window.enable_hotkey_sound)
        self.chk_hotkey_sound.setEnabled(self.main_window.enable_hotkeys)
        g_layout.addWidget(self.chk_hotkey_sound)
        mode_layout = QHBoxLayout()
        mode_layout.addWidget(QLabel("快捷键触发的战局锁模式:"))
        self.combo_lock_mode = QComboBox()
        self.combo_lock_mode.addItem("端点白名单战局锁", "v2")
        self.combo_lock_mode.addItem("握手包战局锁", "v1")
        self.combo_lock_mode.addItem("握手包+端点白名单战局锁", "v3")
        mode_index = self.combo_lock_mode.findData(self.main_window.hotkey_lock_mode)
        self.combo_lock_mode.setCurrentIndex(mode_index if mode_index >= 0 else 0)
        mode_layout.addWidget(self.combo_lock_mode)
        g_layout.addLayout(mode_layout)
        self.chk_minimize = QCheckBox("启用最小化到系统托盘功能")
        self.chk_minimize.setChecked(self.main_window.enable_minimize)
        g_layout.addWidget(self.chk_minimize)
        self.chk_block_sound = QCheckBox("启用阻止加入提示音")
        self.chk_block_sound.setChecked(self.main_window.enable_block_sound)
        g_layout.addWidget(self.chk_block_sound)
        layout.addWidget(group_settings)

        group_hotkeys = QGroupBox("快捷键设置")
        hotkey_layout = QFormLayout(group_hotkeys)
        self.hotkey_solo_edit = QKeySequenceEdit()
        self.hotkey_lock_edit = QKeySequenceEdit()
        if hasattr(self.hotkey_solo_edit, "setMaximumSequenceLength"):
            self.hotkey_solo_edit.setMaximumSequenceLength(1)
        if hasattr(self.hotkey_lock_edit, "setMaximumSequenceLength"):
            self.hotkey_lock_edit.setMaximumSequenceLength(1)
        self.hotkey_solo_edit.setKeySequence(QKeySequence(self.main_window.hotkey_solo))
        self.hotkey_lock_edit.setKeySequence(QKeySequence(self.main_window.hotkey_lock))
        hotkey_layout.addRow("卡单人战局快捷键:", self.hotkey_solo_edit)
        hotkey_layout.addRow("战局锁快捷键:", self.hotkey_lock_edit)
        layout.addWidget(group_hotkeys)

        group_maintain = QGroupBox("自助修复")
        m_layout = QVBoxLayout(group_maintain)
        m_layout.setSpacing(2)
        m_layout.setContentsMargins(10, 10, 10, 10)
        self.fix_windivert_btn = QPushButton("尝试修复WinDivert驱动")
        self.fix_windivert_btn.clicked.connect(self.main_window.on_fix_windivert)
        if self.main_window.driver_available:
            self.fix_windivert_btn.setEnabled(False)
            self.fix_windivert_btn.setToolTip("驱动已正常，无需修复")
        m_layout.addWidget(self.fix_windivert_btn)
        tip2 = QLabel("重置当前WinDivert驱动，按下确定后将会进行清理并自动重启程序")
        tip2.setStyleSheet("color: gray; font-size: 9px; padding: 0px; margin: 0px;")
        tip2.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        m_layout.addWidget(tip2)
        layout.addWidget(group_maintain)

        group_about = QGroupBox("关于")
        about_layout = QVBoxLayout(group_about)
        about_layout.setSpacing(4)
        version_label = QLabel("版本号：Public V3.2")
        about_layout.addWidget(version_label)
        accent_hex = get_system_accent_color().name()
        author_label = QLabel(
            '作者：<a href="https://space.bilibili.com/275185681" '
            f'style="color:{accent_hex}; text-decoration:none;">@白发飘飘火柴人</a>')
        author_label.setTextFormat(Qt.TextFormat.RichText)
        author_label.setOpenExternalLinks(True)
        author_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        about_layout.addWidget(author_label)
        repo_url = "https://github.com/FlowingWhiteHairMatchstickMan/GTAO_PC_NetworkChecker"
        repo_label = QLabel(
            f'开源地址：<a href="{repo_url}" '
            f'style="color:{accent_hex}; text-decoration:none;">{repo_url}</a>')
        repo_label.setTextFormat(Qt.TextFormat.RichText)
        repo_label.setOpenExternalLinks(True)
        repo_label.setWordWrap(True)
        repo_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        about_layout.addWidget(repo_label)
        layout.addWidget(group_about)
        layout.addStretch()
        btn_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btn_box.accepted.connect(self.accept)
        btn_box.rejected.connect(self.reject)
        layout.addWidget(btn_box)
        self.adjustSize()

    def on_hotkeys_toggled(self, checked):
        self.chk_hotkey_sound.setEnabled(checked)

    def accept(self):
        self.main_window.enable_hotkeys = self.chk_hotkeys.isChecked()
        self.main_window.enable_hotkey_sound = self.chk_hotkey_sound.isChecked()
        self.main_window.enable_minimize = self.chk_minimize.isChecked()
        self.main_window.enable_block_sound = self.chk_block_sound.isChecked()
        self.main_window.hotkey_lock_mode = self.combo_lock_mode.currentData()
        solo_shortcut = self.hotkey_solo_edit.keySequence().toString(
            QKeySequence.SequenceFormat.PortableText).split(", ")[0].strip()
        lock_shortcut = self.hotkey_lock_edit.keySequence().toString(
            QKeySequence.SequenceFormat.PortableText).split(", ")[0].strip()
        if not _parse_hotkey(solo_shortcut):
            solo_shortcut = "Alt+,"
        if not _parse_hotkey(lock_shortcut):
            lock_shortcut = "Alt+."
        self.main_window.hotkey_solo = solo_shortcut
        self.main_window.hotkey_lock = lock_shortcut
        self.main_window.save_settings()
        print(f"[设置] 已保存: Hotkeys={self.main_window.enable_hotkeys}, LockMode={self.main_window.hotkey_lock_mode}, SoloKey={self.main_window.hotkey_solo}, LockKey={self.main_window.hotkey_lock}")
        super().accept()


# ====================== 战局控制标签页 ======================
class SessionControlTab(QWidget):
    def __init__(self, parent: "MainWindow"):
        super().__init__(parent)
        self.main_window = parent
        self.session_manager = SessionManager()
        self.lock_count_timer = QTimer()
        self.lock_count_timer.timeout.connect(self.update_lock_count)
        self.last_played_block_count = 0
        self.current_mode = None
        self.collector_running = False
        self.collector_thread = None
        self.endpoint_last_seen = {}
        self.endpoint_lock = threading.Lock()
        self.filter_process_v2 = None
        self.msg_queue_v2 = None
        self.start_v2_thread = None
        self.blocked_count_v2 = 0
        self.async_filter_counter = None
        self.v2_is_starting = False
        self.start_collecting()
        self.setup_ui()

    # ==================== 采集方法 ====================
    def start_collecting(self):
        if self.collector_running:
            return
        self.collector_running = True
        self.collector_thread = threading.Thread(target=self._collector_loop, daemon=True)
        self.collector_thread.start()

    def stop_collecting(self):
        self.collector_running = False
        if self.collector_thread and self.collector_thread.is_alive():
            self.collector_thread.join(timeout=1)

    def _collector_loop(self):
        try:
            with pydivert.WinDivert("(udp.DstPort == 6672 and udp.PayloadLength > 0) and ip") as w:
                while self.collector_running:
                    try:
                        packet = w.recv()
                        w.send(packet)
                        if packet.is_inbound:
                            endpoint = (packet.src_addr, packet.src_port)
                            with self.endpoint_lock:
                                self.endpoint_last_seen[endpoint] = time.time()
                    except Exception:
                        continue
        except Exception as e:
            print(f"[采集] 异常: {e}")

    # ==================== 主题相关 ====================
    def apply_running_style(self, label):
        label.setStyleSheet(f"color: {get_theme_tokens()['success']};")

    def refresh_theme_colors(self):
        if self.session_manager.solo_running:
            self.apply_running_style(self.solo_status_label)
        if self.current_mode in ("v1", "v2", "v3"):
            self.apply_running_style(self.locked_status_label)

    # ==================== UI 布局 ====================
    def setup_ui(self):
        layout = QVBoxLayout(self)

        self.status_group = QGroupBox("当前状态")
        status_layout = QFormLayout(self.status_group)
        self.solo_status_label = QLabel("未启动")
        self.locked_status_label = QLabel("未启动")
        self.locked_block_count_label = QLabel("0")
        status_layout.addRow("卡单人战局:", self.solo_status_label)
        status_layout.addRow("战局锁:", self.locked_status_label)
        status_layout.addRow("已阻止的网络包个数:", self.locked_block_count_label)
        layout.addWidget(self.status_group)

        btn_group = QGroupBox("控制面板")
        btn_layout = QHBoxLayout(btn_group)
        self.solo_start_btn = QPushButton("启动卡单人战局")
        self.solo_start_btn.clicked.connect(self.start_solo_session)
        self.solo_stop_btn = QPushButton("停止卡单人战局")
        self.solo_stop_btn.clicked.connect(self.stop_solo_session)
        self.locked_start_btn = QPushButton("启动握手包战局锁")
        self.locked_start_btn.clicked.connect(self.start_locked_session)
        self.locked_start_btn_v2 = QPushButton("启动端点白名单战局锁")
        self.locked_start_btn_v2.clicked.connect(self.start_locked_session_v2)
        self.locked_start_btn_v3 = QPushButton("启动握手包+端点白名单战局锁")
        self.locked_start_btn_v3.clicked.connect(self.start_locked_session_v3)
        self.locked_stop_btn = QPushButton("停止战局锁")
        self.locked_stop_btn.clicked.connect(self.stop_locked_session)

        for button in (self.solo_start_btn, self.solo_stop_btn, self.locked_start_btn,
                       self.locked_start_btn_v2, self.locked_start_btn_v3,
                       self.locked_stop_btn):
            button.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        for button in (self.solo_start_btn, self.solo_stop_btn):
            button.setSizePolicy(
                QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)

        solo_column = QVBoxLayout()
        solo_column.setSpacing(8)
        solo_column.addWidget(self.solo_start_btn, 1)
        solo_column.addWidget(self.solo_stop_btn, 1)
        lock_column = QVBoxLayout()
        lock_column.setSpacing(8)
        lock_column.addWidget(self.locked_start_btn)
        lock_column.addWidget(self.locked_start_btn_v2)
        lock_column.addWidget(self.locked_start_btn_v3)
        lock_column.addWidget(self.locked_stop_btn)
        btn_layout.addLayout(solo_column, 1)
        btn_layout.addLayout(lock_column, 1)
        btn_group.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout.addWidget(btn_group)

        log_group = QGroupBox("操作日志")
        log_layout = QVBoxLayout(log_group)
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        log_layout.addWidget(self.log_text)
        layout.addWidget(log_group)
        tip_label = QLabel(
            "使用建议：\n1. 先进入邀请战局。\n2. 邀请您的好友全部进入战局。\n3. 启动战局锁，此时新玩家与外挂玩家无法追入战局，但已连接的玩家不受影响。\n快捷键功能可在软件设置中自定义并开启或关闭。")
        tip_label.setWordWrap(True)
        font = tip_label.font()
        font.setPointSize(9)
        tip_label.setFont(font)
        tip_label.setObjectName("HintLabel")
        layout.addWidget(tip_label)

    # ==================== 卡单人战局 ====================
    def start_solo_session(self, bypass_msg=False):
        if self.current_mode in ('v1', 'v2', 'v3'):
            self.stop_locked_session(bypass_msg=True)

        success, msg = self.session_manager.start_solo_session()
        if success:
            self.current_mode = 'solo'
            self.solo_status_label.setText("运行中")
            self.apply_running_style(self.solo_status_label)
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 卡单人战局已启动")
        else:
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 卡单人战局启动失败: {msg}")

    def stop_solo_session(self, bypass_msg=False):
        success, msg = self.session_manager.stop_solo_session()
        if success:
            self.current_mode = None
            self.solo_status_label.setText("未启动")
            self.solo_status_label.setStyleSheet("")
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 卡单人战局已停止")
        else:
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 卡单人战局停止失败: {msg}")

    # ==================== 战局锁方式一 ====================
    def start_locked_session(self, bypass_msg=False):
        if self.current_mode in ('v2', 'v3'):
            self.stop_locked_session(bypass_msg=True)
        if self.current_mode == 'solo':
            self.stop_solo_session(bypass_msg=True)

        success, msg = self.session_manager.start_locked_session()
        if success:
            self.current_mode = 'v1'
            self.locked_status_label.setText("运行中")
            self.apply_running_style(self.locked_status_label)
            self.locked_block_count_label.setText("0")
            self.lock_count_timer.start(50)
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 握手包战局锁已启动")
        else:
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 握手包战局锁启动失败: {msg}")

    # ==================== 战局锁方式二（异步启动） ====================
    class StartV2Thread(QThread):
        finished_v2 = Signal(bool, str, bool)

        def __init__(self, parent_tab, bypass_msg=False, mode="v2"):
            super().__init__()
            self.parent_tab = parent_tab
            self.bypass_msg = bypass_msg
            self.mode = mode

        def run(self):
            try:
                self.parent_tab.stop_collecting()
                now = time.time()
                whitelist = set()
                with self.parent_tab.endpoint_lock:
                    for endpoint, last_seen in self.parent_tab.endpoint_last_seen.items():
                        if now - last_seen <= 5:
                            whitelist.add(endpoint)
                msg_queue = multiprocessing.Queue()
                counter = multiprocessing.Value('i', 0)
                if self.mode == 'v3':
                    proc = multiprocessing.Process(
                        target=run_hybrid_lock_filter,
                        args=(whitelist, counter, msg_queue),
                        daemon=True
                    )
                else:
                    proc = multiprocessing.Process(
                        target=run_endpoint_lock_filter,
                        args=(whitelist, msg_queue, counter),
                        daemon=True
                    )
                proc.start()
                whitelist_ips = sorted({ip for ip, _port in whitelist})
                ip_lines = []
                relay_detected = False
                for ip in whitelist_ips:
                    try:
                        server_type = get_rockstar_server_type(ip, None, None)
                    except Exception:
                        server_type = ""
                    if server_type == "官方-中转服务器":
                        ip_lines.append(f"{ip} [中转]")
                        relay_detected = True
                    else:
                        ip_lines.append(ip)
                if not whitelist:
                    msg = "白名单为空，可能导致其他玩家全部掉线"
                else:
                    msg = f"端点白名单生成，共 {len(whitelist)} 个端点"
                if ip_lines:
                    msg += "\n白名单IP:\n" + "\n".join(ip_lines)

                self.parent_tab.filter_process_v2 = proc
                self.parent_tab.msg_queue_v2 = msg_queue
                self.parent_tab.async_filter_counter = counter
                self.parent_tab.current_mode = self.mode
                self.parent_tab.blocked_count_v2 = 0
                self.parent_tab.last_played_block_count = 0
                self.finished_v2.emit(True, msg, relay_detected)
            except Exception as e:
                self.finished_v2.emit(False, f"启动失败: {e}", False)

    def start_locked_session_v2(self, bypass_msg=False):
        self._start_async_lock('v2', bypass_msg)

    def start_locked_session_v3(self, bypass_msg=False):
        self._start_async_lock('v3', bypass_msg)

    def _start_async_lock(self, mode, bypass_msg=False):
        if self.v2_is_starting:
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 战局锁正在启动中，请稍候...")
            return

        if self.current_mode == 'solo':
            self.stop_solo_session(bypass_msg=True)
        if self.current_mode in ('v1', 'v2', 'v3'):
            if self.current_mode == mode:
                self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 当前战局锁模式已在运行中")
                return
            self.stop_locked_session(bypass_msg=True)

        self.v2_is_starting = True
        button = self.locked_start_btn_v3 if mode == 'v3' else self.locked_start_btn_v2
        if not bypass_msg:
            button.setEnabled(False)
            button.setText("启动中...")

        self.start_v2_thread = self.StartV2Thread(self, bypass_msg, mode)
        self.start_v2_thread.finished_v2.connect(
            lambda s, m, relay, mode=mode: self._on_start_v2_finished(
                s, m, bypass_msg, mode, relay))
        self.start_v2_thread.start()

    def _on_start_v2_finished(self, success, msg, bypass_msg, mode='v2', relay_detected=False):
        self.v2_is_starting = False
        button = self.locked_start_btn_v3 if mode == 'v3' else self.locked_start_btn_v2
        button.setEnabled(True)
        button.setText("启动握手包+端点白名单战局锁" if mode == 'v3' else "启动端点白名单战局锁")

        if success:
            self.locked_status_label.setText("运行中")
            self.apply_running_style(self.locked_status_label)
            self.locked_block_count_label.setText("0")
            self.lock_count_timer.start(50)
            mode_text = "握手包+端点白名单战局锁" if mode == 'v3' else "端点白名单战局锁"
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] {mode_text}已启动")
            if "白名单为空" in msg:
                self.log_text.append(f"[{time.strftime('%H:%M:%S')}] [警告] {msg}")
            else:
                self.log_text.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            if relay_detected:
                self.log_text.append(
                    f"[{time.strftime('%H:%M:%S')}] 检测到有中转服务器连接，当前网络战局锁防护可能会被外挂突破，请注意安全！")
        else:
            self.current_mode = None
            if not self.collector_running:
                self.start_collecting()
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 战局锁启动失败: {msg}")

        self.start_v2_thread = None

    # ==================== 停止战局锁  ====================
    def stop_locked_session(self, bypass_msg=False):
        if self.current_mode is None or self.current_mode == 'solo':
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 当前没有运行中的战局锁")
            return

        mode = self.current_mode
        if mode == 'v1':
            success, msg = self.session_manager.stop_locked_session()
            if success:
                self.locked_status_label.setText("未启动")
                self.locked_status_label.setStyleSheet("")
                self.lock_count_timer.stop()
                self.locked_block_count_label.setText("-")
                self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 握手包战局锁已停止")
            else:
                self.log_text.append(f"[{time.strftime('%H:%M:%S')}] 握手包战局锁停止失败: {msg}")
                return
        elif mode in ('v2', 'v3'):
            if self.filter_process_v2 is not None:
                if self.filter_process_v2.is_alive():
                    self.filter_process_v2.terminate()
                    self.filter_process_v2.join(1.0)
                if self.filter_process_v2.is_alive():
                    self.filter_process_v2.kill()
                    self.filter_process_v2.join(0.5)
            self.filter_process_v2 = None
            self.msg_queue_v2 = None
            self.async_filter_counter = None
            self.blocked_count_v2 = 0
            self.locked_status_label.setText("未启动")
            self.locked_status_label.setStyleSheet("")
            self.lock_count_timer.stop()
            self.locked_block_count_label.setText("-")
            mode_text = "握手包+端点白名单战局锁" if mode == 'v3' else "端点白名单战局锁"
            self.log_text.append(f"[{time.strftime('%H:%M:%S')}] {mode_text}已停止")

        self.current_mode = None
        if not self.collector_running:
            self.start_collecting()

    # ==================== 定时更新阻止计数 ====================
    def update_lock_count(self):
        if self.current_mode is None:
            self.lock_count_timer.stop()
            self.locked_block_count_label.setText("-")
            return
        if self.current_mode == 'v1':
            counter = self.session_manager.locked_counter
            if counter is not None:
                current = counter.value
                self.locked_block_count_label.setText(str(current))
            msg_queue = self.session_manager.locked_msg_queue
            if msg_queue:
                count = 0
                while count < 100:
                    try:
                        item = msg_queue.get_nowait()
                        ip, server_type = item
                        timestamp = time.strftime('%H:%M:%S')
                        if server_type == "官方-中转服务器":
                            self.log_text.append(f"[{timestamp}] 已阻止此IP疑似加入请求：{ip} [中转]")
                        else:
                            self.log_text.append(f"[{timestamp}] 已阻止此IP疑似加入请求：{ip}")
                        count += 1
                    except queue.Empty:
                        break
        elif self.current_mode in ('v2', 'v3'):
            msg_queue = self.msg_queue_v2
            if msg_queue:
                count = 0
                while count < 100:
                    try:
                        item = msg_queue.get_nowait()
                        ip, server_type = item
                        timestamp = time.strftime('%H:%M:%S')
                        if server_type == "官方-中转服务器":
                            self.log_text.append(f"[{timestamp}] 已阻止此IP连接：{ip} [中转]")
                        else:
                            self.log_text.append(f"[{timestamp}] 已阻止此IP连接：{ip}")
                        count += 1
                    except queue.Empty:
                        break
            counter = self.async_filter_counter
            if counter is not None:
                self.blocked_count_v2 = int(counter.value)
            self.locked_block_count_label.setText(str(self.blocked_count_v2))
            if self.main_window.enable_block_sound and self.blocked_count_v2 > 0:
                if self.blocked_count_v2 % 10 == 0 and self.blocked_count_v2 != self.last_played_block_count:
                    self.main_window.play_sound(SOUND_BLOCK_ALERT)
                    self.last_played_block_count = self.blocked_count_v2


# ====================== 脚本主机锁定页面 ======================
class ScriptHostLockPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.parent_window = parent
        self._alive = True
        self._busy = False
        self._outcomes = queue.Queue()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        principle_title = QLabel("说明")
        principle_title_font = principle_title.font()
        principle_title_font.setBold(True)
        principle_title.setFont(principle_title_font)
        layout.addWidget(principle_title)

        principle_text = SESSION_HOST_PRINCIPLE_TEXT
        self.principle_label = QLabel(principle_text)
        self.principle_label.setTextFormat(Qt.TextFormat.RichText)
        self.principle_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction)
        self.principle_label.setOpenExternalLinks(True)
        self.principle_label.setWordWrap(True)
        self.principle_label.setAlignment(
            Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self.principle_label)

        mode_group = QGroupBox("主机优先级档位设置")
        mode_layout = QHBoxLayout(mode_group)
        self.prefer_radio = QRadioButton("优先主机\n降低本机数值")
        self.avoid_radio = QRadioButton("避让主机\n提高本机数值")
        self.prefer_radio.setChecked(True)
        mode_layout.addWidget(self.prefer_radio)
        mode_layout.addWidget(self.avoid_radio)
        layout.addWidget(mode_group)

        button_layout = QHBoxLayout()
        self.read_button = QPushButton("查看设备值")
        self.apply_button = QPushButton("应用修改")
        self.restore_button = QPushButton("恢复原设置")
        self.records_button = QPushButton("查看操作记录")
        self.read_button.clicked.connect(self._on_read)
        self.apply_button.clicked.connect(self._on_apply)
        self.restore_button.clicked.connect(self._on_restore)
        self.records_button.clicked.connect(self._on_records)
        self.buttons = [
            self.read_button, self.apply_button,
            self.restore_button, self.records_button,
        ]
        for button in self.buttons:
            button_layout.addWidget(button)
        layout.addLayout(button_layout)

        log_group = QGroupBox("操作日志")
        log_layout = QVBoxLayout(log_group)
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        log_layout.addWidget(self.log_text)
        layout.addWidget(log_group, 1)

        self.status_label = QLabel("选择档位后点击“应用”。")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll_outcomes)
        self._poll_timer.start(60)
        _prune_session_host_results()

    def refresh_theme_colors(self):
        self.update()

    def _set_busy(self, busy):
        self._busy = busy
        enabled = not busy
        for button in self.buttons:
            button.setEnabled(enabled)
        self.prefer_radio.setEnabled(enabled)
        self.avoid_radio.setEnabled(enabled)

    def _begin_work(self, message, operation):
        if self._busy or not self._alive:
            return
        self._set_busy(True)
        self.status_label.setText(message)

        def worker():
            try:
                outcome = operation()
            except Exception as error:
                outcome = Outcome(
                    Status="ERROR", Message=str(error), Success=False)
            self._outcomes.put(outcome)

        threading.Thread(target=worker, name="ScriptHostLockWorker", daemon=True).start()

    def _poll_outcomes(self):
        if not self._alive:
            return
        try:
            while True:
                self._finish(self._outcomes.get_nowait())
        except queue.Empty:
            pass

    def _finish(self, outcome):
        if not self._alive:
            return
        self._set_busy(False)
        if outcome.Status == "READ" and outcome.Success:
            self.status_label.setText("选择档位后点击“应用”。")
        else:
            self.status_label.setText(outcome.Message or "")
        lines = [outcome.Message or ""]
        if outcome.CurrentHash is not None:
            lines.append("当前设备部分：" + outcome.CurrentHash)
        if outcome.OriginalHash is not None:
            lines.append("原设备部分：" + outcome.OriginalHash)
        self.log_text.append("\n".join(lines))
        _prune_session_host_results()

    def _on_read(self):
        def operation():
            sample = FreshProbe.Run()
            sample.RequireValid()
            return Outcome.Create(
                "READ", "设备值读取完成。", True, sample, None)
        self._begin_work("正在读取设备值…", operation)

    def _on_apply(self):
        selected = "prefer" if self.prefer_radio.isChecked() else "avoid"
        label = "优先" if selected == "prefer" else "避让"
        message = (
            f"应用“{label}”档位，调整 Windows 提供的设备来源，并保存原设置。\n\n"
            "确认后由系统辅助任务执行，完成后正常启动游戏。"
        )
        if not IS_FROZEN:
            message += (
                "\n\n当前为单文件源码运行：SYSTEM 辅助任务会调用本机 Python。"
                "请仅在可信电脑上使用，并确保原脚本、Python 安装目录与其他依赖不能被其他用户写入。"
            )
        if QMessageBox.question(
                self, "应用档位", message,
                QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel
        ) == QMessageBox.StandardButton.Ok:
            self._begin_work(
                "正在应用档位…",
                lambda: Jobs.Launch("apply", selected))

    def _on_restore(self):
        self._begin_work(
            "正在恢复原设置…",
            lambda: Jobs.Launch("restore", "none"))

    def _on_records(self):
        _prune_session_host_results()
        target = Store.At("results")
        if os.path.isdir(target):
            try:
                os.startfile(target)
            except Exception as error:
                QMessageBox.critical(self, "操作记录", str(error))
        else:
            QMessageBox.information(self, "操作记录", "还没有操作记录。")


# ====================== 主窗口 ======================
class NicSelectorComboBox(QComboBox):
    """展开网卡下拉列表前刷新网卡，确保新增网卡可见。"""

    def __init__(self, refresh_callback: Callable[[], None], parent=None):
        super().__init__(parent)
        self._refresh_callback = refresh_callback

    def showPopup(self) -> None:
        try:
            self._refresh_callback()
        finally:
            super().showPopup()


class MainWindow(QMainWindow):
    hotkey_signal = Signal(str)

    def __init__(self):
        super().__init__()
        self._opacity_animation = None
        self._geometry_animation = None
        self._nav_animation = None
        self._window_dragging = False
        self._hiding_to_tray = False
        self._closing = False
        self._finalized = False
        self._max_toggle_running = False
        self._uwp_mode = sys.platform == "win32" and uwp_style_enabled()
        self._uwp_expanded = False
        self._reveal_overlay = None
        if self._uwp_mode:
            app_instance = QApplication.instance()
            if isinstance(app_instance, QApplication):
                app_instance.installEventFilter(self)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint)
        self.setWindowTitle("GTA 在线模式 & Red Dead 在线模式 战局管理工具")
        self.resize(1280, 760)
        self.load_settings()
        self.driver_available = check_driver_available()
        self._pending_silent_windivert_repair = False
        if not self.driver_available:
            print("[主程序] 驱动不可用，尝试安装...")
            self.driver_available = ensure_windivert_driver()
            if not self.driver_available:
                QMessageBox.warning(self, "WinDivert 驱动不可用",
                                    "WinDivert 驱动加载失败！\n\n"
                                    "以下功能将被禁用：\n"
                                    "• 阻断连接（临时阻断、黑名单）\n"
                                    "• 战局管理（卡单人战局、战局锁）\n"
                                    "• 加速器检测\n\n"
                                    "请尝试以下解决方法：\n"
                                    "1.检查电脑中的杀毒软件是否阻止了本程序运行（如火绒安全软件需要关闭“漏洞驱动拦截功能”）\n"
                                    "2.重新运行本程序尝试修复\n"
                                    "3.若无效，稍后请在设置中手动按下“尝试修复WinDivert驱动”选项\n"
                                    "4.若依然无效，请前往Github寻找作者反馈")
                self._pending_silent_windivert_repair = True
            else:
                QMessageBox.information(self, "驱动安装成功",
                                        "WinDivert 驱动已成功安装！\n\n"
                                        "所有功能现在可用。")
        global LOCAL_IP
        LOCAL_IP = ""
        self.base_path = get_base_path()
        self.blacklist_file = os.path.join(self.base_path, "permanent_blacklist.txt")
        self.permanent_blacklist = set()
        self.load_blacklist()
        init_ip2region()
        self._monitor_threads = []
        self._monitor_events = []
        self._monitor_starting = False
        self._current_monitor_ip = ""
        self.show_private_ip = False
        self.blocker = OnDemandBlocker()
        self.blocker.set_local_ip("")
        if not self.driver_available:
            print("[主程序] 驱动不可用，阻断器未启动")
        self.proc_monitor = ProcessMonitorThread()
        self.proc_monitor.process_exited.connect(self.on_process_exited)
        self.proc_monitor.start()
        self.setup_ui()
        self.setup_tray_icon()
        self.hotkey_signal.connect(self.on_hotkey_triggered)
        self.hotkey_thread = HotkeyMonitorThread(self)
        self.hotkey_thread.start()
        if not self.driver_available:
            self.disable_windivert_features()
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.refresh_display)
        self.refresh_timer.start(UI_REFRESH_RATE * 1000)
        self.block_timer = QTimer()
        self.block_timer.timeout.connect(self.update_block_table)
        self.block_timer.start(1000)
        self.crash_detection_enabled = False
        self._last_system_theme = get_system_theme()
        self._last_system_accent = QColor(get_system_accent_color())
        self._theme_timer = QTimer(self)
        self._theme_timer.timeout.connect(self.refresh_system_theme)
        self._theme_timer.start(1500)
        try:
            QGuiApplication.styleHints().colorSchemeChanged.connect(self.refresh_system_theme)
        except Exception:
            pass
        self._init_monitor_ip_selection()
        if self._pending_silent_windivert_repair:
            QTimer.singleShot(300, self._silent_repair_windivert)
        QTimer.singleShot(180, self._apply_native_chrome)
        self._fade_in()

    def _apply_native_chrome(self):
        apply_windows_native_chrome(self, self._last_system_theme)
        self._enable_native_snap()

    def refresh_system_theme(self, *_args):
        theme = get_system_theme()
        accent = get_system_accent_color()
        old_theme = getattr(self, "_last_system_theme", None)
        old_accent = getattr(self, "_last_system_accent", None)
        theme_changed = theme != old_theme
        accent_changed = old_accent is None or accent.rgba() != old_accent.rgba()
        if not theme_changed and not accent_changed:
            return

        self._last_system_theme = theme
        self._last_system_accent = QColor(accent)
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, theme)
        self._apply_native_chrome()
        self.refresh_dynamic_colors()
        changes = []
        if theme_changed:
            changes.append(f"主题={theme}")
        if accent_changed:
            changes.append(f"强调色={accent.name()}")
        print(f"[主题] 系统外观已同步: {', '.join(changes)}")

    def refresh_dynamic_colors(self):
        if hasattr(self, "session_tab"):
            self.session_tab.refresh_theme_colors()
        if hasattr(self, "script_host_tab"):
            self.script_host_tab.refresh_theme_colors()
        if hasattr(self, "navigation_buttons"):
            self._update_nav_icons()
        if hasattr(self, "block_table"):
            self.update_block_table()

    # ====================== 设置与音效 ======================
    def _resolve_config_file(self):
        base_dir = get_base_path()
        base_file = os.path.join(base_dir, "config.json")
        if not _is_onefile_frozen():
            return base_file
        try:
            test_file = os.path.join(base_dir, ".write_test")
            with open(test_file, 'w') as f:
                f.write("test")
            os.remove(test_file)
            return base_file
        except Exception:
            return os.path.join(tempfile.gettempdir(), "gtanetmonitor_config.json")

    def load_settings(self):
        self.config_file = self._resolve_config_file()
        read_file = self.config_file
        base_file = os.path.join(get_base_path(), "config.json")
        if not os.path.exists(read_file) and os.path.exists(base_file):
            read_file = base_file
        self._first_run = not os.path.exists(read_file)
        self.settings_data = {}
        if os.path.exists(read_file):
            try:
                with open(read_file, 'r', encoding='utf-8') as f:
                    self.settings_data = json.load(f)
            except Exception as e:
                print(f"[配置] 读取 config.json 失败: {e}")
        self.enable_hotkeys = self.settings_data.get("EnableHotkeys", True)
        self.enable_hotkey_sound = self.settings_data.get("EnableHotkeySound", True)
        self.enable_minimize = self.settings_data.get("EnableMinimize", False)
        self.enable_block_sound = self.settings_data.get("EnableBlockSound", True)
        self.hotkey_lock_mode = self.settings_data.get("HotkeyLockMode", "v2")
        if self.hotkey_lock_mode not in ("v1", "v2", "v3"):
            self.hotkey_lock_mode = "v2"
        self.hotkey_solo = self.settings_data.get("HotkeySolo", "Alt+,")
        self.hotkey_lock = self.settings_data.get("HotkeyLock", "Alt+.")
        print(
            f"[设置] 加载完成: Hotkeys={self.enable_hotkeys}, Sound={self.enable_hotkey_sound}, Min={self.enable_minimize}, BlockSound={self.enable_block_sound}, LockMode={self.hotkey_lock_mode}, SoloKey={self.hotkey_solo}, LockKey={self.hotkey_lock}")
        if self._first_run:
            self.save_settings()

    def save_settings(self):
        self.settings_data["EnableHotkeys"] = self.enable_hotkeys
        self.settings_data["EnableHotkeySound"] = self.enable_hotkey_sound
        self.settings_data["EnableMinimize"] = self.enable_minimize
        self.settings_data["EnableBlockSound"] = self.enable_block_sound
        self.settings_data["HotkeyLockMode"] = self.hotkey_lock_mode
        self.settings_data["HotkeySolo"] = self.hotkey_solo
        self.settings_data["HotkeyLock"] = self.hotkey_lock
        try:
            temp_file = self.config_file + ".tmp"
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(self.settings_data, f, indent=4, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_file, self.config_file)
        except Exception as e:
            print(f"[配置] 保存 config.json 失败: {e}")

    def _populate_monitor_ip_combo(self):
        if not hasattr(self, "ip_combo"):
            return
        previous = self.ip_combo.blockSignals(True)
        try:
            selected_ip = self.ip_combo.currentData() or ""
            self.ip_combo.clear()
            self.ip_combo.addItem("选择监控网卡", "")
            for name, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                        if self.test_ip_bindable(addr.address):
                            self.ip_combo.addItem(name, addr.address)
                            index = self.ip_combo.count() - 1
                            self.ip_combo.setItemData(
                                index, addr.address, Qt.ItemDataRole.ToolTipRole)
            selected_index = (
                self.ip_combo.findData(selected_ip) if selected_ip else -1)
            if selected_index > 0:
                self.ip_combo.setCurrentIndex(selected_index)
        except Exception as e:
            print(f"[配置] 刷新监控IP列表失败: {e}")
        finally:
            self.ip_combo.blockSignals(previous)

    def _init_monitor_ip_selection(self):
        self._populate_monitor_ip_combo()
        saved_ip = str(
            self.settings_data.get("LastSelectedIP")
            or self.settings_data.get("last_selected_ip")
            or ""
        )
        index = self.ip_combo.findData(saved_ip) if saved_ip else -1
        self.ip_combo.blockSignals(True)
        self.ip_combo.setCurrentIndex(index if index > 0 else 0)
        self.ip_combo.blockSignals(False)
        if index > 0:
            self._apply_monitor_ip(saved_ip, save=False)
        else:
            self._apply_monitor_ip("", save=False)

    def _on_monitor_ip_changed(self, _index):
        ip = self.ip_combo.currentData() or ""
        if ip != getattr(self, "_current_monitor_ip", ""):
            self._apply_monitor_ip(ip)

    def _save_monitor_ip(self, ip):
        self.settings_data["LastSelectedIP"] = ip
        self.settings_data["RememberIP"] = bool(ip)
        self.save_settings()

    def _start_monitoring_threads(self):
        self._monitor_threads = []
        self._monitor_events = []
        for target in (sniffer, sampler, port_scanner):
            event = threading.Event()
            thread = threading.Thread(target=target, args=(event,), daemon=True)
            thread.start()
            self._monitor_events.append(event)
            self._monitor_threads.append(thread)

    def _stop_monitoring(self):
        for event in getattr(self, "_monitor_events", []):
            event.set()
        for thread in getattr(self, "_monitor_threads", []):
            try:
                thread.join(timeout=1.0)
            except Exception:
                pass
        self._monitor_events = []
        self._monitor_threads = []

    def _update_monitor_status_label(self):
        if not hasattr(self, "status_label"):
            return
        self.status_label.setText(
            f"监控IP: {LOCAL_IP or '未选择'} | 端口: {sorted(UDP_PORTS_TO_MONITOR)} | "
            f"临时阻断: 0 | 永久黑名单: {len(self.permanent_blacklist)}"
        )

    def _apply_monitor_ip(self, ip, save=True):
        global LOCAL_IP, running
        ip = ip or ""
        self._stop_monitoring()
        LOCAL_IP = ip
        self._current_monitor_ip = ip
        self.blocker.set_local_ip(ip)
        with data_lock:
            raw_bytes_map.clear()
            peers_map.clear()
        if not ip:
            running = False
            self._monitor_starting = False
            if hasattr(self, "console"):
                self.console.setText("请先选择IP后才能开始监控")
            if save:
                self._save_monitor_ip("")
            self._update_monitor_status_label()
            return
        running = True
        self._monitor_starting = True
        if hasattr(self, "console"):
            self.console.setText("正在启动监控，请坐和放宽")
        if self.driver_available and self.permanent_blacklist:
            for bl_ip in self.permanent_blacklist:
                self.blocker.block_ip(bl_ip, permanent=True)
        self._start_monitoring_threads()
        if save:
            self._save_monitor_ip(ip)
        self._update_monitor_status_label()
        self.refresh_display()

    def play_sound(self, sound_path):
        resolved_path = get_resource_path(sound_path)
        print(f"[音效] 尝试播放: {resolved_path}")
        if not os.path.exists(resolved_path):
            if os.path.exists(sound_path):
                resolved_path = sound_path
            else:
                print(f"[音效] 文件不存在: {resolved_path} 或 {sound_path}")
                return
        try:
            import winsound
            winsound.PlaySound(resolved_path, winsound.SND_FILENAME | winsound.SND_ASYNC)
        except Exception as e:
            print(f"[音效] 播放失败: {e}")

    # ====================== 系统托盘 ======================
    def setup_tray_icon(self):
        self.tray_icon = QSystemTrayIcon(self)
        icon_path = get_icon_path()
        if os.path.exists(icon_path):
            self.tray_icon.setIcon(QIcon(icon_path))
        else:
            self.tray_icon.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))
        tray_menu = QMenu(self)
        show_action = QAction("打开程序", self)
        show_action.triggered.connect(self.show_normal)
        quit_action = QAction("关闭程序", self)
        quit_action.triggered.connect(self.quit_app)
        tray_menu.addAction(show_action)
        tray_menu.addAction(quit_action)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self.on_tray_activated)
        self.tray_icon.show()

    def on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self.show_normal()

    def _animate_opacity(self, start, end, duration=170, on_finished=None):
        if getattr(self, "_opacity_animation", None) is not None:
            self._opacity_animation.stop()
        self.setWindowOpacity(start)
        animation = QPropertyAnimation(self, b"windowOpacity", self)
        animation.setDuration(duration)
        animation.setStartValue(start)
        animation.setEndValue(end)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        if on_finished is not None:
            animation.finished.connect(on_finished)
        self._opacity_animation = animation
        animation.start()

    def _fade_in(self, duration=180):
        self.setWindowOpacity(0.0)
        self.show()
        self.raise_()
        self.activateWindow()
        self._animate_opacity(0.0, 1.0, duration)

    def show_normal(self):
        if getattr(self, "_hiding_to_tray", False):
            self._hiding_to_tray = False
            if getattr(self, "_opacity_animation", None) is not None:
                self._opacity_animation.stop()
            self.setWindowOpacity(1.0)
        was_visible = self.isVisible()
        if not was_visible:
            self.setWindowOpacity(0.0)
        if self.isMaximized():
            self.showMaximized()
        else:
            self.showNormal()
        self.activateWindow()
        if not was_visible:
            self._animate_opacity(0.0, 1.0, 180)

    def quit_app(self):
        print("[系统] 托盘菜单请求退出")
        self.close()

    def changeEvent(self, event):
        if event.type() == QEvent.Type.WindowStateChange:
            if self.isMinimized() and self.enable_minimize:
                event.ignore()
                self.minimize_window()
            else:
                super().changeEvent(event)

    def closeEvent(self, event):
        if getattr(self, "_closing", False):
            event.accept()
            return
        script_host = getattr(self, "script_host_tab", None)
        if script_host is not None and getattr(script_host, "_busy", False):
            QMessageBox.information(
                self, "操作进行中",
                "脚本主机操作尚未完成，请等待完成后再关闭窗口。")
            event.ignore()
            return
        if not self.isVisible():
            event.accept()
            self._finalize_close()
            return
        self._closing = True
        event.ignore()
        self._animate_opacity(self.windowOpacity(), 0.0, 150, self._finalize_close)

    def _finalize_close(self):
        if getattr(self, '_finalized', False):
            return
        self._finalized = True
        print("[系统] 执行清理资源并彻底退出")
        if hasattr(self, "script_host_tab"):
            self.script_host_tab._alive = False
            self.script_host_tab._poll_timer.stop()
        self.cleanup_resources()
        self._terminate_residual_children()
        try:
            import multiprocessing.util as mp_util
            exit_function = getattr(mp_util, "_exit_function", None)
            if callable(exit_function):
                exit_function()
        except Exception:
            pass
        if hasattr(self, 'tray_icon'):
            self.tray_icon.hide()
        app = QApplication.instance()
        if app is not None:
            app.quit()
        os._exit(0)

    # ====================== 快捷键处理 ======================
    def on_hotkey_triggered(self, action):
        if not self.enable_hotkeys:
            return
        tab = self.session_tab
        if action == 'solo':
            print("[快捷键] 触发: 切换卡单人战局")
            if tab.session_manager.solo_running:
                tab.stop_solo_session(bypass_msg=True)
                if self.enable_hotkey_sound:
                    self.play_sound(SOUND_HOTKEY_OFF)
            else:
                tab.start_solo_session(bypass_msg=True)
                if self.enable_hotkey_sound:
                    self.play_sound(SOUND_HOTKEY_ON)
        elif action == 'lock':
            print(f"[快捷键] 触发: 切换战局锁 (模式: {self.hotkey_lock_mode})")
            if tab.v2_is_starting:
                print("[快捷键] 战局锁正在启动，忽略按键")
                return
            is_running = tab.current_mode in ('v1', 'v2', 'v3')
            if is_running:
                tab.stop_locked_session(bypass_msg=True)
                if self.enable_hotkey_sound:
                    self.play_sound(SOUND_HOTKEY_OFF)
            else:
                if self.hotkey_lock_mode == 'v1':
                    tab.start_locked_session(bypass_msg=True)
                elif self.hotkey_lock_mode == 'v3':
                    tab.start_locked_session_v3(bypass_msg=True)
                else:
                    tab.start_locked_session_v2(bypass_msg=True)
                if self.enable_hotkey_sound:
                    self.play_sound(SOUND_HOTKEY_ON)

    # ====================== 通用工具函数 ======================
    def get_text_dialog(self, title, label, placeholder="", parent=None):
        dialog = QDialog(parent or self)
        dialog.setWindowTitle(title)
        dialog.setModal(True)
        layout = QVBoxLayout(dialog)
        input_label = QLabel(label)
        layout.addWidget(input_label)
        input_edit = QLineEdit()
        input_edit.setPlaceholderText(placeholder)
        layout.addWidget(input_edit)
        btn_layout = QHBoxLayout()
        ok_btn = QPushButton("确定")
        cancel_btn = QPushButton("取消")
        ok_btn.clicked.connect(dialog.accept)
        cancel_btn.clicked.connect(dialog.reject)
        btn_layout.addWidget(ok_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addLayout(btn_layout)
        ok_btn.setDefault(True)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return input_edit.text().strip()
        return None

    def show_question_dialog(self, title, text, default_no=True):
        yes_btn = QPushButton("是")
        no_btn = QPushButton("否")
        msg_box = QMessageBox(self)
        msg_box.setWindowTitle(title)
        msg_box.setText(text)
        msg_box.setIcon(QMessageBox.Icon.Question)
        msg_box.addButton(yes_btn, QMessageBox.ButtonRole.YesRole)
        msg_box.addButton(no_btn, QMessageBox.ButtonRole.NoRole)
        msg_box.setDefaultButton(no_btn if default_no else yes_btn)
        msg_box.exec()
        return msg_box.clickedButton() == yes_btn

    def disable_windivert_features(self):
        self.session_tab.solo_start_btn.setEnabled(False)
        self.session_tab.solo_stop_btn.setEnabled(False)
        self.session_tab.locked_start_btn.setEnabled(False)
        self.session_tab.locked_stop_btn.setEnabled(False)
        self.session_tab.locked_start_btn_v2.setEnabled(False)
        self.session_tab.locked_start_btn_v3.setEnabled(False)
        self.session_tab.solo_start_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.solo_stop_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.locked_start_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.locked_stop_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.locked_start_btn_v2.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.locked_start_btn_v3.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.session_tab.solo_start_btn.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.solo_stop_btn.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.locked_start_btn.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.locked_stop_btn.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.locked_start_btn_v2.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.locked_start_btn_v3.setStyleSheet("QPushButton { color: gray; }")
        self.session_tab.solo_status_label.setText("❌ 不可用")
        self.session_tab.solo_status_label.setStyleSheet("color: gray;")
        self.session_tab.locked_status_label.setText("❌ 不可用")
        self.session_tab.locked_status_label.setStyleSheet("color: gray;")
        self.session_tab.log_text.append("⚠️ WinDivert 驱动不可用，战局管理功能已禁用")
        self.temp_block_btn.setEnabled(False)
        self.temp_block_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.temp_block_btn.setStyleSheet("QPushButton { color: gray; }")
        self.blacklist_enabled.setEnabled(False)
        self.blacklist_enabled.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.blacklist_enabled.setStyleSheet("QCheckBox { color: gray; }")
        if hasattr(self, 'add_bl_btn'):
            self.add_bl_btn.setEnabled(False)
            self.add_bl_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
            self.add_bl_btn.setStyleSheet("QPushButton { color: gray; }")
        if hasattr(self, 'remove_bl_btn'):
            self.remove_bl_btn.setEnabled(False)
            self.remove_bl_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
            self.remove_bl_btn.setStyleSheet("QPushButton { color: gray; }")
        self.block_table.setRowCount(1)
        self.block_table.setItem(0, 0, QTableWidgetItem("⚠ 驱动不可用"))
        self.block_table.setItem(0, 1, QTableWidgetItem("功能已禁用"))
        self.block_table.setItem(0, 2, QTableWidgetItem(""))
        self.block_table.item(0, 0).setForeground(QBrush(QColor(255, 100, 100)))
        self.detect_btn.setEnabled(False)
        self.detect_btn.setToolTip("❌ WinDivert 驱动不可用，此功能已禁用")
        self.detect_btn.setStyleSheet("QPushButton { color: gray; }")
        self.acc_output.setPlainText(
            "⚠️ WinDivert 驱动不可用\n\n加速器检测功能已禁用。\n\n请以管理员身份重新运行程序，\n或检查杀毒软件是否阻止了 WinDivert 驱动。")
        self.driver_status_label = QLabel("⚠ WinDivert 驱动不可用，部分功能已禁用")
        self.driver_status_label.setStyleSheet("color: #FF6B6B; font-weight: bold; padding: 2px 10px;")
        self.statusBar().addPermanentWidget(self.driver_status_label)

    def on_fix_windivert(self):
        reply = QMessageBox.question(
            self,
            "确认修复",
            "此操作将删除 WinDivert 驱动并重启程序。\n"
            "重启后驱动会自动重新安装。\n\n"
            "确定继续吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            result = subprocess.run(
                ["sc", "delete", "WinDivert"],
                capture_output=True,
                text=True,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            )
            if result.returncode == 0:
                QMessageBox.information(self, "成功", "WinDivert 驱动已删除，程序即将重启...")
            else:
                QMessageBox.warning(
                    self,
                    "警告",
                    f"删除驱动失败（可能驱动未安装）：{result.stderr}\n程序仍将重启尝试修复。"
                )
        except Exception as e:
            QMessageBox.critical(
                self,
                "错误",
                f"执行命令出错：{e}\n程序仍将重启尝试修复。"
            )
        self.cleanup_resources()
        self.restart_program()

    def _silent_repair_windivert(self):
        try:
            subprocess.run(
                ["sc", "delete", "WinDivert"],
                capture_output=True,
                text=True,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            )
        except Exception as e:
            print(f"[驱动] 静默修复删除驱动失败: {e}")
        try:
            self.cleanup_resources()
        except Exception:
            pass
        self.restart_program()

    def on_temp_block_ip(self):
        if not self.driver_available:
            QMessageBox.warning(self, "功能不可用",
                                "WinDivert 驱动不可用，无法使用临时阻断功能。\n\n"
                                "请以管理员身份重新运行程序。")
            return
        ip = self.get_text_dialog("临时阻断IP", "请输入要临时阻断的IP地址（30秒后自动解除）：", "例如: 114.114.114.114")
        if ip is None:
            return
        try:
            socket.inet_aton(ip)
            self.blocker.block_ip(ip, permanent=False, duration_sec=30)
            self.update_block_table()
            QMessageBox.information(self, "成功", f"已临时阻断IP {ip}，30秒后将自动解除")
        except socket.error:
            QMessageBox.warning(self, "错误", "无效的IP地址格式")

    def test_ip_bindable(self, ip):
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            test_sock.bind((ip, 0))
            test_sock.close()
            return True
        except Exception as e:
            print(f"[测试] IP {ip} 不可绑定: {e}")
            return False

    def save_blacklist(self):
        with open(self.blacklist_file, 'w') as f:
            for ip in self.permanent_blacklist:
                f.write(f"{ip}\n")

    def load_blacklist(self):
        try:
            with open(self.blacklist_file, 'r') as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith('#'):
                        self.permanent_blacklist.add(ip)
        except FileNotFoundError:
            pass

    def restart_program(self):
        QTimer.singleShot(500, self._really_restart)

    def _really_restart(self):
        if getattr(sys, "frozen", False):
            os.execl(sys.executable, sys.executable, *sys.argv[1:])
        else:
            os.execl(sys.executable, sys.executable, *sys.argv)

    def setup_ui(self):
        self.monitor_tab = QWidget()
        self.acc_tab = QWidget()
        self.session_tab = SessionControlTab(self)
        self.script_host_tab = ScriptHostLockPage(self)

        layout = QVBoxLayout(self.monitor_tab)
        layout.setContentsMargins(8, 8, 8, 8)
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setFont(QFont(APP_FONT_FAMILY, 10))
        layout.addWidget(self.console)
        btn_layout = QHBoxLayout()
        self.crash_btn = QPushButton("挂逼崩溃战局检测")
        self.crash_btn.setCheckable(True)
        self.crash_btn.toggled.connect(self.on_crash_detection_toggled)
        self.refresh_geo_btn = QPushButton("重试未知地理位置")
        self.refresh_geo_btn.clicked.connect(self.on_refresh_geo)
        self.crash_btn.hide()
        self.refresh_geo_btn.hide()
        btn_layout.addWidget(self.crash_btn)
        btn_layout.addWidget(self.refresh_geo_btn)
        layout.addLayout(btn_layout)
        tip = QLabel("卡逼判定规则：IP定位位置在国内或距离您物理位置过远，连接比其他玩家速率过大，或对方网络环境未启用upnp被游戏转入中转服务器连接。")
        tip.setWordWrap(True)
        tip.setObjectName("HintLabel")
        layout.addWidget(tip)

        self.setup_accelerator_tab()
        self.page_stack = QStackedWidget()
        self.page_stack.addWidget(self.monitor_tab)
        self.page_stack.addWidget(self.session_tab)
        self.page_stack.addWidget(self.script_host_tab)
        self.page_stack.addWidget(self.acc_tab)

        central = QWidget()
        central.setObjectName("MainClientArea")
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.title_bar = QWidget()
        self.title_bar.setObjectName("IntegratedTitleBar")
        self.title_bar.setFixedHeight(32)
        self.title_bar.installEventFilter(self)
        title_layout = QHBoxLayout(self.title_bar)
        title_layout.setContentsMargins(14, 0, 0, 0)
        title_layout.setSpacing(0)
        self.window_title_label = QLabel("GTA 在线模式 & Red Dead 在线模式 战局管理工具")
        self.window_title_label.setObjectName("WindowTitleLabel")
        self.window_title_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        title_layout.addWidget(self.window_title_label, 1)
        self.min_button = QToolButton()
        self.min_button.setObjectName("WindowControlButton")
        self.min_button.setText("\uE921")
        self.min_button.setToolTip("最小化")
        self.min_button.clicked.connect(self.minimize_window)
        self.max_button = QToolButton()
        self.max_button.setObjectName("WindowControlButton")
        self.max_button.setText("\uE922")
        self.max_button.setToolTip("最大化")
        self.max_button.clicked.connect(self.toggle_max_restore)
        self.close_button = QToolButton()
        self.close_button.setObjectName("WindowCloseButton")
        self.close_button.setText("\uE8BB")
        self.close_button.setToolTip("关闭")
        self.close_button.clicked.connect(self.close)
        for control in (self.min_button, self.max_button, self.close_button):
            control.setFixedSize(46, 32)
            title_layout.addWidget(control)
        outer.addWidget(self.title_bar)

        body = QWidget()
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(10, 4, 10, 4)
        body_layout.setSpacing(8)
        outer.addWidget(body, 1)
        root = body_layout

        self.navigation_panel = QFrame()
        self.navigation_panel.setObjectName("NavigationPanel")
        self.navigation_collapsed = not getattr(self, "_first_run", False)
        if self._uwp_mode:
            self._uwp_expanded = bool(getattr(self, "_first_run", False))
            self.navigation_panel.setFixedWidth(224 if self._uwp_expanded else 68)
        else:
            expanded_width = 240 if get_windows_build() >= 22000 else 220
            collapsed_width = 64 if get_windows_build() >= 22000 else 56
            self.navigation_panel.setFixedWidth(
                collapsed_width if self.navigation_collapsed else expanded_width)
        nav_layout = QVBoxLayout(self.navigation_panel)
        nav_layout.setContentsMargins(8, 10, 8, 10)
        nav_layout.setSpacing(5)

        self.navigation_buttons = []
        nav_labels = ["战局 IP 检测", "网络战局锁", "脚本主机锁定", "路由模式加速器检测"]
        if self._uwp_mode:
            nav_layout.setSpacing(10)
            self.navigation_toggle = QPushButton()
            self.navigation_toggle.setObjectName("NavigationToggle")
            self.navigation_toggle.setFixedSize(52, 38)
            self.navigation_toggle.setIconSize(QSize(18, 18))
            self.navigation_toggle.setToolTip("收起导航栏" if self._uwp_expanded else "展开导航栏")
            self.navigation_toggle.clicked.connect(self.toggle_uwp_navigation)
            nav_layout.addWidget(self.navigation_toggle, 0, Qt.AlignmentFlag.AlignLeft)
            nav_layout.addSpacing(6)
            glyphs = ["\uE701", "\uE83D", "\uE72E", "\uE8D7"]
            for index, label in enumerate(nav_labels):
                button = UwpNavButton(glyphs[index], label)
                button.clicked.connect(lambda checked=False, i=index: self.switch_navigation_page(i))
                nav_layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
                self.navigation_buttons.append(button)
            nav_layout.addStretch(1)
            self.nav_settings_button = UwpNavButton("\uE713", "软件设置", checkable=False)
            self.nav_settings_button.clicked.connect(self.open_settings_dialog)
            nav_layout.addWidget(self.nav_settings_button, 0, Qt.AlignmentFlag.AlignLeft)
        else:
            nav_header = QHBoxLayout()
            self.navigation_toggle = QPushButton()
            self.navigation_toggle.setObjectName("NavigationToggle")
            self.navigation_toggle.setFixedSize(38, 38)
            self.navigation_toggle.setIconSize(QSize(16, 16))
            self.navigation_toggle.setToolTip("展开导航栏" if self.navigation_collapsed else "收起导航栏")
            self.navigation_toggle.clicked.connect(self.toggle_navigation)
            nav_header.addWidget(self.navigation_toggle)
            nav_header.addStretch(1)
            nav_layout.addLayout(nav_header)
            nav_layout.addSpacing(12)
            for index, label in enumerate(nav_labels):
                button = QPushButton(label)
                button.setObjectName("NavigationButton")
                button.setIconSize(QSize(20, 20))
                button.setCheckable(True)
                button.setMinimumHeight(44)
                button.setToolTip(label)
                button.clicked.connect(lambda checked=False, i=index: self.switch_navigation_page(i))
                nav_layout.addWidget(button)
                self.navigation_buttons.append(button)
            nav_layout.addStretch(1)
            self.nav_settings_button = QPushButton("软件设置")
            self.nav_settings_button.setObjectName("NavigationButton")
            self.nav_settings_button.setIconSize(QSize(20, 20))
            self.nav_settings_button.setMinimumHeight(44)
            self.nav_settings_button.setToolTip("软件设置")
            self.nav_settings_button.clicked.connect(self.open_settings_dialog)
            nav_layout.addWidget(self.nav_settings_button)
        self._update_nav_icons()
        if self._uwp_mode:
            if self._uwp_expanded:
                self._apply_uwp_nav_items(True)
        else:
            self._apply_nav_labels(self.navigation_collapsed)

        content_column = QVBoxLayout()
        content_column.setContentsMargins(0, 0, 0, 0)
        content_column.addWidget(self.page_stack, 1)
        content_host = QWidget()
        content_host.setLayout(content_column)

        self.right_panel = self.create_right_panel()
        self.right_panel.setFixedWidth(350)
        root.addWidget(self.navigation_panel, 0)
        root.addWidget(content_host, 1)
        root.addWidget(self.right_panel, 0)

        self.status_label = QLabel(
            f"监控IP: {LOCAL_IP or '未选择'} | 端口: {sorted(UDP_PORTS_TO_MONITOR)} | 临时阻断: 0 | 永久黑名单: {len(self.permanent_blacklist)}")
        self.status_label.setObjectName("StatusInfo")
        self.status_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.statusBar().addWidget(self.status_label, 1)
        self.ip_combo = NicSelectorComboBox(self._populate_monitor_ip_combo)
        self.ip_combo.setMinimumWidth(180)
        self.ip_combo.setToolTip("选择监控IP")
        self.ip_combo.addItem("选择监控IP", "")
        self.ip_combo.currentIndexChanged.connect(self._on_monitor_ip_changed)
        self.statusBar().addPermanentWidget(self.ip_combo)
        self.switch_navigation_page(0)

    def _update_nav_icons(self):
        text_color = get_theme_tokens()["text"]
        if self._uwp_mode:
            for button in list(self.navigation_buttons) + [self.nav_settings_button]:
                button.update()
            self.navigation_toggle.setIcon(nav_glyph_icon("\uE700", text_color, 18))
            return
        glyphs = ["\uE701", "\uE83D", "\uE72E", "\uE8D7", "\uE713"]
        buttons = list(self.navigation_buttons) + [self.nav_settings_button]
        for button, glyph in zip(buttons, glyphs):
            button.setIcon(nav_glyph_icon(glyph, text_color, 20))
            button.setIconSize(QSize(20, 20))
        self.navigation_toggle.setIcon(nav_glyph_icon(
            "\uE76C" if self.navigation_collapsed else "\uE76B", text_color, 16))

    def toggle_uwp_navigation(self):
        self._set_uwp_expanded(not self._uwp_expanded)

    def _apply_uwp_nav_items(self, expanded):
        buttons = list(self.navigation_buttons) + [self.nav_settings_button]
        for button in buttons:
            button.set_expanded(expanded)
        overlay = self._active_overlay()
        if overlay is not None and overlay.parentWidget() in buttons:
            overlay.setGeometry(overlay.parentWidget().rect())
        self._update_nav_icons()

    def _set_uwp_expanded(self, expanded, animate=True):
        target = 224 if expanded else 68
        self._uwp_expanded = expanded
        if expanded:
            self._apply_uwp_nav_items(True)
        self.navigation_toggle.setToolTip("收起导航栏" if expanded else "展开导航栏")
        if not animate or not self.isVisible():
            self._apply_uwp_nav_items(expanded)
            self.navigation_panel.setFixedWidth(target)
            return
        current = self.navigation_panel.width()
        if current == target:
            self._apply_uwp_nav_items(expanded)
            self.navigation_panel.setFixedWidth(target)
            return
        if getattr(self, "_nav_animation", None) is not None:
            self._nav_animation.stop()
        self._nav_animation = QParallelAnimationGroup(self)
        for prop in (b"minimumWidth", b"maximumWidth"):
            animation = QPropertyAnimation(self.navigation_panel, prop, self)
            animation.setDuration(180)
            animation.setStartValue(current)
            animation.setEndValue(target)
            animation.setEasingCurve(QEasingCurve.Type.OutCubic)
            self._nav_animation.addAnimation(animation)

        def finish():
            self.navigation_panel.setFixedWidth(target)
            self._apply_uwp_nav_items(expanded)

        self._nav_animation.finished.connect(finish)
        self._nav_animation.start()

    def eventFilter(self, watched, event):
        if watched is getattr(self, "title_bar", None) and isinstance(event, QMouseEvent):
            if event.type() == QEvent.Type.MouseButtonDblClick and event.button() == Qt.MouseButton.LeftButton:
                self.toggle_max_restore()
                return True
            if event.type() == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton:
                self._begin_window_drag(event.globalPosition().toPoint())
                return True
            if event.type() == QEvent.Type.MouseMove and event.buttons() & Qt.MouseButton.LeftButton:
                if getattr(self, "_window_dragging", False):
                    self._update_window_drag(event.globalPosition().toPoint())
                return True
            if event.type() == QEvent.Type.MouseButtonRelease and event.button() == Qt.MouseButton.LeftButton:
                if getattr(self, "_window_dragging", False):
                    self._finish_window_drag(event.globalPosition().toPoint())
                return True
        if self._uwp_mode and isinstance(watched, QAbstractButton) \
                and not isinstance(watched, QCheckBox) \
                and watched.objectName() not in ("WindowControlButton", "WindowCloseButton"):
            self._handle_button_reveal(watched, event)
        return super().eventFilter(watched, event)

    def _active_overlay(self):
        overlay = self._reveal_overlay
        if overlay is None:
            return None
        try:
            overlay.parentWidget()
        except RuntimeError:
            self._reveal_overlay = None
            return None
        return overlay

    def _on_overlay_destroyed(self, *args):
        self._reveal_overlay = None

    def _handle_button_reveal(self, button, event):
        kind = event.type()
        if kind in (QEvent.Type.Enter, QEvent.Type.MouseMove):
            overlay = self._active_overlay()
            if overlay is None:
                overlay = RevealOverlay(button)
                overlay.destroyed.connect(self._on_overlay_destroyed)
                self._reveal_overlay = overlay
            elif overlay.parentWidget() is not button:
                overlay.setParent(button)
            button.setMouseTracking(True)
            overlay.setGeometry(button.rect())
            if kind == QEvent.Type.MouseMove and isinstance(event, QMouseEvent):
                pos = event.position().toPoint()
            else:
                pos = button.mapFromGlobal(QCursor.pos())
            overlay.set_cursor(pos)
            overlay.show()
            overlay.raise_()
        elif kind in (QEvent.Type.Leave, QEvent.Type.Hide):
            overlay = self._active_overlay()
            if overlay is not None and overlay.parentWidget() is button:
                overlay.hide()

    def _screen_for(self, global_pos):
        screen = QApplication.screenAt(global_pos)
        return screen or self.screen() or QApplication.primaryScreen()

    def _snap_zone(self, global_pos):
        screen = self._screen_for(global_pos)
        if screen is None:
            return None
        avail = screen.availableGeometry()
        margin = 12
        if global_pos.y() <= avail.top() + margin:
            return "max"
        if global_pos.x() <= avail.left() + margin:
            return "left"
        if global_pos.x() >= avail.right() - margin:
            return "right"
        return None

    def _snap_rect(self, zone, global_pos):
        screen = self._screen_for(global_pos)
        avail = screen.availableGeometry()
        if zone == "max":
            return QRect(avail)
        half = avail.width() // 2
        if zone == "left":
            return QRect(avail.left(), avail.top(), half, avail.height())
        return QRect(avail.left() + half, avail.top(), avail.width() - half, avail.height())

    def _begin_window_drag(self, global_pos):
        if not hasattr(self, "_snap_preview"):
            self._snap_preview = SnapPreviewWindow()
        self._drag_start_pos = global_pos
        self._drag_offset = global_pos - self.frameGeometry().topLeft()
        self._window_dragging = True

    def _update_window_drag(self, global_pos):
        if (global_pos - self._drag_start_pos).manhattanLength() < 6:
            return
        if self.isMaximized():
            normal = getattr(self, "_normal_geometry", None)
            if normal is not None:
                screen = self._screen_for(global_pos)
                avail = screen.availableGeometry() if screen else normal
                ratio = (self._drag_start_pos.x() - avail.left()) / max(1, avail.width())
                self.setUpdatesEnabled(False)
                try:
                    self.showNormal()
                    self.setGeometry(normal)
                finally:
                    self.setUpdatesEnabled(True)
                self._drag_offset = QPoint(int(normal.width() * ratio), 16)
        self.move(global_pos - self._drag_offset)
        zone = self._snap_zone(global_pos)
        if zone:
            self._snap_preview.show_preview(self._snap_rect(zone, global_pos))
        else:
            self._snap_preview.hide_preview()

    def _finish_window_drag(self, global_pos):
        self._window_dragging = False
        if hasattr(self, "_snap_preview"):
            self._snap_preview.hide_preview()
        if (global_pos - self._drag_start_pos).manhattanLength() < 6:
            return
        zone = self._snap_zone(global_pos)
        if zone is None:
            return
        if zone == "max":
            if not self.isMaximized():
                self.toggle_max_restore()
            return
        self._animate_geometry(self.geometry(), self._snap_rect(zone, global_pos), 200)

    def nativeEvent(self, event_type, message):
        if sys.platform == "win32":
            try:
                import ctypes
                from ctypes import wintypes
                msg = ctypes.cast(int(message), ctypes.POINTER(wintypes.MSG)).contents
                if msg.message == 0x0084:
                    x = ctypes.c_short(msg.lParam & 0xFFFF).value
                    y = ctypes.c_short((msg.lParam >> 16) & 0xFFFF).value
                    rect = wintypes.RECT()
                    user32: Any = ctypes.windll.user32
                    user32.GetWindowRect(int(self.winId()), ctypes.byref(rect))
                    border = 8
                    left = x < rect.left + border
                    right = x >= rect.right - border
                    top = y < rect.top + border
                    bottom = y >= rect.bottom - border
                    if not self.isMaximized():
                        if top and left: return True, 13
                        if top and right: return True, 14
                        if bottom and left: return True, 16
                        if bottom and right: return True, 17
                        if left: return True, 10
                        if right: return True, 11
                        if top: return True, 12
                        if bottom: return True, 15
            except Exception:
                pass
        return super().nativeEvent(event_type, message)

    def _animate_geometry(self, start_rect, end_rect, duration=220, on_finished=None):
        if getattr(self, "_geometry_animation", None) is not None:
            self._geometry_animation.stop()
        self.setGeometry(start_rect)
        animation = QPropertyAnimation(self, b"geometry", self)
        animation.setDuration(duration)
        animation.setStartValue(start_rect)
        animation.setEndValue(end_rect)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        if on_finished is not None:
            animation.finished.connect(on_finished)
        self._geometry_animation = animation
        animation.start()

    def toggle_max_restore(self):
        if getattr(self, "_max_toggle_running", False):
            return
        self._max_toggle_running = True

        if self.isMaximized():
            start_rect = self.geometry()
            target = getattr(self, "_normal_geometry", None)
            if target is None:
                self._max_toggle_running = False
                self.showNormal()
                return
            self.setUpdatesEnabled(False)
            try:
                self.showNormal()
                self.setGeometry(start_rect)
            finally:
                self.setUpdatesEnabled(True)

            def finish_restore():
                self.setGeometry(target)
                self.max_button.setText("\uE922")
                self.max_button.setToolTip("最大化")
                self._max_toggle_running = False

            self._animate_geometry(start_rect, target, 220, finish_restore)
        else:
            self._normal_geometry = self.geometry()
            screen = self.screen() or QApplication.primaryScreen()
            target = screen.availableGeometry()

            def finish_maximize():
                self.showMaximized()
                self.max_button.setText("\uE923")
                self.max_button.setToolTip("还原")
                self._max_toggle_running = False

            self._animate_geometry(self.geometry(), target, 220, finish_maximize)

    def _enable_native_snap(self):
        if sys.platform != "win32":
            return
        try:
            import ctypes
            user32: Any = ctypes.windll.user32
            hwnd = int(self.winId())
            gwl_style = -16
            swp_nosize, swp_nomove, swp_nozorder, swp_noactivate, swp_framechanged = (
                0x0001, 0x0002, 0x0004, 0x0010, 0x0020)
            style = user32.GetWindowLongW(hwnd, gwl_style)
            style |= 0x00040000 | 0x00010000 | 0x00020000
            user32.SetWindowLongW(hwnd, gwl_style, style)
            user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0,
                                swp_nosize | swp_nomove | swp_nozorder | swp_noactivate | swp_framechanged)
            print("[窗口] 已启用原生缩放/贴边吸附")
        except Exception as e:
            print(f"[窗口] 启用原生贴边失败: {e}")

    def minimize_window(self):
        if not self.enable_minimize:
            self.showMinimized()
            return
        if getattr(self, "_hiding_to_tray", False):
            return
        print("[系统] 最小化到托盘")
        self._hiding_to_tray = True

        def finish_hide():
            self._hiding_to_tray = False
            self.hide()

        self._animate_opacity(self.windowOpacity(), 0.0, 140, finish_hide)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if not self.isMaximized() and not getattr(self, "_max_toggle_running", False):
            self._normal_geometry = self.geometry()
        width = event.size().width()
        if hasattr(self, "navigation_panel") and not self._uwp_mode:
            should_collapse = width < 1120
            if should_collapse and not getattr(self, "navigation_collapsed", False):
                self.set_navigation_collapsed(True, animate=True)
        if hasattr(self, "max_button"):
            maximized = self.isMaximized()
            self.max_button.setText("\uE923" if maximized else "\uE922")
            self.max_button.setToolTip("还原" if maximized else "最大化")

    def moveEvent(self, event):
        super().moveEvent(event)
        if not self.isMaximized() and not getattr(self, "_max_toggle_running", False):
            self._normal_geometry = self.geometry()

    def _apply_nav_labels(self, collapsed):
        labels = ["战局 IP 检测", "网络战局锁", "脚本主机锁定", "路由模式加速器检测"]
        for button, label in zip(self.navigation_buttons, labels):
            button.setText("" if collapsed else label)
            button.setToolTip(label)
            button.setStyleSheet("text-align: center; padding: 9px 0;" if collapsed else "")
        self.nav_settings_button.setText("" if collapsed else "软件设置")
        self.nav_settings_button.setToolTip("软件设置")
        self.nav_settings_button.setStyleSheet(
            "text-align: center; padding: 9px 0;" if collapsed else "")

    def set_navigation_collapsed(self, collapsed, animate=True):
        expanded_width = 240 if get_windows_build() >= 22000 else 220
        collapsed_width = 64 if get_windows_build() >= 22000 else 56
        target = collapsed_width if collapsed else expanded_width
        self.navigation_collapsed = collapsed

        if not collapsed:
            self._apply_nav_labels(False)
        self.navigation_toggle.setIcon(nav_glyph_icon(
            "\uE76C" if collapsed else "\uE76B", get_theme_tokens()["text"], 16))
        self.navigation_toggle.setToolTip("展开导航栏" if collapsed else "收起导航栏")

        if not animate or not self.isVisible():
            self._apply_nav_labels(collapsed)
            self.navigation_panel.setFixedWidth(target)
            return
        current = self.navigation_panel.width()
        if current == target:
            self._apply_nav_labels(collapsed)
            self.navigation_panel.setFixedWidth(target)
            return
        if getattr(self, "_nav_animation", None) is not None:
            self._nav_animation.stop()
        self._nav_animation = QParallelAnimationGroup(self)
        for prop in (b"minimumWidth", b"maximumWidth"):
            animation = QPropertyAnimation(self.navigation_panel, prop, self)
            animation.setDuration(180)
            animation.setStartValue(current)
            animation.setEndValue(target)
            animation.setEasingCurve(QEasingCurve.Type.OutCubic)
            self._nav_animation.addAnimation(animation)

        def finish():
            self.navigation_panel.setFixedWidth(target)
            self._apply_nav_labels(collapsed)

        self._nav_animation.finished.connect(finish)
        self._nav_animation.start()

    def toggle_navigation(self):
        self.set_navigation_collapsed(not self.navigation_collapsed)

    def switch_navigation_page(self, index):
        if not 0 <= index < 4:
            return
        self.page_stack.setCurrentIndex(index)
        for i, button in enumerate(self.navigation_buttons):
            button.setChecked(i == index)
        if index == 3:
            self.on_tab_changed(3)
        if self._uwp_mode:
            self._update_nav_icons()

    def on_tab_changed(self, index):
        if index == 3:
            self.refresh_nic_table()
            print("[UI] 切换至加速器检测页，已自动刷新网卡信息")

    def create_right_panel(self):
        right_widget = QWidget()
        right_widget.setMaximumWidth(350)
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(5, 5, 5, 5)
        right_layout.setSpacing(10)

        block_group = QGroupBox("阻断连接")
        block_layout = QVBoxLayout(block_group)
        self.block_table = QTableWidget()
        self.block_table.setColumnCount(3)
        self.block_table.setHorizontalHeaderLabels(["IP地址", "状态", "操作"])
        self.block_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        block_layout.addWidget(self.block_table)
        temp_block_btn_layout = QHBoxLayout()
        self.temp_block_btn = QPushButton("添加IP临时阻断")
        self.temp_block_btn.clicked.connect(self.on_temp_block_ip)
        temp_block_btn_layout.addWidget(self.temp_block_btn)
        block_layout.addLayout(temp_block_btn_layout)
        right_layout.addWidget(block_group, 1)

        blacklist_group = QGroupBox("黑名单设置")
        blacklist_layout = QVBoxLayout(blacklist_group)
        self.blacklist_enabled = QCheckBox("启用黑名单")
        self.blacklist_enabled.setChecked(False)
        self.blacklist_enabled.toggled.connect(self.on_blacklist_toggled)
        blacklist_layout.addWidget(self.blacklist_enabled)
        self.blacklist_table = QTableWidget()
        self.blacklist_table.setColumnCount(2)
        self.blacklist_table.setHorizontalHeaderLabels(["IP地址", "操作"])
        self.blacklist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.refresh_blacklist_table()
        blacklist_layout.addWidget(self.blacklist_table)
        bl_btn_layout = QHBoxLayout()
        self.add_bl_btn = QPushButton("添加IP到黑名单")
        self.add_bl_btn.clicked.connect(self.on_add_to_blacklist)
        self.remove_bl_btn = QPushButton("从黑名单移除")
        self.remove_bl_btn.clicked.connect(self.on_remove_from_blacklist)
        bl_btn_layout.addWidget(self.add_bl_btn)
        bl_btn_layout.addWidget(self.remove_bl_btn)
        blacklist_layout.addLayout(bl_btn_layout)
        right_layout.addWidget(blacklist_group, 1)
        return right_widget

    def open_settings_dialog(self):
        overlay = self._active_overlay()
        if overlay is not None:
            overlay.hide()
        dialog = SettingsDialog(self)
        dialog.exec()

    def setup_accelerator_tab(self):
        layout = QVBoxLayout(self.acc_tab)
        tip_label = QLabel("注意：此检测功能仅适用于\"路由模式\"的加速器。\n"
                           "如果您使用进程模式加速，将无法检测。")
        tip_label.setWordWrap(True)
        tip_label.setObjectName("AcceleratorWarning")
        layout.addWidget(tip_label)
        info_group = QGroupBox("当前网络接口信息")
        info_layout = QVBoxLayout(info_group)
        self.nic_table = QTableWidget()
        self.nic_table.setColumnCount(3)
        self.nic_table.setHorizontalHeaderLabels(["接口名称", "IP地址", "类型"])
        self.nic_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        info_layout.addWidget(self.nic_table)
        refresh_nic_btn = QPushButton("刷新网卡信息")
        refresh_nic_btn.clicked.connect(self.refresh_nic_table)
        info_layout.addWidget(refresh_nic_btn)
        layout.addWidget(info_group)
        input_group = QGroupBox("IP地址配置")
        input_layout = QFormLayout(input_group)
        self.phy_ip_edit = QLineEdit()
        self.phy_ip_edit.setPlaceholderText("例如: 192.168.1.100")
        self.virt_ip_edit = QLineEdit()
        self.virt_ip_edit.setPlaceholderText("例如: 172.20.10.1")
        input_layout.addRow("物理网卡IP:", self.phy_ip_edit)
        input_layout.addRow("虚拟网卡IP:", self.virt_ip_edit)
        layout.addWidget(input_group)
        output_group = QGroupBox("检测输出")
        output_layout = QVBoxLayout(output_group)
        self.acc_output = QTextEdit()
        self.acc_output.setReadOnly(True)
        self.acc_output.setFont(QFont(APP_FONT_FAMILY, 9))
        output_layout.addWidget(self.acc_output)
        layout.addWidget(output_group)
        self.detect_btn = QPushButton("开始检测加速器")
        self.detect_btn.setMinimumHeight(40)
        self.detect_btn.clicked.connect(self.on_detect_accelerator)
        layout.addWidget(self.detect_btn)

    def refresh_nic_table(self):
        self.nic_table.setRowCount(0)
        row = 0
        for name, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    self.nic_table.insertRow(row)
                    self.nic_table.setItem(row, 0, QTableWidgetItem(name))
                    self.nic_table.setItem(row, 1, QTableWidgetItem(addr.address))
                    name_lower = name.lower()
                    if any(kw in name_lower for kw in ["virtual", "vpn", "tap", "vmnet"]):
                        type_str = "虚拟网卡"
                    elif any(kw in name_lower for kw in ["wireless", "wifi", "wlan"]):
                        type_str = "无线网卡"
                    elif any(kw in name_lower for kw in ["ethernet", "以太网"]):
                        type_str = "有线网卡"
                    else:
                        type_str = "其他"
                    self.nic_table.setItem(row, 2, QTableWidgetItem(type_str))
                    row += 1

    def refresh_blacklist_table(self):
        self.blacklist_table.setRowCount(len(self.permanent_blacklist))
        for row, ip in enumerate(self.permanent_blacklist):
            self.blacklist_table.setItem(row, 0, QTableWidgetItem(ip))
            remove_btn = QPushButton("移除")
            remove_btn.clicked.connect(lambda checked, ip=ip: self.on_remove_from_blacklist_ip(ip))
            self.blacklist_table.setCellWidget(row, 1, remove_btn)

    def on_blacklist_toggled(self, checked):
        if not self.driver_available:
            QMessageBox.warning(self, "功能不可用",
                                "WinDivert 驱动不可用，无法使用黑名单功能。\n\n"
                                "请以管理员身份重新运行程序。")
            self.blacklist_enabled.setChecked(False)
            return
        if checked:
            for ip in self.permanent_blacklist:
                self.blocker.block_ip(ip, permanent=True)
            QMessageBox.information(self, "黑名单", f"已启用黑名单，共 {len(self.permanent_blacklist)} 个IP被永久阻断")
        else:
            for ip in list(self.permanent_blacklist):
                self.blocker.unblock_ip(ip)
            QMessageBox.information(self, "黑名单", "已禁用黑名单，所有IP已解除阻断")

    def on_add_to_blacklist(self):
        if not self.driver_available:
            QMessageBox.warning(self, "功能不可用",
                                "WinDivert 驱动不可用，无法添加黑名单。\n\n"
                                "请以管理员身份重新运行程序。")
            return
        ip = self.get_text_dialog("添加IP到黑名单", "请输入要拉黑的IP地址：", "例如: 192.168.1.100")
        if ip is None:
            return
        try:
            socket.inet_aton(ip)
            self.permanent_blacklist.add(ip)
            self.save_blacklist()
            self.refresh_blacklist_table()
            if self.blacklist_enabled.isChecked():
                self.blocker.block_ip(ip, permanent=True)
            self.status_label.setText(
                f"监控IP: {LOCAL_IP or '未选择'} | 端口: {sorted(UDP_PORTS_TO_MONITOR)} | 临时阻断: 0 | 永久黑名单: {len(self.permanent_blacklist)}")
            QMessageBox.information(self, "成功", f"已将 {ip} 添加到黑名单")
        except:
            QMessageBox.warning(self, "错误", "无效的IP地址格式")

    def on_remove_from_blacklist(self):
        selected = self.blacklist_table.selectedItems()
        if not selected:
            QMessageBox.warning(self, "警告", "请先选中要移除的IP")
            return
        row = selected[0].row()
        ip_item = self.blacklist_table.item(row, 0)
        if ip_item:
            self.on_remove_from_blacklist_ip(ip_item.text())

    def on_remove_from_blacklist_ip(self, ip):
        if ip in self.permanent_blacklist:
            self.permanent_blacklist.discard(ip)
            self.save_blacklist()
            self.refresh_blacklist_table()
            if self.blacklist_enabled.isChecked():
                self.blocker.unblock_ip(ip)
            self.status_label.setText(
                f"监控IP: {LOCAL_IP or '未选择'} | 端口: {sorted(UDP_PORTS_TO_MONITOR)} | 临时阻断: 0 | 永久黑名单: {len(self.permanent_blacklist)}")
            QMessageBox.information(self, "成功", f"已将 {ip} 从黑名单移除")

    def update_block_table(self):
        blocked = self.blocker.get_blocked()
        self.block_table.setRowCount(len(blocked))
        temp_count = 0
        tokens = get_theme_tokens()
        for row, (ip, remaining) in enumerate(blocked.items()):
            display_ip = ip
            self.block_table.setItem(row, 0, QTableWidgetItem(display_ip))
            if remaining == -1:
                status_text = "永久阻断"
                status_bg = tokens["block_perm_bg"]
                status_fg = tokens["block_perm_text"]
            else:
                status_text = f"临时阻断 ({remaining}秒)"
                if remaining <= 10:
                    status_bg = tokens["block_expire_bg"]
                    status_fg = tokens["block_expire_text"]
                else:
                    status_bg = tokens["block_temp_bg"]
                    status_fg = tokens["block_temp_text"]
                temp_count += 1
            status_item = QTableWidgetItem(status_text)
            status_item.setBackground(QBrush(QColor(status_bg)))
            status_item.setForeground(QBrush(QColor(status_fg)))
            self.block_table.setItem(row, 1, status_item)
            if remaining == -1:
                unblock_btn = QPushButton("解除永久")
                unblock_btn.clicked.connect(lambda checked, ip=ip: self.on_unblock_permanent(ip))
            else:
                unblock_btn = QPushButton("解除阻断")
                unblock_btn.clicked.connect(lambda checked, ip=ip: self.on_unblock_temp(ip))
            self.block_table.setCellWidget(row, 2, unblock_btn)
        self.status_label.setText(
            f"监控IP: {LOCAL_IP or '未选择'} | 端口: {sorted(UDP_PORTS_TO_MONITOR)} | "
            f"临时阻断: {temp_count} | 永久黑名单: {len(self.permanent_blacklist)}"
        )

    def on_unblock_temp(self, ip):
        self.blocker.unblock_ip(ip)

    def on_unblock_permanent(self, ip):
        self.blocker.unblock_ip(ip)
        if ip in self.permanent_blacklist:
            self.permanent_blacklist.discard(ip)
            self.save_blacklist()
            self.refresh_blacklist_table()

    def on_crash_detection_toggled(self, checked):
        self.crash_detection_enabled = checked
        self.proc_monitor.set_enabled(checked)
        if checked:
            QMessageBox.information(self, "挂逼崩溃战局检测", "已开启！游戏退出时将显示退出前3秒新连接的IP")

    def on_process_exited(self, recent_ips):
        if recent_ips:
            msg = "游戏进程已退出\n\n退出前3秒内新连接的IP:\n" + "\n".join(recent_ips)
            if self.show_question_dialog("检测到新IP", msg + "\n\n是否将这些IP添加到黑名单？"):
                for ip in recent_ips:
                    self.permanent_blacklist.add(ip)
                self.save_blacklist()
                self.refresh_blacklist_table()
                if self.blacklist_enabled.isChecked():
                    for ip in recent_ips:
                        self.blocker.block_ip(ip, permanent=True)
                QMessageBox.information(self, "成功", f"已将 {len(recent_ips)} 个IP添加到黑名单")

    def on_show_private_changed(self, state):
        self.show_private_ip = (state == Qt.CheckState.Checked)
        self.refresh_display()

    def auto_refresh_unknown_geo(self):
        global geo_cache
        with data_lock:
            unknown_ips = []
            for ip, peer in list(peers_map.items()):
                if peer.location in ("未知", "查询中...", "查询超时", "查询失败"):
                    unknown_ips.append(ip)
        if not unknown_ips:
            return
        updated = False
        for ip in unknown_ips:
            if ip in geo_cache:
                del geo_cache[ip]
            location, isp, is_chinese, server_type, using_fallback = get_geo_info(ip)
            with data_lock:
                peer = peers_map.get(ip)
                if peer:
                    old_loc = peer.location
                    peer.location = location
                    peer.isp = isp
                    peer.is_chinese = is_chinese
                    peer.server_type = server_type
                    peer.using_fallback = using_fallback
                    if location != old_loc:
                        updated = True
            time.sleep(0.05)
        if updated:
            self.refresh_display()

    def on_refresh_geo(self):
        global geo_cache
        with data_lock:
            unknown_ips = [ip for ip, peer in peers_map.items() if
                           peer.location in ("未知", "查询中...", "查询超时", "查询失败")]
        if not unknown_ips:
            QMessageBox.information(self, "提示", "没有需要重试的IP")
            return
        count = 0
        for ip in unknown_ips:
            if ip in geo_cache:
                del geo_cache[ip]
            location, isp, is_chinese, server_type, using_fallback = get_geo_info(ip)
            with data_lock:
                peer = peers_map.get(ip)
                if peer:
                    peer.location = location
                    peer.isp = isp
                    peer.is_chinese = is_chinese
                    peer.server_type = server_type
                    peer.using_fallback = using_fallback
                    count += 1
            time.sleep(0.05)
        self.refresh_display()
        QMessageBox.information(self, "完成", f"已重新查询 {count} 个IP的地理位置")

    def refresh_display(self):
        if not hasattr(self, "console"):
            return
        if not LOCAL_IP:
            self._monitor_starting = False
            self.console.setText("请先选择监控的网卡后才能开始监控，设置选项在右下角。")
            return
        rows = []
        with data_lock:
            for peer in list(peers_map.values()):
                stats = peer.get_summary()
                if not stats:
                    continue
                if not self.show_private_ip and (
                        peer.location == "区域网" or peer.ip.startswith(('192.168.', '10.', '172.'))):
                    continue
                rows.append({'peer': peer, 'stats': stats})
        rows.sort(key=lambda x: x['stats']['avg_speed'], reverse=True)
        if self._monitor_starting and not rows:
            self.console.setText("正在启动监控，请坐和放宽。")
            return
        if rows:
            self._monitor_starting = False
        lines = []
        header = (f"{pad_text('IP地址', 15)} | {pad_text('地区', 68)} | "
                  f"{pad_text('均速', 4)} | {pad_text('峰值', 4)} | {pad_text('ASN/运营商', 22)}")
        lines.append(header)
        lines.append("-" * 120)
        if not rows:
            lines.append("暂无活跃连接，等待游戏网络流量...")
        else:
            for item in rows:
                p = item['peer']
                s = item['stats']
                location_display = p.location
                if p.is_chinese:
                    location_display += " [裸连]"
                if p.server_type:
                    location_display += f" [{p.server_type}]"
                if p.using_fallback:
                    location_display += " [地区可能有误]"
                if s['is_lagger']:
                    location_display += " [疑似卡逼]"
                display_ip = p.ip
                col_ip = pad_text(display_ip, 15)
                col_loc = pad_text(location_display, 68)
                spd_str = f"{s['avg_speed']:.1f}"
                max_str = f"{s['max_speed']:.1f}"
                if s['is_lagger']:
                    spd_str = f"*{spd_str}"
                    max_str = f"*{max_str}"
                col_spd = pad_text(spd_str, 4, 'right')
                col_max = pad_text(max_str, 4, 'right')
                col_isp = pad_text(p.isp, 22)
                line = f"{col_ip} | {col_loc} | {col_spd} | {col_max} | {col_isp}"
                lines.append(line)

        self.console.setText("\n".join(lines))

    def cleanup_resources(self):
        global running
        running = False
        self._stop_monitoring()
        if hasattr(self, 'hotkey_thread'):
            self.hotkey_thread.running = False
        self.proc_monitor.stop()
        self.proc_monitor.wait(1)
        start_thread = getattr(self.session_tab, 'start_v2_thread', None)
        if start_thread is not None and start_thread.isRunning():
            start_thread.terminate()
            start_thread.wait(1000)
        if hasattr(self.session_tab, 'lock_count_timer'):
            self.session_tab.lock_count_timer.stop()
        self.session_tab.session_manager.stop_all()
        self.session_tab.stop_collecting()
        if getattr(self.session_tab, 'current_mode', None) in ('v2', 'v3'):
            self.session_tab.stop_locked_session(bypass_msg=True)
        elif getattr(self.session_tab, 'current_mode', None) == 'solo':
            self.session_tab.stop_solo_session(bypass_msg=True)
        filter_v2 = getattr(self.session_tab, 'filter_process_v2', None)
        if filter_v2 is not None:
            if filter_v2.is_alive():
                filter_v2.terminate()
                filter_v2.join(1.0)
            self.session_tab.filter_process_v2 = None
        if hasattr(self, 'acc_test_thread') and self.acc_test_thread.isRunning():
            self.acc_test_thread.stop()
            self.acc_test_thread.wait(1)
        self.blocker.stop()
        if self.blocker.process is not None and self.blocker.process.is_alive():
            self.blocker.process.terminate()
            self.blocker.process.join(1.0)

    def _terminate_residual_children(self):
        for _ in range(3):
            children = multiprocessing.active_children()
            if not children:
                return
            for child in children:
                try:
                    child.terminate()
                except Exception:
                    pass
            for child in children:
                try:
                    child.join(1.0)
                except Exception:
                    pass
            for child in children:
                try:
                    if child.is_alive():
                        child.kill()
                        child.join(0.5)
                except Exception:
                    pass
        remaining = [child.pid for child in multiprocessing.active_children()]
        if remaining:
            print(f"[退出] 仍有残留子进程: {remaining}")
        try:
            children = psutil.Process().children(recursive=True)
            for child in children:
                try:
                    child.terminate()
                except Exception:
                    pass
            _, alive = psutil.wait_procs(children, timeout=1.0)
            for child in alive:
                try:
                    child.kill()
                except Exception:
                    pass
            psutil.wait_procs(alive, timeout=0.5)
        except Exception:
            pass

    def on_detect_accelerator(self):
        if not self.driver_available:
            QMessageBox.warning(self, "功能不可用",
                                "WinDivert 驱动不可用，无法使用加速器检测功能。\n\n"
                                "请以管理员身份重新运行程序。")
            return
        phy_ip = self.phy_ip_edit.text().strip()
        virt_ip = self.virt_ip_edit.text().strip()
        if not phy_ip or not virt_ip:
            QMessageBox.warning(self, "警告", "请填写物理网卡IP和虚拟网卡IP")
            return
        if hasattr(self, 'acc_test_thread') and self.acc_test_thread.isRunning():
            self.acc_test_thread.stop()
            self.acc_test_thread.wait()
            self.detect_btn.setText("开始检测加速器")
            self.acc_output.append("\n⚠️ 检测已停止")
            return
        self.acc_output.clear()
        self.detect_btn.setEnabled(False)
        self.detect_btn.setText("停止检测")
        self.acc_test_thread = AcceleratorTestThread(phy_ip, virt_ip)
        self.acc_test_thread.output.connect(self.acc_output.append)
        self.acc_test_thread.finished_signal.connect(self.on_accelerator_test_finished)
        self.acc_test_thread.start()

    def on_accelerator_test_finished(self):
        self.detect_btn.setEnabled(self.driver_available)
        self.detect_btn.setText("开始检测加速器")


# ====================== Windows DWM 原生窗口外观 / Fluent 系统主题 ======================
def get_windows_build():
    if sys.platform != "win32":
        return 0
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        )
        try:
            value, _ = winreg.QueryValueEx(key, "CurrentBuildNumber")
            return int(value)
        finally:
            winreg.CloseKey(key)
    except Exception:
        try:
            return int(sys.getwindowsversion().build)
        except Exception:
            return 0


def get_system_accent_color():
    if sys.platform == "win32":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\DWM"
            )
            try:
                try:
                    value, _ = winreg.QueryValueEx(key, "AccentColor")
                    value = int(value)
                    return QColor(value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF)
                except OSError:
                    value, _ = winreg.QueryValueEx(key, "ColorizationColor")
                    value = int(value)
                    return QColor((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF)
            finally:
                winreg.CloseKey(key)
        except Exception:
            pass
    return QColor("#0078D4")


def uwp_style_enabled():
    if os.environ.get("GTAO_UWP") == "1":
        return True
    return get_windows_build() < 22000


def get_system_theme():
    if sys.platform == "win32":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            )
            try:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            finally:
                winreg.CloseKey(key)
            return "dark" if int(value) == 0 else "light"
        except Exception:
            pass

    app = QApplication.instance()
    if isinstance(app, QApplication):
        try:
            palette = app.palette()
            return "dark" if palette.color(QPalette.ColorRole.Window).lightness() < 128 else "light"
        except Exception:
            pass
    return "light"


# ====================== 主题色板 ======================
THEME_TOKENS = {
    "light": {
        "window": "#F3F3F3",
        "surface": "#FFFFFF",
        "surface_alt": "#F8F8F8",
        "input_bg": "#FFFFFF",
        "text": "#202020",
        "secondary": "#666666",
        "border": "#E1E1E1",
        "hover": "#EEEEEE",
        "pressed": "#E5E5E5",
        "disabled": "#A0A0A0",
        "success": "#0F7B0F",
        "warning_bg": "#FFF4CE",
        "warning_border": "#E7C86A",
        "warning_text": "#6B4E00",
        "caption_hover": "rgba(0, 0, 0, 0.06)",
        "caption_pressed": "rgba(0, 0, 0, 0.10)",
        "block_perm_bg": "#FDE7E9",
        "block_perm_text": "#8E1B1B",
        "block_temp_bg": "#FFF4CE",
        "block_temp_text": "#6B4E00",
        "block_expire_bg": "#FFE3B0",
        "block_expire_text": "#7A3E00",
    },
    "dark": {
        "window": "#242424",
        "surface": "#2B2B2B",
        "surface_alt": "#333333",
        "input_bg": "#292929",
        "text": "#F5F5F5",
        "secondary": "#B8B8B8",
        "border": "#454545",
        "hover": "#3A3A3A",
        "pressed": "#414141",
        "disabled": "#777777",
        "success": "#6CCB5F",
        "warning_bg": "#3A3220",
        "warning_border": "#5B4C26",
        "warning_text": "#F3D98C",
        "caption_hover": "rgba(255, 255, 255, 0.08)",
        "caption_pressed": "rgba(255, 255, 255, 0.12)",
        "block_perm_bg": "#43272A",
        "block_perm_text": "#FFB4B4",
        "block_temp_bg": "#3A3320",
        "block_temp_text": "#F3D98C",
        "block_expire_bg": "#4A3418",
        "block_expire_text": "#FFC978",
    },
}

CURRENT_THEME = "light"
CURRENT_ACCENT = QColor("#0078D4")


def get_theme_tokens(theme=None):
    if theme is None:
        theme = CURRENT_THEME
    return THEME_TOKENS["dark" if theme == "dark" else "light"]


def _mix_color(source, target, ratio):
    ratio = max(0.0, min(1.0, float(ratio)))
    return QColor(
        int(round(source.red() * ratio + target.red() * (1 - ratio))),
        int(round(source.green() * ratio + target.green() * (1 - ratio))),
        int(round(source.blue() * ratio + target.blue() * (1 - ratio))),
    )


def accent_selection_color(accent_color, theme):
    tokens = get_theme_tokens(theme)
    ratio = 0.68 if theme == "dark" else 0.24
    base = QColor(tokens["window"] if theme == "dark" else "#FFFFFF")
    return _mix_color(accent_color, base, ratio)


def build_theme_palette(theme, accent=None):
    tokens = get_theme_tokens(theme)
    accent_color = QColor(accent) if accent is not None else QColor("#0078D4")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(tokens["window"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(tokens["text"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(tokens["input_bg"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(tokens["surface_alt"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(tokens["text"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(tokens["surface_alt"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(tokens["text"]))
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.Highlight, accent_selection_color(accent_color, theme))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(tokens["text"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(tokens["surface"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(tokens["text"]))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(tokens["secondary"]))
    palette.setColor(QPalette.ColorRole.Link, accent_color)
    if hasattr(QPalette.ColorRole, "Accent"):
        palette.setColor(QPalette.ColorRole.Accent, accent_color)
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text,
                 QPalette.ColorRole.ButtonText, QPalette.ColorRole.PlaceholderText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(tokens["disabled"]))
    return palette


def _dwm_set_window_attribute(dwmapi, hwnd, attribute, value, value_type):
    import ctypes
    payload = value_type(value)
    result = dwmapi.DwmSetWindowAttribute(
        hwnd,
        ctypes.c_uint(attribute),
        ctypes.byref(payload),
        ctypes.sizeof(payload),
    )
    return result == 0, int(result)


def apply_windows_native_chrome(window, theme):
    if sys.platform != "win32":
        return False

    build = get_windows_build()
    if build < 17763:
        return False

    try:
        import ctypes
        from ctypes import wintypes

        hwnd_value = int(window.winId())
        hwnd = wintypes.HWND(hwnd_value)
        dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
        dark = 1 if theme == "dark" else 0
        failed = []
        dark_ok = False
        corner_ok = False

        dark_ok, hr = _dwm_set_window_attribute(dwmapi, hwnd, 20, dark, ctypes.c_int)
        if not dark_ok and build < 22000:
            dark_ok, hr = _dwm_set_window_attribute(dwmapi, hwnd, 19, dark, ctypes.c_int)
        if not dark_ok:
            failed.append(f"immersive-dark=0x{hr & 0xFFFFFFFF:08X}")

        if build >= 22000:
            corner_ok, hr = _dwm_set_window_attribute(dwmapi, hwnd, 33, 2, ctypes.c_uint32)
            if not corner_ok:
                failed.append(f"rounded-corners=0x{hr & 0xFFFFFFFF:08X}")
            for attr, label in ((34, "border-default"), (35, "caption-default"), (36, "text-default")):
                ok, hr = _dwm_set_window_attribute(dwmapi, hwnd, attr, 0xFFFFFFFF, ctypes.c_uint32)
                if not ok:
                    failed.append(f"{label}=0x{hr & 0xFFFFFFFF:08X}")

        print(
            f"[DWM] 原生外观 | build={build} | HWND=0x{hwnd_value:X} | "
            f"dark-titlebar={'OK' if dark_ok else 'system-default'} | "
            f"rounded={'OK' if corner_ok else 'N/A'}"
        )
        if failed:
            print(f"[DWM] 部分 DWM 属性不可用: {'; '.join(failed)}")
        return dark_ok or corner_ok
    except Exception as e:
        print(f"[DWM] 原生窗口外观初始化失败: {e}")
        return False


def build_fluent_stylesheet(theme, accent=None):
    tokens = get_theme_tokens(theme)
    window = tokens["window"]
    surface = tokens["surface"]
    surface_alt = tokens["surface_alt"]
    input_bg = tokens["input_bg"]
    text = tokens["text"]
    secondary = tokens["secondary"]
    border = tokens["border"]
    hover = tokens["hover"]
    pressed = tokens["pressed"]
    disabled = tokens["disabled"]
    warning_bg = tokens["warning_bg"]
    warning_border = tokens["warning_border"]
    warning_text = tokens["warning_text"]
    caption_hover = tokens["caption_hover"]
    caption_pressed = tokens["caption_pressed"]
    accent_color = QColor(accent) if accent is not None else QColor("#0078D4")
    accent = accent_color.name()
    selection = accent_selection_color(accent_color, theme).name()

    button_border = border
    hover_border = accent
    checked_border = accent
    if uwp_style_enabled():
        button_border = "transparent"
        hover_border = "transparent"
        checked_border = "transparent"
    root_background = window
    group_background = surface

    radius = "3px" if uwp_style_enabled() else "8px"
    nav_radius = "2px" if uwp_style_enabled() else "8px"
    return f"""
    QWidget {{
        color: {text};
        font-family: "{APP_FONT_FAMILY}", "Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", sans-serif;
        font-size: 9pt;
        selection-background-color: {selection};
        selection-color: {text};
    }}
    QMainWindow {{ background-color: {root_background}; }}
    #MainClientArea, QStackedWidget {{ background-color: transparent; border: none; }}
    #NavigationPanel {{ background-color: transparent; border: none; border-radius: 0; }}
    #IntegratedTitleBar {{ background-color: transparent; border: none; }}
    #WindowTitleLabel {{ font-size: 9pt; font-weight: 400; }}
    QToolButton#WindowControlButton {{
        color: {text};
        background: transparent;
        border: none;
        border-radius: 0;
        padding: 0;
        font-family: "Segoe Fluent Icons", "Segoe MDL2 Assets";
        font-size: 10px;
    }}
    QToolButton#WindowControlButton:hover {{ background-color: {caption_hover}; }}
    QToolButton#WindowControlButton:pressed {{ background-color: {caption_pressed}; }}
    QToolButton#WindowCloseButton {{
        color: {text};
        background: transparent;
        border: none;
        border-radius: 0;
        padding: 0;
        font-family: "Segoe Fluent Icons", "Segoe MDL2 Assets";
        font-size: 10px;
    }}
    QToolButton#WindowCloseButton:hover {{ color: #FFFFFF; background-color: #C42B1C; }}
    QToolButton#WindowCloseButton:pressed {{ color: #FFFFFF; background-color: #B22A1A; }}
    #StatusInfo {{ color: {secondary}; padding: 3px 6px; }}
    #HintLabel {{ color: {secondary}; }}
    QPushButton#NavigationToggle {{ background: transparent; border: none; border-radius: {nav_radius}; padding: 6px; }}
    QPushButton#NavigationToggle:hover {{ background-color: {hover}; }}
    QPushButton#NavigationTile {{
        min-height: 50px;
        max-height: 50px;
        background: transparent;
        border: 1px solid transparent;
        border-radius: 0;
        padding: 0;
        text-align: left;
    }}
    QPushButton#NavigationTile:hover {{ background: transparent; }}
    QPushButton#NavigationTile:checked {{ background: transparent; border: 1px solid transparent; }}
    QPushButton#NavigationButton {{ text-align: left; background: transparent; border: 1px solid transparent; border-radius: {nav_radius}; padding: 9px 10px; spacing: 12px; }}
    QPushButton#NavigationButton:hover {{ background-color: {hover}; }}
    QPushButton#NavigationButton:checked {{ background-color: {selection}; border-left: 3px solid {accent}; font-weight: 600; }}
    QDialog {{ background-color: {window}; }}
    #EmbeddedSettingsPage {{ background-color: transparent; }}
    QGroupBox {{
        background-color: {group_background};
        color: {text};
        border: 1px solid {border};
        border-radius: {radius};
        margin-top: 13px;
        padding: 12px 9px 8px 9px;
        font-weight: 600;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 6px;
    }}
    QPushButton {{
        color: {text};
        background-color: {surface_alt};
        border: 1px solid {button_border};
        border-radius: {radius};
        padding: 7px 14px;
        min-height: 18px;
    }}
    QPushButton:hover {{ background-color: {hover}; border-color: {hover_border}; }}
    QPushButton:pressed {{ background-color: {pressed}; }}
    QPushButton:checked {{ background-color: {selection}; border-color: {checked_border}; }}
    QPushButton:disabled {{ color: {disabled}; background-color: {surface}; border-color: {button_border}; }}
    QLineEdit {{
        color: {text}; background-color: {input_bg};
        border: 1px solid {border}; border-radius: {radius};
        padding: 7px 9px; min-height: 18px;
    }}
    QLineEdit:focus {{ border: 2px solid {accent}; padding: 6px 8px; }}
    QTextEdit {{
        color: {text}; background-color: {input_bg};
        border: 1px solid {border}; border-radius: {radius}; padding: 7px;
    }}
    QTableWidget {{
        color: {text}; background-color: {surface};
        alternate-background-color: {surface_alt};
        gridline-color: {border}; border: 1px solid {border};
        border-radius: {radius}; selection-background-color: {selection};
        selection-color: {text}; outline: 0;
    }}
    QTableWidget::item {{ padding: 5px 7px; border: none; }}
    QTableWidget::item:hover {{ background-color: {hover}; }}
    QHeaderView::section {{
        color: {text}; background-color: {surface_alt};
        border: none; border-bottom: 1px solid {border};
        padding: 8px 7px; font-weight: 600;
    }}
    QCheckBox {{ color: {text}; spacing: 8px; }}
    QRadioButton {{ color: {text}; spacing: 8px; }}
    QTableCornerButton::section {{
        background-color: {surface_alt}; border: 1px solid {border};
    }}
    QLabel#AcceleratorWarning {{
        color: {warning_text};
        background-color: {warning_bg};
        border: 1px solid {warning_border};
        border-radius: {radius};
        padding: 8px 10px;
    }}
    QTabWidget::pane {{
        background-color: {surface}; border: 1px solid {border}; border-radius: {radius};
        top: -1px;
    }}
    QTabBar::tab {{
        color: {secondary}; background-color: transparent;
        border: 1px solid transparent; border-radius: 6px;
        padding: 8px 16px; margin: 3px 3px 5px 0;
    }}
    QTabBar::tab:selected {{ color: {text}; background-color: {selection}; border-color: {border}; }}
    QTabBar::tab:hover:!selected {{ color: {text}; background-color: {hover}; }}
    QComboBox {{
        color: {text}; background-color: {input_bg};
        border: 1px solid {border}; border-radius: {radius}; padding: 6px 9px;
    }}
    QComboBox:hover {{ border-color: {accent}; }}
    QComboBox QAbstractItemView {{
        color: {text}; background-color: {surface};
        selection-background-color: {selection}; border: 1px solid {border};
    }}
    QMenu {{ color: {text}; background-color: {surface}; border: 1px solid {border}; border-radius: {radius}; padding: 5px; }}
    QMenu::item {{ padding: 7px 28px 7px 10px; border-radius: 4px; }}
    QMenu::item:selected {{ color: {text}; background-color: {selection}; }}
    QStatusBar {{ color: {secondary}; background-color: {surface_alt}; border-top: 1px solid {border}; }}
    QToolTip {{ color: {text}; background-color: {surface}; border: 1px solid {border}; padding: 5px 7px; }}
    QScrollBar:vertical {{ background: transparent; width: 12px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {border}; min-height: 26px; border-radius: 5px; }}
    QScrollBar::handle:vertical:hover {{ background: {secondary}; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
    QScrollBar:horizontal {{ background: transparent; height: 12px; margin: 2px; }}
    QScrollBar::handle:horizontal {{ background: {border}; min-width: 26px; border-radius: 5px; }}
    QScrollBar::handle:horizontal:hover {{ background: {secondary}; }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
    """


def apply_theme(app: QApplication, theme):
    global CURRENT_THEME, CURRENT_ACCENT
    if theme not in ("light", "dark"):
        theme = "light"
    CURRENT_THEME = theme

    build = get_windows_build()
    accent = get_system_accent_color()
    CURRENT_ACCENT = QColor(accent)
    app.setPalette(build_theme_palette(theme, accent))
    app.setStyleSheet(build_fluent_stylesheet(theme, accent=accent))
    app.setFont(QFont(APP_FONT_FAMILY, 9))
    print(f"[主题] Fluent {'深色' if theme == 'dark' else '浅色'}主题已应用 | build={build}")

def clean_temp_dir():
    if getattr(sys, 'frozen', False):
        base_dir = os.path.dirname(sys.executable)
        cache_dir = os.path.join(base_dir, "SessionManagerTEMP")
        if os.path.exists(cache_dir):
            try:
                shutil.rmtree(cache_dir)
                print(f"[清理] 已删除残留缓存: {cache_dir}")
            except Exception as e:
                print(f"[清理] 删除残留缓存失败（可能正在被占用）: {e}")


# ====================== 脚本主机锁定后端 ======================

SESSION_HOST_PRINCIPLE_TEXT = (
    "游戏中的脚本主机会有排位列表，当玩家的设备与网络符合条件时，排位列表越低，越容易成为本战局的脚本主机。<br>"
    "其中生成排位列表的哈希值，高位的值由当前设备的硬件信息组成，低位的值也会被电脑内部计时器读数影响。<br>"
    "本工具通过调整Windows系统提供的设备来源，从而操控生成排位列表的哈希值，以提高自己被分配到脚本主机的概率。<br>"
    "本工具无法保证你能完全成为脚本主机，仅提高你被分为脚本主机的概率。<br>"
    "本工具可能会影响其他使用该随机数的软件运行，从而造成损害。使用本工具即默认你已知晓风险，造成的任何后果自负。<br>"
    '原作者：<a href="https://space.bilibili.com/269575981" style="color:#2F81F7;">治晗于H57</a>'
)


def _get_system_directory() -> str:
    """使用 GetSystemDirectoryW，避免 SYSTEM32 路径受环境变量影响。"""
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    fn = kernel32.GetSystemDirectoryW
    fn.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    fn.restype = wintypes.UINT
    buf = ctypes.create_unicode_buffer(32768)
    length = fn(buf, len(buf))
    if length == 0 or length >= len(buf):
        raise OSError("无法获取 System32 路径。")
    return buf.value


def _get_programdata_directory() -> str:
    """使用 Known Folder (CSIDL_COMMON_APPDATA)，而不是 ProgramData 环境变量。"""
    shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True)
    fn = shell32.SHGetFolderPathW
    fn.argtypes = [
        wintypes.HWND,
        ctypes.c_int,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
    ]
    fn.restype = ctypes.c_long
    buf = ctypes.create_unicode_buffer(32768)
    hresult = int(fn(None, 0x0023, None, 0, buf))  # CSIDL_COMMON_APPDATA
    if hresult < 0 or not buf.value:
        raise OSError("无法获取 CommonApplicationData 路径。")
    return buf.value

SERVICE_NAME = "RpcEptMapper"
SERVICE_SID = "S-1-5-80-521322694-906040134-3864710659-1525148216-3451224162"
SID_LOCAL_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_AUTHENTICATED_USERS = "S-1-5-11"
PROGRAMDATA = _get_programdata_directory()
ROOT = os.path.join(PROGRAMDATA, "GTAOSessionHostLocker")
DATA_DIR_NAME = "GTAOSessionHostLocker"
MUTEX_NAME = r"Global\GTAOSessionHostLockerTool-SourceOperation"
SOURCE_ENTROPY = b"GTAOSessionHostLocker-v0.1-private-source"
_LEGACY_SOURCE_ENTROPY = b"CasinoHost" + b"Source-v0.1-private-source"
TASK_RESULT_TIMEOUT_SECONDS = 120.0
GTA_PROCESS_STEMS = {"gta5", "gta5_enhanced"}

IS_FROZEN = bool(getattr(sys, "frozen", False))
SCRIPT_PATH = os.path.abspath(__file__)
PROGRAM_FILE = os.path.abspath(sys.executable if IS_FROZEN else SCRIPT_PATH)

SYSTEM32 = _get_system_directory()

SC_MANAGER_CONNECT = 1
SERVICE_QUERY_STATUS = 4
SERVICE_RUNNING = 4
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x8
TOKEN_DUPLICATE = 0x2
TOKEN_IMPERSONATE = 0x4
SECURITY_IMPERSONATION = 2
TOKEN_IMPERSONATION = 2
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x1
DACL_SECURITY_INFORMATION = 0x4
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
WAIT_OBJECT_0 = 0
WAIT_ABANDONED = 0x80
WAIT_TIMEOUT = 0x102
WAIT_FAILED = 0xFFFFFFFF
CRYPTPROTECT_LOCAL_MACHINE = 4
CREATE_NO_WINDOW = 0x08000000


class InvalidOperationError(Exception):
    """对应 .NET InvalidOperationException。"""

class ArgumentError(Exception):
    """对应 .NET ArgumentException。"""

def _copy_bytes(value: Optional[bytes]) -> Optional[bytes]:
    return None if value is None else bytes(value)

def _bytes_to_json(value: Optional[bytes]) -> Optional[list[int]]:
    return None if value is None else list(value)

def _json_to_bytes(value: Any) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, (list, tuple)) or len(value) != 6:
        raise InvalidOperationError("来源备份格式不正确，未覆盖。")
    if any(type(part) is not int or not 0 <= part <= 255 for part in value):
        raise InvalidOperationError("来源备份格式不正确，未覆盖。")
    return bytes(value)

def _new_guid() -> str:
    return str(uuid.uuid4())

def _json_text(value: Any) -> str:
    if hasattr(value, "ToJsonDict"):
        value = value.ToJsonDict()
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

@dataclass
class Request:
    Action: Optional[str] = None
    Mode: Optional[str] = None

    @classmethod
    def FromJsonDict(cls, obj: dict[str, Any]) -> "Request":
        return cls(obj.get("Action"), obj.get("Mode"))

    def ToJsonDict(self) -> dict[str, Any]:
        return {"Action": self.Action, "Mode": self.Mode}


@dataclass
class SavedState:
    Version: int = 1
    Active: bool = False
    Mode: Optional[str] = None
    Original: Optional[bytes] = None
    Before: Optional[bytes] = None
    Desired: Optional[bytes] = None

    def Matches(self, current: Optional[bytes]) -> bool:
        if SourceHash.Equal(current, self.Before):
            return True
        return SourceHash.Equal(current, self.Desired)

    def Validate(self) -> None:
        if (
            type(self.Version) is not int
            or self.Version != 1
            or type(self.Active) is not bool
            or not (self.Mode is None or self.Mode in ("prefer", "avoid"))
            or not isinstance(self.Original, bytes)
            or not isinstance(self.Before, bytes)
            or not isinstance(self.Desired, bytes)
            or len(self.Original) != 6
            or len(self.Before) != 6
            or len(self.Desired) != 6
        ):
            raise InvalidOperationError("来源备份格式不正确，未覆盖。")

    def Copy(self) -> "SavedState":
        return SavedState(
            Version=self.Version,
            Active=self.Active,
            Mode=self.Mode,
            Original=_copy_bytes(self.Original),
            Before=_copy_bytes(self.Before),
            Desired=_copy_bytes(self.Desired),
        )

    @classmethod
    def FromJsonDict(cls, obj: dict[str, Any]) -> "SavedState":
        if not isinstance(obj, dict):
            raise InvalidOperationError("来源备份格式不正确，未覆盖。")
        version = obj.get("Version")
        if type(version) is not int:
            raise InvalidOperationError("来源备份格式不正确，未覆盖。")
        active = obj.get("Active")
        if type(active) is not bool:
            raise InvalidOperationError("来源备份格式不正确，未覆盖。")
        mode = obj.get("Mode")
        if mode is not None and mode not in ("prefer", "avoid"):
            raise InvalidOperationError("来源备份格式不正确，未覆盖。")
        return cls(
            Version=version,
            Active=active,
            Mode=mode,
            Original=_json_to_bytes(obj.get("Original")),
            Before=_json_to_bytes(obj.get("Before")),
            Desired=_json_to_bytes(obj.get("Desired")),
        )

    def ToJsonDict(self) -> dict[str, Any]:
        return {
            "Version": self.Version,
            "Active": self.Active,
            "Mode": self.Mode,
            "Original": _bytes_to_json(self.Original),
            "Before": _bytes_to_json(self.Before),
            "Desired": _bytes_to_json(self.Desired),
        }

@dataclass
class Outcome:
    Status: Optional[str] = None
    Message: Optional[str] = None
    CurrentHash: Optional[str] = None
    OriginalHash: Optional[str] = None
    Mode: Optional[str] = None
    NativeStatus: Optional[str] = None
    TaskRemoved: Optional[bool] = None
    TaskName: Optional[str] = None
    Success: bool = False

    @staticmethod
    def Create(
        status: str,
        message: str,
        ok: bool,
        current: Optional["Sample"],
        state: Optional[SavedState],
    ) -> "Outcome":
        return Outcome(
            Status=status,
            Message=message,
            CurrentHash=(
                SourceHash.Text(current.Node)
                if current is not None and current.Status == 0 and current.Node is not None
                else None
            ),
            OriginalHash=SourceHash.Text(state.Original) if state is not None and state.Original is not None else None,
            Mode=state.Mode if state is not None else None,
            Success=ok,
        )

    @classmethod
    def FromJsonDict(cls, obj: dict[str, Any]) -> "Outcome":
        return cls(
            Status=obj.get("Status"),
            Message=obj.get("Message"),
            CurrentHash=obj.get("CurrentHash"),
            OriginalHash=obj.get("OriginalHash"),
            Mode=obj.get("Mode"),
            NativeStatus=obj.get("NativeStatus"),
            TaskRemoved=obj.get("TaskRemoved"),
            TaskName=obj.get("TaskName"),
            Success=bool(obj.get("Success", False)),
        )

    def ToJsonDict(self) -> dict[str, Any]:
        return {
            "Status": self.Status,
            "Message": self.Message,
            "CurrentHash": self.CurrentHash,
            "OriginalHash": self.OriginalHash,
            "Mode": self.Mode,
            "NativeStatus": self.NativeStatus,
            "TaskRemoved": self.TaskRemoved,
            "TaskName": self.TaskName,
            "Success": self.Success,
        }

@dataclass
class Sample:
    Status: int = 0
    Node: Optional[bytes] = None
    def RequireValid(self) -> None:
        if self.Status != 0 or self.Node is None or len(self.Node) != 6:
            raise InvalidOperationError(
                f"Windows 来源不可用于本档位，RPC状态：{self.Status}。未标记应用成功。"
            )
    def Copy(self) -> "Sample":
        return Sample(self.Status, _copy_bytes(self.Node))

class IPlatform(Protocol):
    @property
    def IsSystem(self) -> bool: ...
    @property
    def GameRunning(self) -> bool: ...
    def ReadFresh(self) -> Sample: ...
    def SetSeed(self, node: bytes) -> int: ...
    def Load(self) -> Optional[SavedState]: ...
    def Save(self, state: SavedState) -> None: ...
    def MakeNode(self, target: int) -> bytes: ...
def _signed_byte(b: int) -> int:
    b &= 0xFF
    return b if b < 0x80 else b - 0x100


class SourceHash:
    MASK = 0xFFFFFFFF
    _INV1025 = 0
    _INV9 = 0
    _INV32769 = 0

    @staticmethod
    def Inverse(a: int) -> int:
        a &= SourceHash.MASK
        x = 1
        for _ in range(5):
            x = (x * (2 - a * x)) & SourceHash.MASK
        return x

    @staticmethod
    def Unxor(x: int, n: int) -> int:
        shift = n
        while shift < 32:
            x ^= x >> shift
            shift *= 2
        return x & SourceHash.MASK

    @staticmethod
    def Step(h: int, b: int) -> int:
        h = (h + _signed_byte(b)) & SourceHash.MASK
        h = (h + ((h << 10) & SourceHash.MASK)) & SourceHash.MASK
        return (h ^ (h >> 6)) & SourceHash.MASK

    @staticmethod
    def Back(h: int, b: int) -> int:
        h = SourceHash.Unxor(h, 6)
        h = (h * SourceHash._INV1025) & SourceHash.MASK
        return (h - _signed_byte(b)) & SourceHash.MASK

    @staticmethod
    def Compute(data: bytes | bytearray, seed: int = 0) -> int:
        h = seed & SourceHash.MASK
        for b in data:
            h = (h + _signed_byte(b)) & SourceHash.MASK
            h = (h + ((h << 10) & SourceHash.MASK)) & SourceHash.MASK
            h ^= h >> 6
        h = (h + ((h << 3) & SourceHash.MASK)) & SourceHash.MASK
        h ^= h >> 11
        h = (h + ((h << 15) & SourceHash.MASK)) & SourceHash.MASK
        return h & SourceHash.MASK

    @staticmethod
    def Text(value: bytes | bytearray) -> str:
        return f"0x{SourceHash.Compute(value, 0):08X}"

    @staticmethod
    def Equal(a: Optional[bytes], b: Optional[bytes]) -> bool:
        if a is None or b is None or len(a) != len(b):
            return False
        acc = 0
        for x, y in zip(a, b):
            acc |= x ^ y
        return acc == 0

    @staticmethod
    def Find(target: int, fill: Optional[Callable[[int], bytes]] = None) -> bytes:
        target &= SourceHash.MASK
        if fill is None:
            fill = os.urandom
        h = (target * SourceHash._INV32769) & SourceHash.MASK
        h = SourceHash.Unxor(h, 11)
        h = (h * SourceHash._INV9) & SourceHash.MASK

        step = SourceHash.Step
        back = SourceHash.Back

        for _ in range(16):
            raw = bytearray(fill(2))
            if len(raw) < 2:
                raise InvalidOperationError("来源求解失败。")
            a0 = raw[0] & 0x7C
            a1 = raw[1]
            h2 = step(step(0, a0), a1)
            table: dict[int, int] = {}
            for hi in range(256):
                base_hi = step(h2, hi)
                for lo in range(256):
                    table[step(base_hi, lo)] = (hi << 8) | lo
            for k in range(65536):
                key = back(back(h, k & 0xFF), (k >> 8) & 0xFF)
                v = table.get(key, -1)
                if v >= 0:
                    candidate = bytes((a0, a1, v >> 8, v & 0xFF, k >> 8, k & 0xFF))
                    if SourceHash.Compute(candidate, 0) != target:
                        raise InvalidOperationError("来源求解校验失败。")
                    return candidate

        raise InvalidOperationError("本次来源求解未完成，未修改系统。")


SourceHash._INV1025 = SourceHash.Inverse(1025)
SourceHash._INV9 = SourceHash.Inverse(9)
SourceHash._INV32769 = SourceHash.Inverse(32769)

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]

class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
        ("dwProcessId", ctypes.c_uint32),
        ("dwServiceFlags", ctypes.c_uint32),
    ]

class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]

_kernel32 = ctypes.WinDLL(os.path.join(SYSTEM32, "kernel32.dll"), use_last_error=True)
_advapi32 = ctypes.WinDLL(os.path.join(SYSTEM32, "advapi32.dll"), use_last_error=True)
_ntdll = None
_rpcrt4 = None

def _get_rpcrt4() -> Any:
    global _rpcrt4
    if _rpcrt4 is None:
        dll = ctypes.WinDLL(os.path.join(SYSTEM32, "rpcrt4.dll"), use_last_error=True)
        dll.UuidCreateSequential.argtypes = [ctypes.POINTER(GUID)]
        dll.UuidCreateSequential.restype = ctypes.c_int32
        _rpcrt4 = dll
    return _rpcrt4

def _get_ntdll() -> Any:
    global _ntdll
    if _ntdll is None:
        dll = ctypes.WinDLL(os.path.join(SYSTEM32, "ntdll.dll"), use_last_error=True)
        dll.NtSetUuidSeed.argtypes = [ctypes.POINTER(ctypes.c_ubyte)]
        dll.NtSetUuidSeed.restype = ctypes.c_int32
        _ntdll = dll
    return _ntdll

_advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_advapi32.OpenSCManagerW.restype = wintypes.HANDLE
_advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
_advapi32.OpenServiceW.restype = wintypes.HANDLE
_advapi32.QueryServiceStatusEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.QueryServiceStatusEx.restype = wintypes.BOOL
_advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
_advapi32.CloseServiceHandle.restype = wintypes.BOOL
_advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.DuplicateTokenEx.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.DuplicateTokenEx.restype = wintypes.BOOL
_advapi32.CheckTokenMembership.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.BOOL),
]
_advapi32.CheckTokenMembership.restype = wintypes.BOOL
_advapi32.ImpersonateLoggedOnUser.argtypes = [wintypes.HANDLE]
_advapi32.ImpersonateLoggedOnUser.restype = wintypes.BOOL
_advapi32.RevertToSelf.argtypes = []
_advapi32.RevertToSelf.restype = wintypes.BOOL

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_kernel32.GetProcessTimes.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetProcessTimes.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.WaitForSingleObject.restype = wintypes.DWORD
_kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
_kernel32.ReleaseMutex.restype = wintypes.BOOL
_kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SECURITY_ATTRIBUTES)]
_kernel32.CreateDirectoryW.restype = wintypes.BOOL
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p

_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
_advapi32.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
_advapi32.SetFileSecurityW.restype = wintypes.BOOL


def _win32_error() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


def _require_handle(handle: Any) -> Any:
    if not handle:
        raise _win32_error()
    return handle


def _bool_api(result: Any) -> None:
    if not result:
        raise _win32_error()


def _sid_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    if len(parts) < 4 or parts[0].upper() != "S":
        raise ValueError("SID 格式不正确。")
    revision = int(parts[1])
    authority = int(parts[2])
    subs = [int(p) for p in parts[3:]]
    if revision < 0 or revision > 255 or authority < 0 or authority >= 1 << 48 or len(subs) > 15:
        raise ValueError("SID 格式不正确。")
    return bytes((revision, len(subs))) + authority.to_bytes(6, "big") + b"".join(
        s.to_bytes(4, "little") for s in subs
    )


def _check_token_membership(token: Any, sid: str) -> bool:
    raw_sid = _sid_bytes(sid)
    arr = (ctypes.c_ubyte * len(raw_sid)).from_buffer_copy(raw_sid)
    member = wintypes.BOOL(0)
    if not _advapi32.CheckTokenMembership(
        token, ctypes.cast(arr, ctypes.c_void_p), ctypes.byref(member)
    ):
        raise _win32_error()
    return bool(member.value)


def _query_service_status(service: Any) -> SERVICE_STATUS_PROCESS:
    status = SERVICE_STATUS_PROCESS()
    needed = wintypes.DWORD(0)
    _bool_api(
        _advapi32.QueryServiceStatusEx(
            service,
            0,
            ctypes.byref(status),
            ctypes.sizeof(SERVICE_STATUS_PROCESS),
            ctypes.byref(needed),
        )
    )
    return status


def _query_process_image(process: Any) -> str:
    buf = ctypes.create_unicode_buffer(512)
    length = wintypes.DWORD(len(buf))
    _bool_api(
        _kernel32.QueryFullProcessImageNameW(process, 0, buf, ctypes.byref(length))
    )
    return buf.value


def _get_process_creation_time(process: Any) -> _datetime.datetime:
    creation = FILETIME()
    exit_time = FILETIME()
    kernel_time = FILETIME()
    user_time = FILETIME()
    _bool_api(
        _kernel32.GetProcessTimes(
            process,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        )
    )
    ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
    base = _datetime.datetime(1601, 1, 1, tzinfo=_datetime.timezone.utc)
    return base + _datetime.timedelta(microseconds=ticks // 10)


def _close_handle(handle: Any) -> bool:
    if not handle:
        return False
    return bool(_kernel32.CloseHandle(handle))


def _close_service_handle(handle: Any) -> bool:
    if not handle:
        return False
    return bool(_advapi32.CloseServiceHandle(handle))


def _fail_fast() -> None:
    """尽量等价于 Environment.FailFast：立即终止进程。"""
    try:
        kb = ctypes.WinDLL(os.path.join(SYSTEM32, "kernelbase.dll"), use_last_error=True)
        fn = getattr(kb, "RaiseFailFastException", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            fn.restype = None
            fn(None, None, 0)
    except Exception:
        pass
    os._exit(1)


def _uuid_create_sequential() -> tuple[int, bytes]:
    guid = GUID()
    status = int(_get_rpcrt4().UuidCreateSequential(ctypes.byref(guid)))
    return status, ctypes.string_at(ctypes.addressof(guid), 16)


def _nt_set_uuid_seed(node: bytes) -> int:
    data = (ctypes.c_ubyte * 6).from_buffer_copy(node)
    return int(_get_ntdll().NtSetUuidSeed(data))


def _format_ntstatus(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08X}"


def _process_exe_name(name: str) -> str:
    stem, _ = os.path.splitext(name)
    return stem.casefold()

class Store:
    Root = ROOT

    @staticmethod
    def At(child: str) -> str:
        return os.path.join(Store.Root, child)

    @staticmethod
    def Id(value: str) -> str:
        if not isinstance(value, str):
            raise ArgumentError("操作标识无效。")
        if not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            value,
        ):
            raise ArgumentError("操作标识无效。")
        parsed = uuid.UUID(value)
        if parsed.int == 0:
            raise ArgumentError("操作标识无效。")
        return str(parsed)

    @staticmethod
    def Quote(path: str) -> str:
        if '"' in path or path.endswith("\\"):
            raise ArgumentError("路径格式不受支持。")
        return f'"{path}"'

    @staticmethod
    def _atomic_write(path: str, data: bytes) -> None:
        text = f"{path}.{uuid.uuid4().hex}.tmp"
        try:
            with open(text, "xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(text, path)
        finally:
            Store.DeleteOwnFile(text)

    @staticmethod
    def WriteJson(path: str, value: Any) -> None:
        data = (_json_text(value) + "\r\n").encode("utf-8")
        Store._atomic_write(path, data)

    @staticmethod
    def Protect(data: bytes) -> bytes:
        return win32crypt.CryptProtectData(
            data, None, SOURCE_ENTROPY, None, None, CRYPTPROTECT_LOCAL_MACHINE
        )

    @staticmethod
    def Unprotect(data: bytes) -> bytes:
        try:
            return win32crypt.CryptUnprotectData(
                data, SOURCE_ENTROPY, None, None, 0)[1]
        except Exception:
            return win32crypt.CryptUnprotectData(
                data, _LEGACY_SOURCE_ENTROPY, None, None, 0)[1]

    @staticmethod
    def SystemUser() -> bool:
        token = None
        try:
            token = win32security.OpenProcessToken(
                win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
            )
            user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
            return win32security.ConvertSidToStringSid(user) == SID_LOCAL_SYSTEM
        finally:
            if token is not None:
                # noinspection PyUnresolvedReferences
                token.Close()

    @staticmethod
    def Administrator() -> bool:
        admins = win32security.CreateWellKnownSid(
            win32security.WinBuiltinAdministratorsSid, None
        )
        # noinspection PyTypeChecker
        return bool(win32security.CheckTokenMembership(None, admins))

    @staticmethod
    def GameRunning() -> bool:
        for proc in psutil.process_iter(["name"]):
            try:
                name = proc.info.get("name")
                if name and _process_exe_name(name) in GTA_PROCESS_STEMS:
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return False

    @staticmethod
    def DeleteOwnFile(path: str) -> None:
        if os.path.exists(path):
            os.remove(path)

    @staticmethod
    def _enable_privileges() -> None:
        token = None
        try:
            token = win32security.OpenProcessToken(
                win32api.GetCurrentProcess(),
                win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY,
            )
            for name in (win32security.SE_RESTORE_NAME, win32security.SE_BACKUP_NAME):
                try:
                    # noinspection PyTypeChecker
                    luid = win32security.LookupPrivilegeValue(None, name)
                    # noinspection PyTypeChecker
                    win32security.AdjustTokenPrivileges(
                        token, False, [(luid, win32security.SE_PRIVILEGE_ENABLED)]
                    )
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            if token is not None:
                # noinspection PyUnresolvedReferences
                token.Close()

    @staticmethod
    def _owner_sid_string(path: str) -> str:
        security = win32security.GetFileSecurity(
            path, win32security.OWNER_SECURITY_INFORMATION
        )
        owner = security.GetSecurityDescriptorOwner()
        return win32security.ConvertSidToStringSid(owner)

    @staticmethod
    def _is_reparse(path: str) -> bool:
        try:
            attrs = win32api.GetFileAttributes(path)
        except Exception:
            return False
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)

    @staticmethod
    def _is_admin_or_system_owner(owner: str) -> bool:
        return owner in (SID_ADMINISTRATORS, SID_LOCAL_SYSTEM)

    @staticmethod
    def _convert_sddl(sddl: str) -> int:
        sd = ctypes.c_void_p()
        _bool_api(
            _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(sd), None
            )
        )
        return int(sd.value or 0)

    @staticmethod
    def _set_sd(path: str, sd: int) -> None:
        _bool_api(
            _advapi32.SetFileSecurityW(
                path,
                OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
                ctypes.c_void_p(sd),
            )
        )

    @staticmethod
    def _directory_with_acl(path: str, readable: bool) -> None:
        if os.path.exists(path):
            if Store._is_reparse(path):
                raise OSError("工具数据目录不能是链接或重解析目录。")
            if not os.path.isdir(path):
                raise OSError("工具数据目录路径不是目录。")
            owner = Store._owner_sid_string(path)
            if not Store._is_admin_or_system_owner(owner):
                raise OSError("工具数据目录不由管理员或系统拥有，未使用该目录。")

        sddl = "O:BA" + "D:P" + "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
        if readable:
            sddl += "(A;OICI;0x1200A9;;;AU)"

        Store._enable_privileges()
        sd = Store._convert_sddl(sddl)
        if not sd:
            raise _win32_error()
        try:
            if not os.path.exists(path):
                sa = SECURITY_ATTRIBUTES()
                sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
                sa.lpSecurityDescriptor = ctypes.c_void_p(sd)
                sa.bInheritHandle = False
                if not _kernel32.CreateDirectoryW(path, ctypes.byref(sa)):
                    create_error = ctypes.get_last_error()
                    if not (create_error == 183 and os.path.isdir(path)):
                        raise ctypes.WinError(create_error)
            Store._set_sd(path, sd)
        finally:
            _kernel32.LocalFree(ctypes.c_void_p(sd))

        if Store._is_reparse(path):
            raise OSError("数据目录检查未通过。")
        owner2 = Store._owner_sid_string(path)
        if not Store._is_admin_or_system_owner(owner2):
            raise OSError("数据目录所有者检查未通过。")

    @staticmethod
    def Prepare() -> None:
        Store._directory_with_acl(Store.Root, readable=True)
        for child in ("jobs", "state"):
            Store._directory_with_acl(Store.At(child), readable=False)
        Store._directory_with_acl(Store.At("results"), readable=True)

    @staticmethod
    def BuildCommand(args: list[str]) -> list[str]:
        if IS_FROZEN:
            return [PROGRAM_FILE] + args
        return [sys.executable, SCRIPT_PATH] + args

class FreshProbe:
    @staticmethod
    def Child(output: str) -> None:
        status, raw = _uuid_create_sequential()
        node = raw[10:16]
        data = status.to_bytes(4, "little", signed=True) + node
        try:
            protected = Store.Protect(data)
            with open(output, "wb") as stream:
                stream.write(protected)
        finally:
            data = b"\x00" * len(data)
            raw = b"\x00" * len(raw)

    @staticmethod
    def Run() -> Sample:
        if Store.SystemUser():
            text = os.path.join(Store.At("jobs"), _new_guid() + ".probe.bin")
        else:
            fd, text = tempfile.mkstemp(prefix="GTAOSessionHostLocker-", suffix=".tmp")
            os.close(fd)
        try:
            cmd = Store.BuildCommand(["--probe-encrypted", text])
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                close_fds=True,
            )
            try:
                exit_code = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                raise TimeoutError("本工具的来源读取子进程超时，未重复读取。")
            if exit_code != 0:
                raise InvalidOperationError(f"来源读取子进程未完成，退出码：{exit_code}")

            try:
                if os.path.getsize(text) > 4096:
                    raise OSError("来源读取结果格式不正确。")
                with open(text, "rb") as stream:
                    protected = stream.read()
            except FileNotFoundError:
                raise InvalidOperationError("来源读取子进程未完成，退出码：0")

            data = Store.Unprotect(protected)
            try:
                if len(data) != 10:
                    raise OSError("来源读取结果长度不正确。")
                status = int.from_bytes(data[:4], "little", signed=True)
                return Sample(status, bytes(data[4:10]))
            finally:
                data = b"\x00" * len(data)
        finally:
            Store.DeleteOwnFile(text)

class WindowsPlatform:
    def __init__(self) -> None:
        self._source_context: Optional["UuidSeedServiceContext"] = None

    @property
    def IsSystem(self) -> bool:
        return Store.SystemUser()

    @property
    def GameRunning(self) -> bool:
        return Store.GameRunning()

    @property
    def _state_file(self) -> str:
        return os.path.join(Store.At("state"), "source-backup.bin")

    def ReadFresh(self) -> Sample:
        return FreshProbe.Run()

    def MakeNode(self, target: int) -> bytes:
        return SourceHash.Find(target)

    def SetSeed(self, node: bytes) -> int:
        if node is None or len(node) != 6:
            raise ArgumentError("来源长度必须为六字节。")
        if self._source_context is None:
            self._source_context = UuidSeedServiceContext({})
        return self._source_context.SetSeed(node)

    def Load(self) -> Optional[SavedState]:
        if not os.path.exists(self._state_file):
            return None
        if os.path.getsize(self._state_file) > 8192:
            raise OSError("来源备份大小不正确，未覆盖。")
        with open(self._state_file, "rb") as stream:
            protected = stream.read()
        raw = Store.Unprotect(protected)
        try:
            try:
                obj = json.loads(raw.decode("utf-8"))
                state = SavedState.FromJsonDict(obj)
                state.Validate()
                return state
            except InvalidOperationError:
                raise
            except (ValueError, TypeError, AttributeError, KeyError, UnicodeError) as error:
                raise InvalidOperationError("来源备份格式不正确，未覆盖。") from error
        finally:
            raw = b"\x00" * len(raw)

    def Save(self, state: SavedState) -> None:
        state.Validate()
        data = _json_text(state).encode("utf-8")
        protected = Store.Protect(data)
        text = os.path.join(Store.At("state"), _new_guid() + ".tmp")
        try:
            with open(text, "xb") as stream:
                stream.write(protected)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(text, self._state_file)
        finally:
            Store.DeleteOwnFile(text)

    def Dispose(self) -> None:
        if self._source_context is not None:
            self._source_context.Dispose()
            self._source_context = None

    def __enter__(self) -> "WindowsPlatform":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.Dispose()

class UuidSeedServiceContext:
    def __init__(self, evidence: dict[str, Any]) -> None:
        self.evidence = evidence
        self._duplicate: Any = None
        self._calls = 0
        if not Store.SystemUser():
            raise InvalidOperationError("Source helper must run as SYSTEM.")

        scm = service = process = token = 0
        ok = False
        try:
            scm = _require_handle(
                _advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            )
            service = _require_handle(
                _advapi32.OpenServiceW(scm, SERVICE_NAME, SERVICE_QUERY_STATUS)
            )
            status = _query_service_status(service)
            if status.dwCurrentState != SERVICE_RUNNING or status.dwProcessId == 0:
                raise InvalidOperationError("Source-manager service is not running.")

            process = _require_handle(
                _kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, status.dwProcessId
                )
            )
            image = _query_process_image(process)
            expected = os.path.join(SYSTEM32, "svchost.exe")
            if os.path.normcase(os.path.abspath(image)) != os.path.normcase(
                os.path.abspath(expected)
            ):
                raise InvalidOperationError("Source-manager process path mismatch.")

            creation = _get_process_creation_time(process)
            status2 = _query_service_status(service)
            if (
                status2.dwCurrentState != SERVICE_RUNNING
                or status2.dwProcessId != status.dwProcessId
            ):
                raise InvalidOperationError(
                    "Source-manager process changed during binding."
                )

            self.evidence["bound_service_pid"] = int(status.dwProcessId)
            self.evidence["bound_service_process_created_UTC"] = creation.astimezone(
                _datetime.timezone.utc
            ).isoformat()

            token_handle = wintypes.HANDLE(0)
            _bool_api(
                _advapi32.OpenProcessToken(
                    process, TOKEN_QUERY | TOKEN_DUPLICATE, ctypes.byref(token_handle)
                )
            )
            token = int(token_handle.value or 0)

            duplicate_handle = wintypes.HANDLE(0)
            _bool_api(
                _advapi32.DuplicateTokenEx(
                    token,
                    TOKEN_IMPERSONATE | TOKEN_QUERY,
                    None,
                    SECURITY_IMPERSONATION,
                    TOKEN_IMPERSONATION,
                    ctypes.byref(duplicate_handle),
                )
            )
            self._duplicate = int(duplicate_handle.value or 0)

            member = _check_token_membership(self._duplicate, SERVICE_SID)
            self.evidence["required_service_sid_enabled"] = bool(member)
            if not member:
                raise InvalidOperationError(
                    "Bound token lacks the required enabled source-manager SID."
                )
            ok = True
        finally:
            if token:
                self.evidence["original_service_token_closed"] = _close_handle(token)
            if process:
                self.evidence["service_process_handle_closed"] = _close_handle(process)
            if service:
                self.evidence["service_handle_closed"] = _close_service_handle(service)
            if scm:
                self.evidence["SCM_handle_closed"] = _close_service_handle(scm)
            if not ok:
                self.Dispose()

    @property
    def SetterCalls(self) -> int:
        return self._calls

    def SetSeed(self, node: bytes) -> int:
        if not self._duplicate:
            raise InvalidOperationError("UuidSeedServiceContext")
        if node is None or len(node) != 6:
            raise ArgumentError("Source must have six bytes.")
        _bool_api(_advapi32.ImpersonateLoggedOnUser(self._duplicate))
        self.evidence["thread_impersonations"] = self._calls + 1
        try:
            self._calls += 1
            self.evidence["source_setter_calls"] = self._calls
            status = _nt_set_uuid_seed(node)
            self.evidence[f"native_status_{self._calls}"] = _format_ntstatus(status)
            return status
        finally:
            reverted = bool(_advapi32.RevertToSelf())
            self.evidence["last_thread_revert_ok"] = reverted
            if not reverted:
                _fail_fast()
            self.evidence["returned_to_SYSTEM"] = Store.SystemUser()

    def Dispose(self) -> None:
        if self._duplicate:
            self.evidence["duplicate_token_closed"] = _close_handle(self._duplicate)
            self._duplicate = None

class Workflow:
    @staticmethod
    def Run(p: IPlatform, action: str, mode: str) -> Outcome:
        if not p.IsSystem:
            raise InvalidOperationError(
                "设置来源须由本工具的一次性 SYSTEM 辅助任务执行。"
            )
        if p.GameRunning:
            raise InvalidOperationError("请先正常退出 GTA，再应用或恢复系统来源。")
        if action not in ("apply", "restore"):
            raise ArgumentError("未知操作。")
        if action == "apply" and mode not in ("prefer", "avoid"):
            raise ArgumentError("未知档位。")

        saved = p.Load()
        if saved is not None:
            saved.Validate()
        sample = p.ReadFresh()
        sample.RequireValid()

        if action == "restore":
            if saved is None or not saved.Active:
                return Outcome.Create(
                    "NO_ACTIVE_OVERRIDE", "没有需要恢复的设置。", True, sample, saved
                )
            if SourceHash.Equal(sample.Node, saved.Original):
                saved.Active = False
                p.Save(saved)
                return Outcome.Create(
                    "ALREADY_ORIGINAL", "当前已是原来源，未再次设置。", True, sample, saved
                )
            if not saved.Matches(sample.Node):
                return Outcome.Create(
                    "EXTERNALLY_CHANGED",
                    "系统来源已由其他途径更换，本工具未覆盖当前值。原备份保留。",
                    False,
                    sample,
                    saved,
                )
            native = p.SetSeed(saved.Original)
            sample2 = p.ReadFresh()
            good = (
                native >= 0
                and sample2.Status == 0
                and SourceHash.Equal(sample2.Node, saved.Original)
            )
            if good:
                saved.Active = False
                p.Save(saved)
            outcome = Outcome.Create(
                "RESTORED" if good else "RESTORE_UNCONFIRMED",
                "原设置已恢复。" if good else "恢复尚未确认；原来源备份保留，请查看记录。",
                good,
                sample2,
                saved,
            )
            outcome.NativeStatus = _format_ntstatus(native)
            return outcome

        target = 1 if mode == "prefer" else 0xFFFFFFFE
        if SourceHash.Compute(sample.Node, 0) == target:
            return Outcome.Create(
                "ALREADY_MATCHES", "当前已是所选档位。", True, sample, saved
            )

        array = p.MakeNode(target)
        if (
            array is None
            or len(array) != 6
            or SourceHash.Compute(array, 0) != target
        ):
            raise InvalidOperationError("合成来源没有通过档位校验，未修改系统。")

        new_state = SavedState(
            Active=True,
            Mode=mode,
            Original=(
                bytes(saved.Original)
                if saved is not None
                and saved.Active
                and saved.Original is not None
                else bytes(sample.Node)
            ),
            Before=bytes(sample.Node),
            Desired=bytes(array),
        )
        p.Save(new_state)
        native = p.SetSeed(array)
        sample3: Optional[Sample] = None
        try:
            sample3 = p.ReadFresh()
        except Exception:
            sample3 = None

        if (
            native >= 0
            and sample3 is not None
            and sample3.Status == 0
            and SourceHash.Equal(sample3.Node, array)
        ):
            outcome = Outcome.Create(
                "APPLIED", "档位已应用。可以正常启动游戏。", True, sample3, new_state
            )
            outcome.NativeStatus = _format_ntstatus(native)
            return outcome

        if (
            sample3 is not None
            and sample3.Status == 0
            and sample3.Node is not None
            and len(sample3.Node) == 6
            and not SourceHash.Equal(sample3.Node, sample.Node)
            and not SourceHash.Equal(sample3.Node, array)
        ):
            outcome = Outcome.Create(
                "APPLY_FAILED_RECOVERY_PENDING",
                "核对时来源已变化，未再次覆盖。原设置备份已保留。",
                False,
                sample3,
                new_state,
            )
            outcome.NativeStatus = _format_ntstatus(native)
            return outcome

        unchanged = (
            native < 0
            and sample3 is not None
            and sample3.Status == 0
            and SourceHash.Equal(sample3.Node, sample.Node)
        )
        restored = unchanged
        sample4 = sample3
        if not unchanged:
            try:
                rollback = p.SetSeed(sample.Node)
                sample4 = p.ReadFresh()
                restored = (
                    rollback >= 0
                    and sample4.Status == 0
                    and SourceHash.Equal(sample4.Node, sample.Node)
                )
            except Exception:
                sample4 = None
                restored = False

        if restored:
            if saved is not None:
                p.Save(saved)
            else:
                new_state.Active = False
                p.Save(new_state)

        outcome = Outcome.Create(
            "APPLY_FAILED_RESTORED" if restored else "APPLY_FAILED_RECOVERY_PENDING",
            (
                "档位未通过核对，已确认保持或恢复操作前来源。"
                if restored
                else "档位未通过核对，恢复尚未确认；已保留原来源备份。"
            ),
            False,
            sample4,
            new_state,
        )
        outcome.NativeStatus = _format_ntstatus(native)
        return outcome

class Jobs:
    @staticmethod
    def PublicResult(operation_id: str) -> str:
        return os.path.join(Store.At("results"), Store.Id(operation_id) + ".json")

    @staticmethod
    def _private(operation_id: str, suffix: str) -> str:
        return os.path.join(Store.At("jobs"), Store.Id(operation_id) + suffix)

    @staticmethod
    def _error(error: BaseException) -> Outcome:
        return Outcome(Status="ERROR", Message=str(error), Success=False)

    @staticmethod
    def _task_command(operation_id: str) -> tuple[str, str]:
        if IS_FROZEN:
            return os.path.abspath(PROGRAM_FILE), f"--system-job {operation_id}"
        return sys.executable, subprocess.list2cmdline(
            [os.path.abspath(SCRIPT_PATH), "--system-job", operation_id]
        )

    @staticmethod
    def _b64_utf8(value: str) -> str:
        return base64.b64encode(value.encode("utf-8")).decode("ascii")

    @staticmethod
    def _powershell_executable() -> str:
        exe = os.path.join(
            SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        if not os.path.exists(exe):
            raise InvalidOperationError(
                "找不到 Windows PowerShell，无法操作计划任务。"
            )
        return exe

    @staticmethod
    def _run_powershell(script: str) -> None:
        exe = Jobs._powershell_executable()
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        try:
            completed = subprocess.run(
                [
                    exe,
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-EncodedCommand",
                    encoded,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=CREATE_NO_WINDOW,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError("计划任务 PowerShell 操作超时。")
        if completed.returncode != 0:
            raw = completed.stderr or completed.stdout or b""
            detail = ""
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                detail = raw.decode("utf-16", errors="replace")
            elif b"\x00" in raw[:64]:
                detail = raw.decode("utf-16-le", errors="replace")
            else:
                for encoding in ("utf-8", "mbcs"):
                    try:
                        detail = raw.decode(encoding)
                        break
                    except UnicodeDecodeError:
                        continue
                if not detail:
                    detail = raw.decode("mbcs", errors="replace")
            detail = re.sub(r"<[^>]+>", " ", detail)
            detail = " ".join(detail.split())
            if len(detail) > 800:
                detail = detail[:800] + "..."
            raise InvalidOperationError(
                f"计划任务操作失败（PowerShell 退出码 {completed.returncode}）。{detail}"
            )

    @staticmethod
    def _ps_header() -> list[str]:
        return [
            "trap { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }",
            "$ErrorActionPreference = 'Stop'",
            "$ProgressPreference = 'SilentlyContinue'",
            "$WarningPreference = 'SilentlyContinue'",
        ]

    @staticmethod
    def _ps_task_name(task_name: str) -> str:
        return (
            "$taskName = [Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String('"
            + Jobs._b64_utf8(task_name)
            + "'))"
        )

    @staticmethod
    def _ps_connect() -> list[str]:
        return [
            "$svc = New-Object -ComObject Schedule.Service",
            "$svc.Connect()",
            "$folder = $svc.GetFolder('\\')",
        ]

    @staticmethod
    def _register_task(
        task_name: str, action_path: str, action_args: str
    ) -> None:
        lines = Jobs._ps_header()
        lines.append(Jobs._ps_task_name(task_name))
        lines.append(
            "$actionPath = [Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String('"
            + Jobs._b64_utf8(action_path)
            + "'))"
        )
        lines.append(
            "$actionArgs = [Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String('"
            + Jobs._b64_utf8(action_args)
            + "'))"
        )
        lines.extend(Jobs._ps_connect())
        lines.extend(
            [
                "$task = $svc.NewTask(0)",
                "$task.RegistrationInfo.Description = "
                "'GTAOSessionHostLocker: one explicit Windows UUID source operation; no game injection.'",
                "$task.Principal.UserId = 'SYSTEM'",
                "$task.Principal.LogonType = 5",
                "$task.Principal.RunLevel = 1",
                "$task.Settings.Enabled = $true",
                "$task.Settings.Hidden = $true",
                "$task.Settings.AllowDemandStart = $true",
                "$task.Settings.DisallowStartIfOnBatteries = $false",
                "$task.Settings.StopIfGoingOnBatteries = $false",
                "$task.Settings.ExecutionTimeLimit = 'PT1M'",
                "$action = $task.Actions.Create(0)",
                "$action.Path = $actionPath",
                "$action.Arguments = $actionArgs",
                "$folder.RegisterTaskDefinition("
                "$taskName, $task, 2, 'SYSTEM', $null, 5, $null) | Out-Null",
            ]
        )
        Jobs._run_powershell("\n".join(lines))

    @staticmethod
    def _run_task(task_name: str) -> None:
        lines = Jobs._ps_header()
        lines.append(Jobs._ps_task_name(task_name))
        lines.extend(Jobs._ps_connect())
        lines.extend(
            [
                "$task = $folder.GetTask($taskName)",
                "$task.Run($null) | Out-Null",
            ]
        )
        Jobs._run_powershell("\n".join(lines))

    @staticmethod
    def _delete_task(task_name: str) -> None:
        lines = Jobs._ps_header()
        lines.append(Jobs._ps_task_name(task_name))
        lines.extend(Jobs._ps_connect())
        lines.append("$folder.DeleteTask($taskName, 0)")
        Jobs._run_powershell("\n".join(lines))

    @staticmethod
    def SystemJob(raw_id: str) -> int:
        operation_id = Store.Id(raw_id)
        outcome: Optional[Outcome] = None
        mutex: Any = None
        owned = False
        try:
            if not Store.SystemUser():
                raise InvalidOperationError("辅助任务没有 SYSTEM 身份，未执行设置。")

            mutex = _kernel32.CreateMutexW(None, False, MUTEX_NAME)
            if not mutex:
                raise _win32_error()

            wait = _kernel32.WaitForSingleObject(mutex, 0)
            if wait in (WAIT_OBJECT_0, WAIT_ABANDONED):
                owned = True
            elif wait == WAIT_TIMEOUT:
                raise InvalidOperationError(
                    "本工具已有来源操作进行中，请先查看上一操作的结果。"
                )
            else:
                raise _win32_error()

            request_path = Jobs._private(operation_id, ".request.json")
            with open(request_path, "r", encoding="utf-8") as stream:
                request = Request.FromJsonDict(json.load(stream))
            with WindowsPlatform() as platform:
                outcome = Workflow.Run(platform, request.Action or "", request.Mode or "")
        except Exception as error:
            outcome = Jobs._error(error)
        finally:
            if owned and mutex:
                try:
                    _kernel32.ReleaseMutex(mutex)
                except Exception:
                    pass
            if mutex:
                _close_handle(mutex)

        if outcome is None:
            outcome = Outcome(Status="ERROR", Message="操作未完成。", Success=False)
        Store.WriteJson(Jobs._private(operation_id, ".result.json"), outcome)
        return 0 if outcome.Success else 1

    @staticmethod
    def Admin(action: str, mode: str, raw_id: str) -> int:
        operation_id = Store.Id(raw_id)
        task_name = "GTAOSessionHostLocker-" + operation_id
        private_result = Jobs._private(operation_id, ".result.json")
        private_request = Jobs._private(operation_id, ".request.json")

        outcome: Optional[Outcome] = None
        flag = False
        flag2 = True
        result_consumed = False

        try:
            if not Store.Administrator():
                raise InvalidOperationError("未取得管理员授权。")
            if Store.GameRunning():
                raise InvalidOperationError("请先正常退出 GTA，再应用或恢复来源。")
            if action not in ("apply", "restore"):
                raise ArgumentError("未知操作。")
            if action == "apply" and mode not in ("prefer", "avoid"):
                raise ArgumentError("未知档位。")

            Store.Prepare()

            Store.WriteJson(
                private_request, Request(Action=action, Mode=mode)
            )

            action_path, action_args = Jobs._task_command(operation_id)
            Jobs._register_task(task_name, action_path, action_args)
            flag = True
            Jobs._run_task(task_name)

            started = time.perf_counter()
            while (
                not os.path.exists(private_result)
                and time.perf_counter() - started < TASK_RESULT_TIMEOUT_SECONDS
            ):
                time.sleep(0.15)
            if not os.path.exists(private_result):
                raise TimeoutError(
                    "系统任务未及时回报。状态待核对，未标记应用成功；请勿连续应用。来源备份保留。"
                )
            with open(private_result, "r", encoding="utf-8") as stream:
                outcome = Outcome.FromJsonDict(json.load(stream))
            result_consumed = True
        except Exception as error:
            outcome = Jobs._error(error)
        finally:
            if flag:
                if not result_consumed:
                    flag2 = False
                else:
                    try:
                        Jobs._delete_task(task_name)
                    except Exception:
                        flag2 = False

        if outcome is None:
            outcome = Outcome(Status="ERROR", Message="操作未完成。", Success=False)
        outcome.TaskRemoved = flag2
        outcome.TaskName = None if flag2 else task_name
        if not flag2:
            outcome.Message = (
                (outcome.Message or "")
                + " 一次性任务尚未确认清理，任务名："
                + task_name
            )

        if os.path.isdir(Store.At("results")):
            Store.WriteJson(Jobs.PublicResult(operation_id), outcome)

        if result_consumed:
            Store.DeleteOwnFile(private_request)
            Store.DeleteOwnFile(private_result)

        return 0 if outcome.Success else 1

    @staticmethod
    def Launch(action: str, mode: str) -> Outcome:
        if Store.GameRunning():
            raise InvalidOperationError(
                "请先正常退出 GTA；本工具不会在游戏运行期间应用或恢复来源。"
            )
        if not Store.Administrator():
            raise InvalidOperationError("未取得管理员授权。")
        operation_id = _new_guid()
        exit_code = Jobs.Admin(action, mode, operation_id)
        result_path = Jobs.PublicResult(operation_id)
        if not os.path.exists(result_path):
            raise InvalidOperationError(
                f"辅助任务未产生完成记录（退出码 {exit_code}），未确认来源操作成功。"
            )
        with open(result_path, "r", encoding="utf-8") as stream:
            return Outcome.FromJsonDict(json.load(stream))


def _run_session_host_helper(args):
    helper_modes = ("--probe-encrypted", "--system-job", "--admin")
    if not args or args[0] not in helper_modes:
        return None
    try:
        if len(args) == 2 and args[0] == "--probe-encrypted":
            FreshProbe.Child(args[1])
            return 0
        if len(args) == 2 and args[0] == "--system-job":
            return Jobs.SystemJob(args[1])
        if len(args) == 4 and args[0] == "--admin":
            return Jobs.Admin(args[1], args[2], args[3])
    except Exception as error:
        print(f"[脚本主机] 辅助模式失败: {error}")
        return 1
    return 1

def main():
    helper_code = _run_session_host_helper(sys.argv[1:])
    if helper_code is not None:
        sys.exit(helper_code)
    import ctypes
    clean_temp_dir()
    ensure_persistent_cache()
    set_dll_search_path()
    app = QApplication(sys.argv)
    QApplication.setQuitOnLastWindowClosed(False)
    if sys.platform == "win32":
        import ctypes
        shell32: Any = ctypes.windll.shell32
        try:
            if not shell32.IsUserAnAdmin():
                QMessageBox.critical(None, "错误",
                                     "本程序需要管理员权限才能正常工作！\n\n"
                                     "请右键点击程序，选择\"以管理员身份运行\"。")
                sys.exit(1)
        except:
            pass
    init_custom_font()
    theme = get_system_theme()
    apply_theme(app, theme)
    icon_path = get_icon_path()
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))
    else:
        if hasattr(sys, '_MEIPASS'):
            fallback = os.path.join(sys._MEIPASS, "ico.ico")
            if os.path.exists(fallback):
                app.setWindowIcon(QIcon(fallback))
    if sys.platform == "win32":
        try:
            shell32 = ctypes.windll.shell32
            shell32.SetCurrentProcessExplicitAppUserModelID("GTA5_RDR2_Network_Monitor")
        except:
            pass
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
