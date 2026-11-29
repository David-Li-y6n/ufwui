#!/usr/bin/env python3
"""ufwui - 域名解析联动 ufw 防火墙管理器。

一个文件，两种用法：
    ufwui                 启动 Textual 终端界面（管理域名规则 + 增删改查 ufw 规则）
    ufwui.py --watcher    后台守护进程：每 60 秒用 1.1.1.1 解析域名，IP 变了就换 ufw 规则

用法示例：
    speedtest.nexv.me  端口 443  TCP  -> 解析出 1.2.3.4 后执行
    ufw allow from 1.2.3.4 to any port 443 proto tcp comment 'ufwui:speedtest.nexv.me:443:tcp'
    IP 变了：先加新 IP 的规则，确认生效后再删旧 IP 的规则；解析失败时保留旧规则。

数据文件：/etc/ufwui/state.json（域名配置 + 每个域名的当前 IP/上次检查时间）
日志文件：/var/log/ufwui/watcher.log（watcher 写，TUI 里也能看到）
systemd 服务：ufwui-watcher.service（开机自启，见 install.sh）

设计要点：
- 协议只支持 TCP 或 UDP（二选一，不支持 TCP+UDP 合并）。
- 一个域名可能返回多个 A 记录，全部放行；变化时按集合差分，只加新增、只删消失的。
- 只处理 IPv4（A 记录），v1 不做 AAAA。
- 颜色只用 textual 的 ansi_* 调色板（终端自带 16 色），256 色老终端和真彩终端渲染一致。
"""
import argparse
import contextlib
import copy
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

VERSION = "1.0.0"

# 路径（测试时可用环境变量覆盖）
STATE_PATH = os.environ.get("UFWUI_STATE", "/etc/ufwui/state.json")
LOG_PATH = os.environ.get("UFWUI_LOG", "/var/log/ufwui/watcher.log")
DNS_SERVER = "1.1.1.1"
DEFAULT_INTERVAL_SEC = 60

DEFAULT_STATE = {"version": 1, "interval_sec": DEFAULT_INTERVAL_SEC,
                 "domains": [], "runtime": {}}


def now_iso():
    """本地时间的 ISO 字符串，精确到秒。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log_msg(msg, also_stdout=False):
    """写一行日志到日志文件（带时间戳）。watcher 模式同时打到 stdout（进 journal）。"""
    line = "%s %s" % (now_iso(), msg)
    try:
        d = os.path.dirname(LOG_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if also_stdout:
        print(line, flush=True)


# ---------------------------------------------------------------------------
# 状态文件（TUI 和 watcher 共用；用文件锁 + 原子替换，互不覆盖）
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def state_locked():
    """排他锁：读-改-写状态文件时持有，TUI 和 watcher 各自只改自己负责的段。"""
    os.makedirs(os.path.dirname(STATE_PATH) or ".", exist_ok=True)
    fd = os.open(STATE_PATH + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load_state():
    """读状态文件；不存在或损坏时返回默认空状态。"""
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        return copy.deepcopy(DEFAULT_STATE)
    if not isinstance(st, dict):
        return copy.deepcopy(DEFAULT_STATE)
    st.setdefault("version", 1)
    st.setdefault("interval_sec", DEFAULT_INTERVAL_SEC)
    st.setdefault("domains", [])
    st.setdefault("runtime", {})
    return st


def save_state(st):
    """原子写状态文件（写临时文件再 rename，不会读到一半的内容）。"""
    os.makedirs(os.path.dirname(STATE_PATH) or ".", exist_ok=True)
    tmp = "%s.tmp.%d" % (STATE_PATH, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, STATE_PATH)


def update_state(fn):
    """在锁内读-改-写状态文件。fn 接收 state dict，原地修改。"""
    with state_locked():
        st = load_state()
        fn(st)
        save_state(st)
        return st


def entry_key(entry):
    """域名条目的唯一键：域名|端口|协议。"""
    return "%s|%s|%s" % (entry["domain"], entry["port"], entry["proto"])


def comment_for(entry):
    """托管 ufw 规则的注释标记，方便在 ufw 里认出来。"""
    return "ufwui:%s:%s:%s" % (entry["domain"], entry["port"], entry["proto"])


# ---------------------------------------------------------------------------
# ufw 命令封装
# ---------------------------------------------------------------------------
def run_ufw(args, timeout=15):
    """跑一条 ufw 命令，返回 (returncode, stdout, stderr)。"""
    try:
        p = subprocess.run(["ufw"] + args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, "", "%s: %s" % (type(e).__name__, e)


def ufw_status():
    """返回 (是否启用, 规则列表)。规则列表每项：{num, to, action, from}。

    解析 `ufw status numbered` 的输出，例如：
        [ 1] 22222/tcp   ALLOW IN   Anywhere
        [ 2] 443/tcp     ALLOW IN   110.184.197.0/24
    未启用时返回 (False, [])。
    """
    rc, out, err = run_ufw(["status", "numbered"])
    if rc != 0:
        return False, []
    if "Status: inactive" in out:
        return False, []
    rules = []
    for line in out.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(.+)$", line)
        if not m:
            continue
        parts = re.split(r"\s{2,}", m.group(2).strip())
        if len(parts) < 3:
            continue
        rules.append({"num": int(m.group(1)), "to": parts[0],
                      "action": parts[1], "from": parts[2]})
    return True, rules


def ufw_enabled():
    """ufw 是否已启用（规则是否生效）。"""
    rc, out, err = run_ufw(["status"])
    if rc != 0:
        return False
    return "Status: active" in out


def add_ufw_rule(ip, port, proto, comment=""):
    """加一条放行规则：ufw allow from <ip> to any port <port> proto <proto>。

    返回 (成功与否, 错误信息)。"""
    args = ["allow", "from", ip, "to", "any", "port", str(port), "proto", proto]
    if comment:
        args += ["comment", comment]
    rc, out, err = run_ufw(args)
    if rc == 0:
        return True, ""
    return False, (err.strip() or out.strip())


def add_custom_ufw_rule(action, frm, port, proto, comment=""):
    """加一条手动规则（TUI 增删改查用）。action 是 allow/deny；
    port 为空表示全部端口；proto 为空或 any 表示不指定协议。"""
    args = [action]
    if frm and frm.lower() != "anywhere":
        args += ["from", frm]
    if port:
        args += ["to", "any", "port", str(port)]
    if proto and proto.lower() != "any":
        args += ["proto", proto.lower()]
    if comment:
        args += ["comment", comment]
    rc, out, err = run_ufw(args)
    if rc == 0:
        return True, ""
    return False, (err.strip() or out.strip())


def delete_rule_by_number(num):
    """按编号删一条 ufw 规则（--force 跳过交互确认）。"""
    rc, out, err = run_ufw(["--force", "delete", str(num)])
    if rc == 0:
        return True, ""
    return False, (err.strip() or out.strip())


def delete_rule_by_ip_port(ip, port, proto):
    """删掉 from=<ip> 且目标为 <port>/<proto> 的放行规则。

    编号删一条就变一次，所以每次都重新读编号表再找；找不到视为已删成功。
    最多重试 3 次。返回 (成功与否, 说明)。"""
    for _ in range(3):
        _active, rules = ufw_status()
        target = None
        for r in rules:
            if (r["from"] == ip and r["to"] == "%s/%s" % (port, proto)
                    and r["action"].upper().startswith("ALLOW")):
                target = r["num"]
                break
        if target is None:
            return True, "规则已不在（可能已被删）"
        ok, err = delete_rule_by_number(target)
        if ok:
            return True, "已删 [%d] %s -> %s/%s" % (target, ip, port, proto)
    return False, "删除 [%d] 失败：%s" % (target, err)


# ---------------------------------------------------------------------------
# DNS 解析（nslookup 走 1.1.1.1，只取 IPv4）
# ---------------------------------------------------------------------------
def resolve_domain(domain, dns_server=DNS_SERVER, timeout=10):
    """用 nslookup <域名> 1.1.1.1 解析，返回去重排序后的 IPv4 列表。

    失败（超时、NXDOMAIN、无答案）返回 []。只取 A 记录，不处理 AAAA。"""
    try:
        p = subprocess.run(["nslookup", domain, dns_server],
                           capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return []
    ips = []
    in_answer = False
    for line in p.stdout.splitlines():
        s = line.strip()
        if s.startswith(("Non-authoritative answer:", "Authoritative answers")) or \
                s.startswith("Name:"):
            in_answer = True
        if in_answer:
            m = re.match(r"Address:\s+(\d+\.\d+\.\d+\.\d+)\s*$", s)
            if m:
                ips.append(m.group(1))
    if not ips:
        # 有些 nslookup 版本不输出 answer 段头；退化为全量匹配，
        # 服务端那行是 "Address: 1.1.1.1#53"（带 #53），下面的正则本来就排除了它。
        for line in p.stdout.splitlines():
            m = re.match(r"Address:\s+(\d+\.\d+\.\d+\.\d+)\s*$", line.strip())
            if m:
                ips.append(m.group(1))
    return sorted(set(ips))


# ---------------------------------------------------------------------------
# 同步：解析一个域名条目，按需增删 ufw 规则
# ---------------------------------------------------------------------------
def sync_domain(entry, st, logger=log_msg):
    """解析一个域名条目并对齐 ufw 规则。

    规则：IP 没变 -> 只更新 last_check；变了 -> 先加新 IP 的规则（全部成功才继续），
    再删旧 IP 的规则；解析失败 -> 保留旧规则，只记错。
    返回 (是否变化, 状态, 当前 IP 列表)。状态：ok / dns_error / error。"""
    key = entry_key(entry)
    rt = st["runtime"].get(key, {})
    old_ips = list(rt.get("ips", []))
    now = now_iso()
    new_ips = resolve_domain(entry["domain"])
    if not new_ips:
        rt.update({"last_check": now, "status": "dns_error"})
        st["runtime"][key] = rt
        logger("%s: 解析失败（nslookup 无结果），保留旧 IP %s" % (entry["domain"], old_ips))
        return False, "dns_error", old_ips
    if set(new_ips) == set(old_ips):
        rt.update({"last_check": now, "status": "ok", "ips": old_ips})
        st["runtime"][key] = rt
        return False, "ok", old_ips
    to_add = [ip for ip in new_ips if ip not in old_ips]
    to_del = [ip for ip in old_ips if ip not in new_ips]
    for ip in to_add:
        ok, err = add_ufw_rule(ip, entry["port"], entry["proto"], comment_for(entry))
        if not ok:
            rt.update({"last_check": now, "status": "error"})
            st["runtime"][key] = rt
            logger("%s: 加规则 %s:%s/%s 失败：%s；旧规则保留" %
                   (entry["domain"], ip, entry["port"], entry["proto"], err))
            return False, "error", old_ips
    for ip in to_del:
        ok, msg = delete_rule_by_ip_port(ip, entry["port"], entry["proto"])
        if not ok:
            logger("%s: 删旧规则 %s:%s/%s 失败：%s" %
                   (entry["domain"], ip, entry["port"], entry["proto"], msg))
    rt.update({"ips": new_ips, "last_check": now, "last_change": now, "status": "ok"})
    st["runtime"][key] = rt
    logger("%s: IP %s -> %s，规则已更新" % (entry["domain"], old_ips, new_ips))
    return True, "ok", new_ips


def remove_managed_rules(entry, st, logger=log_msg):
    """删掉一个域名条目的全部托管规则（删条目时用），并清掉 runtime 记录。"""
    key = entry_key(entry)
    rt = st["runtime"].get(key, {})
    for ip in list(rt.get("ips", [])):
        ok, msg = delete_rule_by_ip_port(ip, entry["port"], entry["proto"])
        logger("%s: %s" % (entry["domain"], msg))
    st["runtime"].pop(key, None)


# ---------------------------------------------------------------------------
# watcher 守护进程：每 interval_sec 一轮，解析全部启用的域名条目
# ---------------------------------------------------------------------------
def watcher_main():
    log_msg("ufwui-watcher 启动（版本 %s），每轮间隔按 state.json 的 interval_sec" % VERSION,
            also_stdout=True)
    while True:
        t0 = time.time()
        interval = DEFAULT_INTERVAL_SEC
        try:
            with state_locked():
                st = load_state()
                interval = int(st.get("interval_sec", DEFAULT_INTERVAL_SEC))
                active, _rules = ufw_status()
                if not active:
                    log_msg("ufw 未启用（Status: inactive），本轮跳过，规则不生效", also_stdout=True)
                else:
                    for entry in [e for e in st.get("domains", []) if e.get("enabled", True)]:
                        try:
                            sync_domain(entry, st,
                                        logger=lambda m: log_msg(m, also_stdout=True))
                        except Exception as e:
                            log_msg("%s: 同步异常 %r" % (entry.get("domain"), e), also_stdout=True)
                save_state(st)
        except Exception as e:
            log_msg("本轮异常 %r" % (e,), also_stdout=True)
        time.sleep(max(5, interval - (time.time() - t0)))


# ---------------------------------------------------------------------------
# Textual TUI（需要 textual；watcher 模式不加载它）
# 颜色只用 ansi_* 调色板：直接取终端自带 16 色，16 色/256 色/真彩终端渲染一致，
# 老终端不糊。不要在这里用十六进制 RGB 颜色。
# ---------------------------------------------------------------------------
try:
    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, Vertical
    from textual.screen import ModalScreen
    from textual.widgets import (Button, DataTable, Footer, Header, Input, Label,
                                 RichLog, Select, Static)
    TEXTUAL_OK = True
except ImportError:
    TEXTUAL_OK = False

if TEXTUAL_OK:
    class ConfirmScreen(ModalScreen):
        """通用确认框。返回 True（确定）或 False（取消）。"""

        def __init__(self, message, warning=""):
            super().__init__()
            self.message = message
            self.warning = warning

        def compose(self) -> ComposeResult:
            with Vertical(classes="dialog"):
                yield Label(self.message)
                if self.warning:
                    yield Label(self.warning, classes="warn")
                with Horizontal(classes="btn-row"):
                    yield Button("确定", variant="error", id="ok")
                    yield Button("取消", id="cancel")

        def on_button_pressed(self, event):
            self.dismiss(event.button.id == "ok")

    class DomainFormScreen(ModalScreen):
        """域名条目表单：域名、端口、协议（TCP/UDP 二选一）。返回 dict 或 None。"""

        def __init__(self, title, domain="", port="", proto="tcp"):
            super().__init__()
            self.title = title
            self.domain = domain
            self.port = str(port) if port else ""
            self.proto = proto

        def compose(self) -> ComposeResult:
            with Vertical(classes="dialog"):
                yield Label(self.title, classes="dlg-title")
                yield Label("域名（可直接粘贴 Ctrl+V）")
                yield Input(value=self.domain, placeholder="例如 speedtest.nexv.me", id="domain")
                yield Label("端口")
                yield Input(value=self.port, placeholder="例如 443", id="port")
                yield Label("协议（必选其一）")
                yield Select([("TCP", "tcp"), ("UDP", "udp")], value=self.proto, id="proto")
                yield Label("", id="form-error")
                with Horizontal(classes="btn-row"):
                    yield Button("确定", variant="primary", id="ok")
                    yield Button("取消", id="cancel")

        def on_button_pressed(self, event):
            if event.button.id == "cancel":
                self.dismiss(None)
                return
            domain = self.query_one("#domain", Input).value.strip()
            port_s = self.query_one("#port", Input).value.strip()
            proto = self.query_one("#proto", Select).value
            err = self.query_one("#form-error", Label)
            if not re.match(r"^[A-Za-z0-9.-]+$", domain) or "." not in domain:
                err.update("域名格式不对：只允许字母、数字、点、横线")
                return
            if not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
                err.update("端口必须是 1-65535 的数字")
                return
            self.dismiss({"domain": domain, "port": int(port_s), "proto": proto})

    class RuleFormScreen(ModalScreen):
        """手动 ufw 规则表单：动作、来源、端口、协议、备注。返回 dict 或 None。"""

        def __init__(self, title, action="allow", frm="", port="", proto="any", comment=""):
            super().__init__()
            self.title = title
            self.action = action
            self.frm = frm
            self.port = str(port) if port else ""
            self.proto = proto
            self.comment = comment

        def compose(self) -> ComposeResult:
            with Vertical(classes="dialog"):
                yield Label(self.title, classes="dlg-title")
                yield Label("动作")
                yield Select([("放行 allow", "allow"), ("拒绝 deny", "deny")],
                             value=self.action, id="action")
                yield Label("来源 IP 或网段（空 = Anywhere）")
                yield Input(value=self.frm, placeholder="例如 1.2.3.4 或 1.2.3.0/24", id="frm")
                yield Label("目标端口（空 = 全部端口）")
                yield Input(value=self.port, placeholder="例如 443", id="port")
                yield Label("协议")
                yield Select([("TCP", "tcp"), ("UDP", "udp"), ("全部", "any")],
                             value=self.proto, id="proto")
                yield Label("备注（可选）")
                yield Input(value=self.comment, placeholder="例如 临时放行", id="comment")
                yield Label("", id="form-error")
                with Horizontal(classes="btn-row"):
                    yield Button("确定", variant="primary", id="ok")
                    yield Button("取消", id="cancel")

        def on_button_pressed(self, event):
            if event.button.id == "cancel":
                self.dismiss(None)
                return
            port_s = self.query_one("#port", Input).value.strip()
            err = self.query_one("#form-error", Label)
            if port_s and (not port_s.isdigit() or not 1 <= int(port_s) <= 65535):
                err.update("端口必须是 1-65535 的数字，或留空")
                return
            self.dismiss({
                "action": self.query_one("#action", Select).value,
                "from": self.query_one("#frm", Input).value.strip(),
                "port": int(port_s) if port_s else "",
                "proto": self.query_one("#proto", Select).value,
                "comment": self.query_one("#comment", Input).value.strip(),
            })

    class UfwuiApp(App):
        # 状态文字（带颜色圆点）
        STATUS_TEXT = {
            "ok": ("● 正常", "ansi_bright_green"),
            "dns_error": ("● 解析失败", "ansi_bright_yellow"),
            "error": ("● 规则失败", "ansi_bright_red"),
            "": ("○ 未检查", "ansi_bright_black"),
        }

        TITLE = "ufwui — 域名防火墙管理器"

        CSS = """
        Screen { background: ansi_black; color: ansi_white; }
        Header { background: ansi_cyan; color: ansi_black; text-style: bold; }
        Footer { background: ansi_bright_black; color: ansi_white; }
        #statusbar { background: ansi_bright_black; color: ansi_bright_white; height: 1; padding: 0 1; }
        .section-title { color: ansi_bright_cyan; text-style: bold; height: 1; padding: 0 1; }
        #domain-table { height: 32%; border: round ansi_cyan; }
        #ufw-table { height: 30%; border: round ansi_cyan; }
        #log { height: 1fr; border: round ansi_bright_black; }
        DataTable > .datatable--header { text-style: bold; background: ansi_blue; color: ansi_white; }
        DataTable > .datatable--cursor { background: ansi_cyan; color: ansi_black; }
        .dialog { width: 64; border: round ansi_cyan; background: ansi_black; padding: 1 2; }
        .dlg-title { color: ansi_bright_cyan; text-style: bold; }
        .warn { color: ansi_bright_yellow; }
        #form-error { color: ansi_bright_red; height: 1; }
        .btn-row { height: auto; margin-top: 1; }
        .btn-row Button { margin-right: 1; }
        Input { border: round ansi_bright_black; }
        Input:focus { border: round ansi_bright_cyan; }
        Select { border: round ansi_bright_black; }
        Select:focus { border: round ansi_bright_cyan; }
        """

        BINDINGS = [
            ("a", "add_entry", "添加"),
            ("e", "edit_entry", "编辑"),
            ("d", "delete_entry", "删除"),
            ("r", "resolve_now", "立即解析"),
            ("R", "restart_watcher", "重启服务"),
            ("c", "copy_cell", "复制"),
            ("tab", "focus_next", "切换表"),
            ("q", "quit", "退出"),
        ]

        def __init__(self):
            super().__init__()
            self.state = load_state()
            self.ufw_active = False
            self.ufw_rules = []
            self.watcher_active = None
            self._log_tail = ""
            self._is_root = (os.geteuid() == 0)

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            yield Static("", id="statusbar")
            yield Label("域名规则  (Tab 切换表，a 添加 / e 编辑 / d 删除)", classes="section-title")
            yield DataTable(id="domain-table", zebra_stripes=True, cursor_type="row")
            yield Label("UFW 规则  (a 添加 / e 编辑 / d 删除)", classes="section-title")
            yield DataTable(id="ufw-table", zebra_stripes=True, cursor_type="row")
            yield Label("日志", classes="section-title")
            yield RichLog(id="log", highlight=True, wrap=True, max_lines=300)
            yield Footer()

        def on_mount(self):
            self.domain_table = self.query_one("#domain-table", DataTable)
            self.ufw_table = self.query_one("#ufw-table", DataTable)
            self.log_view = self.query_one("#log", RichLog)
            self.statusbar = self.query_one("#statusbar", Static)
            self.domain_table.add_column("域名")
            self.domain_table.add_column("端口")
            self.domain_table.add_column("协议")
            self.domain_table.add_column("当前 IP")
            self.domain_table.add_column("状态")
            self.domain_table.add_column("上次检查")
            self.ufw_table.add_column("#")
            self.ufw_table.add_column("目标")
            self.ufw_table.add_column("动作")
            self.ufw_table.add_column("来源")
            self.ufw_table.add_column("托管")
            self._write_log("ufwui %s 已启动（%s）" % (VERSION, "root" if self._is_root else "非 root：ufw 操作会失败，请用 sudo ufwui"))
            self._refresh_tick()
            self.set_interval(1, self._tick)
            self.set_interval(5, self._refresh_tick)
            self.set_focus(self.domain_table)

        # -- 日志 ---------------------------------------------------------------
        def _write_log(self, msg):
            log_msg(msg)
            try:
                self.log_view.write("[%s] %s" % (now_iso()[11:19], msg))
            except Exception:
                pass

        def _read_log_tail(self, n=60):
            try:
                with open(LOG_PATH, encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
                return "\n".join(lines[-n:])
            except OSError:
                return ""

        # -- 刷新（后台线程跑阻塞调用，主线程只更新界面）-------------------------
        def _refresh_tick(self):
            self.run_worker(self._refresh_thread, exclusive=True, thread=True, group="refresh")

        def _refresh_thread(self):
            st = load_state()
            active, rules = ufw_status()
            watcher = self._watcher_status()
            tail = self._read_log_tail(60)
            self.call_from_thread(self._apply_refresh, st, active, rules, watcher, tail)

        def _watcher_status(self):
            try:
                p = subprocess.run(["systemctl", "is-active", "ufwui-watcher"],
                                   capture_output=True, text=True, timeout=5)
                return p.stdout.strip() == "active"
            except (OSError, subprocess.TimeoutExpired):
                return None

        def _apply_refresh(self, st, active, rules, watcher, tail):
            self.state = st
            self.ufw_active = active
            self.ufw_rules = rules
            self.watcher_active = watcher
            self._render_domain_table()
            self._render_ufw_table()
            if tail != self._log_tail:
                self._log_tail = tail
                self.log_view.clear()
                for line in tail.splitlines():
                    self.log_view.write(line)
            self._render_statusbar()

        def _render_statusbar(self):
            ufw_s = "ufw: 已启用" if self.ufw_active else "ufw: 未启用！"
            if self.watcher_active is True:
                w_s = "watcher: 运行中"
            elif self.watcher_active is False:
                w_s = "watcher: 未运行"
            else:
                w_s = "watcher: 未知"
            root_s = "" if self._is_root else " [非 root]"
            self.statusbar.update("%s   %s   %s%s" % (ufw_s, w_s, self._next_check_text(), root_s))

        def _next_check_text(self):
            interval = int(self.state.get("interval_sec", DEFAULT_INTERVAL_SEC))
            soonest = None
            for entry in self.state.get("domains", []):
                if not entry.get("enabled", True):
                    continue
                rt = self.state.get("runtime", {}).get(entry_key(entry), {})
                lc = rt.get("last_check")
                if not lc:
                    return "下次检查：马上"
                try:
                    nxt = datetime.fromisoformat(lc).timestamp() + interval
                except ValueError:
                    continue
                soonest = nxt if soonest is None else min(soonest, nxt)
            if soonest is None:
                return "下次检查：—"
            left = int(soonest - time.time())
            return "下次检查：%ds 后" % max(0, left)

        def _tick(self):
            self._render_statusbar()

        def _render_domain_table(self):
            table = self.domain_table
            table.clear()
            for entry in self.state.get("domains", []):
                rt = self.state.get("runtime", {}).get(entry_key(entry), {})
                ips = rt.get("ips", [])
                status = rt.get("status", "")
                text, style = self.STATUS_TEXT.get(status, self.STATUS_TEXT[""])
                from rich.text import Text
                table.add_row(
                    entry["domain"],
                    str(entry["port"]),
                    entry["proto"].upper(),
                    ", ".join(ips) if ips else "—",
                    Text(text, style=style),
                    (rt.get("last_check") or "—")[5:19] if rt.get("last_check") else "—",
                )

        def _render_ufw_table(self):
            managed = set()
            for entry in self.state.get("domains", []):
                rt = self.state.get("runtime", {}).get(entry_key(entry), {})
                for ip in rt.get("ips", []):
                    managed.add((ip, "%s/%s" % (entry["port"], entry["proto"])))
            table = self.ufw_table
            table.clear()
            for r in self.ufw_rules:
                tag = "ufwui" if (r["from"], r["to"]) in managed else ""
                table.add_row(str(r["num"]), r["to"], r["action"], r["from"], tag)

        def _after_change(self, msg):
            self._write_log(msg)
            self.notify(msg)
            self._refresh_tick()

        # -- 当前选中行 -----------------------------------------------------------
        def _focused_table(self):
            if isinstance(self.focused, DataTable):
                return self.focused
            return self.domain_table

        def _selected_domain(self):
            t = self.domain_table
            if t.row_count == 0 or t.cursor_row < 0 or t.cursor_row >= len(self.state.get("domains", [])):
                return None
            return self.state["domains"][t.cursor_row]

        def _selected_rule(self):
            t = self.ufw_table
            if t.row_count == 0 or t.cursor_row < 0 or t.cursor_row >= len(self.ufw_rules):
                return None
            return self.ufw_rules[t.cursor_row]

        # -- 动作：域名条目 -------------------------------------------------------
        def action_add_entry(self):
            if self._focused_table() is self.ufw_table:
                self._add_rule_dialog()
                return
            self.push_screen(DomainFormScreen("添加域名规则"), self._on_add_domain)

        def _on_add_domain(self, result):
            if not result:
                return
            if any(entry_key(e) == entry_key(result) for e in self.state.get("domains", [])):
                self.notify("已存在相同域名+端口+协议", severity="warning")
                return
            self.run_worker(lambda: self._add_domain_thread(result), exclusive=True, thread=True, group="sync")

        def _add_domain_thread(self, entry):
            with state_locked():
                st = load_state()
                if any(entry_key(e) == entry_key(entry) for e in st["domains"]):
                    self.call_from_thread(self.notify, "已存在相同域名+端口+协议", severity="warning")
                    return
                st["domains"].append(entry)
                save_state(st)
            msgs = []
            with state_locked():
                st = load_state()
                sync_domain(entry, st, logger=msgs.append)
                save_state(st)
            for m in msgs:
                log_msg(m)
            self.call_from_thread(self._after_change, "已添加 %s:%s/%s" % (entry["domain"], entry["port"], entry["proto"]))

        def action_edit_entry(self):
            if self._focused_table() is self.ufw_table:
                self._edit_rule_dialog()
                return
            entry = self._selected_domain()
            if entry is None:
                self.notify("先选一条域名规则", severity="warning")
                return
            self.push_screen(DomainFormScreen(
                "编辑域名规则", domain=entry["domain"], port=entry["port"], proto=entry["proto"]),
                lambda result: self._on_edit_domain(result, entry))

        def _on_edit_domain(self, result, entry):
            if not result:
                return
            if entry_key(result) != entry_key(entry) and \
                    any(entry_key(e) == entry_key(result) for e in self.state.get("domains", [])):
                self.notify("已存在相同域名+端口+协议", severity="warning")
                return
            self.run_worker(lambda: self._edit_domain_thread(entry, result), exclusive=True, thread=True, group="sync")

        def _edit_domain_thread(self, old, new):
            with state_locked():
                st = load_state()
                remove_managed_rules(old, st, logger=log_msg)
                st["domains"] = [e for e in st["domains"] if entry_key(e) != entry_key(old)]
                if not any(entry_key(e) == entry_key(new) for e in st["domains"]):
                    st["domains"].append(new)
                save_state(st)
            with state_locked():
                st = load_state()
                sync_domain(new, st, logger=log_msg)
                save_state(st)
            self.call_from_thread(self._after_change, "已修改 %s -> %s:%s/%s" % (
                old["domain"], new["domain"], new["port"], new["proto"]))

        def action_delete_entry(self):
            if self._focused_table() is self.ufw_table:
                self._delete_rule_dialog()
                return
            entry = self._selected_domain()
            if entry is None:
                self.notify("先选一条域名规则", severity="warning")
                return
            self.push_screen(ConfirmScreen(
                "删除域名规则 %s:%s/%s？托管的 ufw 规则会一并删除。" %
                (entry["domain"], entry["port"], entry["proto"])),
                lambda ok: self._on_delete_domain(ok, entry))

        def _on_delete_domain(self, ok, entry):
            if not ok:
                return
            self.run_worker(lambda: self._delete_domain_thread(entry), exclusive=True, thread=True, group="sync")

        def _delete_domain_thread(self, entry):
            with state_locked():
                st = load_state()
                remove_managed_rules(entry, st, logger=log_msg)
                st["domains"] = [e for e in st["domains"] if entry_key(e) != entry_key(entry)]
                save_state(st)
            self.call_from_thread(self._after_change, "已删除 %s:%s/%s" % (entry["domain"], entry["port"], entry["proto"]))

        # -- 动作：立即解析 / 重启服务 / 复制 ------------------------------------
        def action_resolve_now(self):
            self._write_log("手动触发：立即解析全部域名")
            self.run_worker(self._resolve_now_thread, exclusive=True, thread=True, group="sync")

        def _resolve_now_thread(self):
            with state_locked():
                st = load_state()
                if not ufw_enabled():
                    log_msg("ufw 未启用，解析后也加不了规则")
                for entry in [e for e in st.get("domains", []) if e.get("enabled", True)]:
                    try:
                        sync_domain(entry, st, logger=log_msg)
                    except Exception as e:
                        log_msg("%s: 同步异常 %r" % (entry.get("domain"), e))
                save_state(st)
            self.call_from_thread(self._after_change, "解析完成")

        def action_restart_watcher(self):
            self.run_worker(self._restart_watcher_thread, exclusive=True, thread=True, group="sync")

        def _restart_watcher_thread(self):
            try:
                p = subprocess.run(["systemctl", "restart", "ufwui-watcher"],
                                   capture_output=True, text=True, timeout=20)
                msg = "watcher 服务已重启" if p.returncode == 0 else "重启失败：%s" % (p.stderr.strip() or p.stdout.strip())
            except (OSError, subprocess.TimeoutExpired) as e:
                msg = "无 systemctl 或重启失败：%s" % e
            log_msg(msg)
            self.call_from_thread(self._after_change, msg)

        def action_copy_cell(self):
            table = self._focused_table()
            if table is self.domain_table:
                entry = self._selected_domain()
                if entry is None:
                    return
                rt = self.state.get("runtime", {}).get(entry_key(entry), {})
                text = ", ".join(rt.get("ips", [])) or entry["domain"]
                label = "IP"
            else:
                rule = self._selected_rule()
                if rule is None:
                    return
                text = "%s %s %s" % (rule["action"], rule["to"], rule["from"])
                label = "规则"
            try:
                self.copy_to_clipboard(text)
                self.notify("已复制%s：%s" % (label, text))
            except Exception as e:
                self.notify("复制失败（终端不支持 OSC 52）：%s" % e, severity="warning")

        # -- 动作：手动 ufw 规则 ---------------------------------------------------
        def _add_rule_dialog(self):
            self.push_screen(RuleFormScreen("添加 UFW 规则"), self._on_add_rule)

        def _on_add_rule(self, result):
            if not result:
                return
            self.run_worker(lambda: self._add_rule_thread(result), exclusive=True, thread=True, group="sync")

        def _add_rule_thread(self, rule):
            ok, err = add_custom_ufw_rule(rule["action"], rule["from"], rule["port"],
                                          rule["proto"], rule["comment"])
            if ok:
                log_msg("手动加规则：%s from %s to %s %s" % (
                    rule["action"], rule["from"] or "Anywhere", rule["port"] or "全部端口", rule["proto"]))
                self.call_from_thread(self._after_change, "UFW 规则已添加")
            else:
                self.call_from_thread(self.notify, "添加失败：%s" % err, severity="error")

        def _edit_rule_dialog(self):
            rule = self._selected_rule()
            if rule is None:
                self.notify("先选一条 UFW 规则", severity="warning")
                return
            to = rule["to"]
            if "/" in to:
                port, proto = to.split("/", 1)
            else:
                port, proto = ("", "any") if to.lower() == "anywhere" else (to, "any")
            action = "allow" if rule["action"].upper().startswith("ALLOW") else "deny"
            frm = "" if rule["from"].lower() == "anywhere" else rule["from"]
            self.push_screen(RuleFormScreen(
                "编辑 UFW 规则 [%d]" % rule["num"], action=action, frm=frm,
                port=port, proto=proto),
                lambda result: self._on_edit_rule(result, rule))

        def _on_edit_rule(self, result, rule):
            if not result:
                return
            self.run_worker(lambda: self._edit_rule_thread(rule, result), exclusive=True, thread=True, group="sync")

        def _edit_rule_thread(self, old, new):
            ok, err = delete_rule_by_number(old["num"])
            if not ok:
                self.call_from_thread(self.notify, "删旧规则失败：%s" % err, severity="error")
                return
            ok, err = add_custom_ufw_rule(new["action"], new["from"], new["port"],
                                          new["proto"], new["comment"])
            if ok:
                self.call_from_thread(self._after_change, "UFW 规则已修改")
            else:
                self.call_from_thread(self.notify, "加新规则失败（旧的已删）：%s" % err, severity="error")

        def _delete_rule_dialog(self):
            rule = self._selected_rule()
            if rule is None:
                self.notify("先选一条 UFW 规则", severity="warning")
                return
            warn = ""
            if rule["to"].split("/")[0] in ("22", "22222"):
                warn = "警告：这条像是 SSH 端口规则，删了可能把自己锁在外面！"
            self.push_screen(ConfirmScreen(
                "删除 UFW 规则 [%d] %s %s %s？" % (rule["num"], rule["to"], rule["action"], rule["from"]),
                warning=warn),
                lambda ok: self._on_delete_rule(ok, rule))

        def _on_delete_rule(self, ok, rule):
            if not ok:
                return
            self.run_worker(lambda: self._delete_rule_thread(rule), exclusive=True, thread=True, group="sync")

        def _delete_rule_thread(self, rule):
            ok, err = delete_rule_by_number(rule["num"])
            if ok:
                self.call_from_thread(self._after_change, "UFW 规则 [%d] 已删除" % rule["num"])
            else:
                self.call_from_thread(self.notify, "删除失败：%s" % err, severity="error")


def run_tui():
    """启动 TUI。textual 没装时报错并提示跑 install.sh。"""
    if not TEXTUAL_OK:
        print("textual 未安装，请先跑 install.sh（它会装好 textual）。", file=sys.stderr)
        return 2
    app = UfwuiApp()
    app.run()
    return 0


def main():
    ap = argparse.ArgumentParser(description="ufwui - 域名解析联动 ufw 防火墙管理器")
    ap.add_argument("--watcher", action="store_true", help="以后台守护进程方式运行")
    ap.add_argument("--version", action="store_true", help="打印版本")
    args = ap.parse_args()
    if args.version:
        print("ufwui %s" % VERSION)
        return 0
    if args.watcher:
        watcher_main()
        return 0
    return run_tui()


if __name__ == "__main__":
    sys.exit(main())
