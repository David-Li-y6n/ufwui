# ufwui — 域名解析联动 ufw 防火墙管理器

把“域名 → IP → ufw 放行规则”这件事自动化，并给一个 Textual 终端界面来管。

典型用法：你有一台 Debian 服务器，只想让某个域名对应的机器访问本机的 443 端口，
比如 `speedtest.nexv.me`。这个域名解析出来的 IP 会变（CDN、动态 IP），手动改 ufw
规则跟不上。ufwui 每分钟用 `1.1.1.1` 解析一次域名，IP 变了就自动换规则；
旧 IP 的规则在新规则生效后马上删掉，不会越积越多。

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `ufwui.py` | 全部程序，一个文件。TUI 界面 + 后台 watcher 共用同一份代码。`ufwui` 启动界面，`ufwui.py --watcher` 跑后台守护进程。只依赖 Python 标准库 + textual |
| `install.sh` | 一键安装脚本：装依赖、建 venv、装 textual、建 `ufwui` 命令、装 systemd 服务并开机自启 |
| `ufwui-watcher.service` | systemd 服务单元：watcher 守护进程，开机自启，失败自动重启 |
| `README.md` | 本文件：说明、安装、使用、排查 |

装好以后系统里的位置：

| 位置 | 说明 |
| --- | --- |
| `/opt/ufwui/ufwui.py` | 程序本体 |
| `/opt/ufwui/.venv/` | 专用 Python 虚拟环境，里面装了 textual（不污染系统 Python） |
| `/usr/local/bin/ufwui` | 启动命令；不是 root 时自动 sudo |
| `/etc/ufwui/state.json` | 状态文件：域名配置 + 每个域名的当前 IP / 上次检查时间 |
| `/var/log/ufwui/watcher.log` | watcher 日志；TUI 底部也能看到 |
| `/etc/systemd/system/ufwui-watcher.service` | 服务单元 |

## 安装

### 方式一：本地部署包（不用联网拉 GitHub）

```bash
tar -xzf ufwui-v1.0.0.tar.gz
cd ufwui-v1.0.0
bash install.sh
```

### 方式二：从 GitHub 拉取

```bash
git clone https://github.com/David-Li-y6n/ufwui.git
cd ufwui
bash install.sh
```

装完先确认 ufw 已经启用（否则规则加了也不生效）：

```bash
ufw status
# 没启用就：ufw enable
```

然后直接敲 `ufwui` 进界面。

## 界面使用

界面分四块：顶部状态栏、域名规则表、UFW 规则表、底部日志。

- 状态栏：ufw 是否启用、watcher 服务是否运行、下次检查倒计时。
- 域名规则表：域名、端口、协议、当前 IP、状态、上次检查。
- UFW 规则表：本机全部 ufw 规则（带编号），由 ufwui 托管的打 `ufwui` 标记。
- 日志：watcher 和界面操作的实时记录。

按键（Tab 在两个表之间切换焦点，`a/d/e` 对当前焦点的表生效）：

| 按键 | 作用 |
| --- | --- |
| `Tab` | 在域名表 / UFW 表之间切换焦点 |
| `a` | 添加（域名表：加域名规则；UFW 表：加一条手动规则） |
| `e` | 编辑选中的一行 |
| `d` | 删除选中的一行（删域名会一并删掉它的托管规则） |
| `r` | 立即解析全部域名（不等下一分钟） |
| `R` | 重启 watcher 服务 |
| `c` | 复制选中行的 IP（域名表）或规则内容（UFW 表），走 OSC 52 剪贴板 |
| `q` | 退出 |

添加域名规则时：填域名（可直接 Ctrl+V 粘贴）、端口、协议（TCP 或 UDP，二选一）。
点了确定就当场解析、当场加规则，不用等下一分钟。

手动加 UFW 规则时：动作（放行/拒绝）、来源 IP 或网段（空 = Anywhere）、目标端口
（空 = 全部端口）、协议（TCP/UDP/全部）、备注（可选）。

## 工作原理

### watcher 每分钟干什么

1. 读 `/etc/ufwui/state.json`，拿到全部启用的域名条目。
2. 每条用 `nslookup <域名> 1.1.1.1` 解析，只取 A 记录（IPv4），一个域名返回多个
   IP 就全部要。
3. 和上次记录的 IP 集合比：
   - 没变：只更新上次检查时间。
   - 变了：**先加新 IP 的规则**，全部加成功后再**删旧 IP 的规则**（中间不断连；
     加失败就保留旧规则不动，下分钟再试）。
   - 解析失败（超时、NXDOMAIN、无答案）：保留旧规则，只记一条错误日志，下分钟再试。
4. 写回状态文件。

### ufw 规则长什么样

加一条域名规则（以 `speedtest.nexv.me` 端口 443 TCP 为例，解析出 `1.2.3.4`）：

```bash
ufw allow from 1.2.3.4 to any port 443 proto tcp comment 'ufwui:speedtest.nexv.me:443:tcp'
```

注释 `ufwui:域名:端口:协议` 是托管标记，方便在 `ufw status` 里认出来。
删除旧规则时按编号删（每次删之前重新读一遍编号表，因为编号会变），
匹配条件是来源 IP + 目标端口/协议。

### 并发安全

TUI 和 watcher 共用一个状态文件。写文件时拿文件锁（`fcntl.flock`），
并且写临时文件再原子改名，不会读到一半的内容，也不会互相覆盖。
TUI 改配置后不用重启服务，watcher 下一轮就按新的跑。

### 颜色（适配老终端）

界面颜色只用 textual 的 `ansi_*` 调色板，也就是终端自带的 16 色，
不在代码里写十六进制 RGB 颜色。所以 16 色老终端、256 色终端、真彩终端
渲染出来都一样，不会糊。深色底 + 青色边框，和 awgman 的风格统一。

## 状态文件格式

`/etc/ufwui/state.json` 示例：

```json
{
  "version": 1,
  "interval_sec": 60,
  "domains": [
    {"domain": "speedtest.nexv.me", "port": 443, "proto": "tcp", "enabled": true}
  ],
  "runtime": {
    "speedtest.nexv.me|443|tcp": {
      "ips": ["1.2.3.4"],
      "last_check": "2026-11-28T22:00:00+08:00",
      "last_change": "2026-11-28T21:00:00+08:00",
      "status": "ok"
    }
  }
}
```

- `domains`：用户加的域名条目，`proto` 只能是 `tcp` 或 `udp`。
- `runtime`：watcher 维护的运行状态，键是 `域名|端口|协议`；`status` 是
  `ok`（正常）/`dns_error`（解析失败）/`error`（加规则失败）。
- `interval_sec`：解析间隔秒数，默认 60。改这个值不用重启服务，下一轮就生效。

## 常用命令

```bash
ufwui                                  # 进界面
systemctl status ufwui-watcher         # 看 watcher 服务
systemctl restart ufwui-watcher        # 重启 watcher（界面里按 R 也一样）
journalctl -u ufwui-watcher -n 50      # 看服务日志
tail -f /var/log/ufwui/watcher.log     # 看 watcher 日志文件
ufw status numbered                    # 看全部规则（带编号）
```

## 排查

| 现象 | 原因和办法 |
| --- | --- |
| 界面显示 `ufw: 未启用！` | ufw 没启用，规则加了也不生效。跑 `ufw enable`（注意别把 SSH 端口关在外面，先确认放行规则里有 SSH 端口） |
| 域名状态一直是 `解析失败` | `nslookup <域名> 1.1.1.1` 在本机上跑一下，看是 DNS 不通还是域名本身没解析；解析失败时旧规则会保留，不会断连 |
| watcher 服务没运行 | `systemctl status ufwui-watcher` 看报错；日志在 `journalctl -u ufwui-watcher` 和 `/var/log/ufwui/watcher.log` |
| `ufwui` 命令找不到 | install.sh 没跑完或没跑成功，重新跑一遍；确认 `/usr/local/bin/ufwui` 存在 |
| 粘贴没反应 | 输入框支持 Ctrl+V（终端需支持 bracketed paste，Windows Terminal / 大多数终端都支持）；也可以用右键粘贴或 Shift+Insert |
| 复制（`c` 键）没反应 | 复制走 OSC 52，少数老终端不支持；这种情况下用鼠标选中复制 |

## 安全注意

- ufwui 只删自己托管的规则（按 IP + 端口匹配），不会动你手动加的规则；
  界面里手动删规则时，删 SSH 端口（22/22222）的规则会弹警告确认。
- watcher 和 TUI 都要 root 才能改 ufw 规则；`ufwui` 命令不是 root 时会自动 sudo。
- 解析失败、加规则失败时一律保留旧规则，不会因为一次 DNS 抖动就断连。

## 卸载

```bash
systemctl disable --now ufwui-watcher
rm -f /etc/systemd/system/ufwui-watcher.service /usr/local/bin/ufwui
systemctl daemon-reload
rm -rf /opt/ufwui /etc/ufwui /var/log/ufwui
# 注意：这样只删 ufwui 自己，不管已加的 ufw 规则；要清规则用 ufw status numbered 看编号再 ufw delete
```
