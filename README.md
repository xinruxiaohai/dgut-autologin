# 莞工校园网自动认证

开机自动连校园网，掉线 30 秒内自动重连，全程无窗口、无弹窗、不需要点任何按钮。

- **适用**：东莞理工学院 Dr.COM ePortal 认证的校园网（`login.dgut.edu.cn/eportal`）
- **系统**：Windows 10 / 11，已安装 Python 3.8 或更高版本
- **依赖**：无。纯 Python 标准库，不用 pip 装任何东西

---

## 一、快速开始

把整个文件夹放到任意位置（例如 `D:\Tools\DGUTAutoLogin`，路径别带特殊字符），然后按顺序双击三个文件：

| 步骤 | 文件 | 做什么 |
|:--:|---|---|
| 1 | `1-setup.bat` | 输入学号（明文显示）和密码（输入时不显示），密码加密后存进 `config.json` |
| 2 | `2-test.bat` | 立刻认证一次，打印完整过程。**退出码 0 = 通了** |
| 3 | `3-install.bat` | 写入开机自启，并马上拉起后台守护进程 |

装完就不用管了。

> 第一次用建议按 1 → 2 → 3 顺序来。第 2 步失败就别急着装自启，先看日志排错。

---

## 二、目录结构

```
DGUTAutoLogin\
├─ dgut_autologin.py     主程序（唯一的核心文件）
├─ config.json           配置，含加密后的密码（首次运行后生成）
├─ 1-setup.bat           首次配置
├─ 2-test.bat            测试认证
├─ 3-install.bat         安装开机自启
├─ 4-uninstall.bat       卸载
├─ logs\autologin.log    运行日志
└─ daemon.pid            后台进程 PID
```

---

## 三、日常使用

**正常情况下你什么都不用做。**

想确认它还在工作时，有两个办法：

**1. 看日志** —— `logs\autologin.log`

在线时每 10 分钟留一条心跳：

```
2026-01-01 09:30:12 [INFO] 在线，持续监控中（PID 12345）
```

掉线重连时记录完整过程：

```
09:31:05 [INFO] 检测到离线（http://connect.rom.miui.com/generate_204 -> 302 跳转），开始认证
09:31:06 [DEBUG] 密码已 RSA 加密（原文 24 字符，密文 256 字符）
09:31:07 [INFO] ✅ 认证成功，网络已恢复
```

**2. 命令行查状态**

```bat
python dgut_autologin.py --status
```

输出当前是否联网、后台进程是否在跑。

### 全部命令

| 命令 | 作用 |
|---|---|
| `--setup` | 首次配置 / 改密码（等同于 `1-setup.bat`） |
| `--once -v` | 立即认证一次，打印详细日志 |
| `--once --dry-run -v` | 只组装请求不提交，排错用 |
| `--daemon` | 前台跑守护进程，Ctrl+C 退出 |
| `--status` | 查看配置 + 网络状态 + 进程状态 |
| `--probe` | 只探测网络和认证页，不登录（不需要密码） |
| `--install` | 安装开机自启 |
| `--uninstall` | 取消开机自启并结束后台进程 |

---

## 四、配置项（`config.json`）

一般不需要手动改，`--setup` 会写好。

| 字段 | 说明 |
|---|---|
| `account` | 学号 |
| `password_dpapi` | 密码的加密密文，**不要手改** |
| `service` | 服务/运营商。学校未启用多服务，留空 |
| `ssid` | 需要自动连 WiFi 时填 SSID；有线用户留空 |
| `interval` | 在线时的检测间隔（秒），默认 30 |
| `portal_host` | 认证门户域名，默认 `login.dgut.edu.cn` |
| `portal_url` | 固定登录页地址，留空则自动从网关跳转获取 |

---

## 五、工作原理

学校用的是 **Dr.COM ePortal**，认证过程分 6 步：

1. **探测在线**：请求 `http://connect.rom.miui.com/generate_204`，返回 204 就是在网。
2. **抓会话参数**：离线时请求任意 HTTP 地址，网关会 302 跳到
   `login.dgut.edu.cn/eportal/index.jsp?wlanuserip=...&mac=...&nasip=...`。
   这些参数是加密串且随 IP 变化，**没法写死，必须每次现场抓**。
3. **取公钥**：`POST InterFace.do?method=pageInfo`，拿到 `publicKeyExponent` / `publicKeyModulus`。
4. **加密密码**：明文先拼成 `密码>mac`，再整体反转，然后 RSA 分段加密：
   - 分段长度 `chunkSize = 2 × (模数16位段数 − 1)`，1024 位密钥时为 126
   - 每段按**小端**拼成整数，`pow(block, e, n)` 后按**大端**输出每段 4 位十六进制
5. **提交**：`POST InterFace.do?method=login`。注意 `userId` / `password` / `service` /
   `queryString` 都要**双重 URL 编码**（等价于 JS 的 `encodeURIComponent(encodeURIComponent(x))`），
   少一层就会返回参数错误。
6. **确认**：轮询探测直到联网；失败按 10s → 20s → 40s → … → 300s 指数退避重试。

### 已处理的坑

- **本地代理**：系统代理开着时（如 Clash 的 `127.0.0.1:7897`），网关跳转会抓不到。
  脚本内所有请求强制直连，无视系统代理。
- **老旧 TLS**：部分校园网关只认 `AES128-SHA256` 这类老套件，Python 默认握手会失败。
  脚本把安全等级降到 `SECLEVEL=1` 并跳过证书校验。
- **单实例**：用命名互斥体保证只有一个后台进程，避免重复登录把自己顶掉。
- **换 IP**：参数每次重新抓，DHCP 换了地址也能正常认证。

---

## 六、常见问题

| 现象 | 原因与处理 |
|---|---|
| 提示 `密码解密失败` | 换了电脑或 Windows 账户，密文解不开。重新跑 `1-setup.bat` |
| 提示 `未能解析出 queryString` | 没抓到网关跳转。多半是开着 TUN 模式的代理（Clash TUN / 各类全局 VPN），先关掉 |
| 提示 `认证失败：密码错误` | 密码改了，重跑 `1-setup.bat` |
| 提示 `认证失败：用户不存在` | 账号欠费或未开通，去学校自助服务系统查 |
| 双击 bat 闪一下就没了 | 没装 Python，或 Python 没加进 PATH。命令行跑 `python --version` 确认 |
| 后台进程起不来 | 看 `logs\autologin.log`；`--status` 里「后台进程」应显示运行中 |
| 开机没自动连 | 检查启动文件夹里有没有 `DGUT-AutoLogin.vbs`；没有就重跑 `3-install.bat` |
| 提示「拦截页无法解析」 | 网关返回的跳转页格式不认识。现场已存到 `logs\last_intercept.html`，可以据此排查 |
| 改了脚本不生效 | 守护进程跑的是内存里的旧代码。重跑 `3-install.bat`，它会结束旧进程并重启 |

---

## 七、卸载

双击 `4-uninstall.bat`：删掉开机自启项 + 结束后台进程。

它**不会**删 `config.json` 和日志，方便以后再用。想彻底清干净，把整个文件夹删掉即可。

---

## 八、分享给同学前请注意

这个工具本身不含任何个人信息，但**运行时产生的两个文件会带上使用者的痕迹**：

| 文件 | 内容 | 处理 |
|---|---|---|
| `config.json` | 学号 + 密码密文 | 打包前删掉 |
| `logs\autologin.log` | 日志里带学号 | 打包前删掉 |
| `daemon.pid` | 只是进程号，无所谓 | 可删可不删 |

分享的正确姿势：**只打包 `dgut_autologin.py` + 四个 bat + 本 README**，
让对方自己跑 `1-setup.bat` 填自己的学号密码。

密码密文用 Windows DPAPI 加密，**绑定当前电脑 + 当前 Windows 账户**，
即使密文泄露给别人也解不开、用不了。但学号是明文，还是要删。

---

## 九、免责

仅供个人在自己设备上免去重复登录的麻烦。账号密码只保存在本机，
只发送给学校自己的认证服务器，不经过任何第三方。使用风险自负。
