# 莞工（DGUT）校园网自动认证

## 三步用起来

| 步骤  | 操作                 | 说明                                                              |
| --- | ------------------ | --------------------------------------------------------------- |
| 1   | 双击 `1-setup.bat`   | 输入学号（已预填 2026404030836）和密码，密码用 Windows DPAPI 加密存进 `config.json` |
| 2   | 双击 `2-test.bat`    | 立刻认证一次，会打印全过程。退出码 0 = 成功                                        |
| 3   | 双击 `3-install.bat` | 写入开机自启（启动文件夹里的 `DGUT-AutoLogin.vbs`），并马上拉起后台进程                  |

装好之后就不用管了：开机静默启动，每 30 秒检测一次，掉线自动重连，无窗口、无弹窗。

## 常用命令

```bat
python dgut_autologin.py --status      :: 看配置 + 当前是否在线 + 后台是否在跑
python dgut_autologin.py --probe       :: 只探测，不登录（排错用，不需要密码）
python dgut_autologin.py --once -v     :: 立即认证一次，打印详细日志
python dgut_autologin.py --once --dry-run -v   :: 只组装请求不提交，看参数对不对
python dgut_autologin.py --daemon      :: 前台跑守护进程（Ctrl+C 退出）
```

日志：`logs\autologin.log`（512KB 轮转，保留 3 份）
卸载：双击 `4-uninstall.bat`（删自启项 + 结束后台进程，不动 config.json）

## 认证原理（逆向自学校登录页）

学校用的是 **Dr.COM ePortal**，认证入口 `login.dgut.edu.cn/eportal/`。流程：

1. **探测在线**：请求 `http://connect.rom.miui.com/generate_204`，返回 204 就是在网。
2. **抓会话参数**：离线时请求任意 HTTP 地址，网关会 302 跳到
   `https://login.dgut.edu.cn/eportal/index.jsp?wlanuserip=...&mac=...&nasip=...`。
   这些参数是加密串、且随 IP 变化，**没法写死，必须每次现场抓**。
3. **取公钥**：`POST InterFace.do?method=pageInfo`，返回 `publicKeyExponent` / `publicKeyModulus`。
4. **加密密码**：明文先拼成 `密码>mac`，再**整体反转字符串**，然后用 RSA 分段加密：
   - 分段长度 `chunkSize = 2 * (模数16位段数 - 1)` = 126
   - 每段按**小端**拼成整数，`pow(block, e, n)` 后按**大端**输出每段 4 位十六进制
   - 输出 256 位十六进制字符串（已用 node 跑真实 `security.js` 逐字节比对通过）
5. **提交**：`POST InterFace.do?method=login`，其中 `userId` / `password` / `service` /
   `queryString` 都要 **双重 URL 编码**（`encodeURIComponent(encodeURIComponent(x))`），
   这是 `login_bch.js` 里的写法，漏一层就会返回参数错误。
6. 成功后轮询确认联网，失败按 10s→20s→…→300s 指数退避重试。

## 几个已经处理掉的坑

- **本地代理**：系统代理指向 `127.0.0.1:7897`，脚本内所有请求都强制直连（`ProxyHandler({})`），
  否则网关跳转抓不到。
- **老 TLS**：学校网关只认 `AES128-SHA256` 这类套件，Python 默认会握手失败，
  脚本里把 `SECLEVEL` 降到 1 并放开全部套件、跳过证书校验。
- **单实例**：用命名互斥体保证只有一个后台进程，避免重复登录把自己顶掉。
- **无无线网卡**：本机是 Realtek 2.5G 有线直连（网络配置名叫「莞工全光无线」但走网线），
  所以没启用 WiFi 重连逻辑；`config.json` 里的 `ssid` 留空即可，将来换笔记本可填 SSID 启用。

## 排错

| 现象                  | 原因 / 处理                                                   |
| ------------------- | --------------------------------------------------------- |
| `密码解密失败`            | 换了电脑或 Windows 账户。重新跑 `1-setup.bat`                        |
| `未能解析出 queryString` | 没抓到网关跳转。多半是开了 TUN 模式的代理（如 Clash TUN / vgnet），先关掉再试        |
| `认证失败：密码错误`         | 密码改了，重跑 `1-setup.bat`                                     |
| `认证失败：用户不存在`        | 账号欠费或未开通，去 `http://172.31.252.90:8080/selfservice/` 自助服务查 |
| 后台没起来               | 看 `logs\autologin.log`；`--status` 里「后台进程」应为运行中            |

## 顺带一提

旧的开机启动项 `DGUTAutoLogin.lnk` 还躺在
`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\`，
指向已经删掉的 `C:\Users\19370\.qclaw\workspace-tfxjjhfnjialcuju\run-dgut.bat`，
每次开机都会静默失败。确认新版能用了就把它删掉。


