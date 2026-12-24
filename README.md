# csu-dk

> 本项目基于开源项目 [barkure/csu_dk（一个妙妙道具）](https://github.com/barkure/csu_dk) 二次开发，完整保留原项目 [MIT 许可证](LICENSE) 与原作者署名（`Copyright (c) 2026 Barkure`）。

### 相对上游的主要改动
- **直连网络模式**：新增 `CSU_DK_NETWORK_MODE=direct`，支持直接使用本机/服务器当前网络访问学校接口（同时保留原有 `proxy` 代理池模式）。
- **手动短信二次认证（MFA）**：支持在管理页面手动触发并填写学校短信验证码完成认证。
- **登录态与重试优化**：将学校返回的 `code=203` /「未登陆」纳入登录失效自动重登；将登录态预刷新收紧至打卡前 30 分钟内并增加 token 有效期校验。
- **每日随机打卡时间**：新增 `CSU_DK_CHECKIN_RANDOM_DELAY_MINUTES` 配置，默认在 `20:15–20:45` 之间随机触发，避开 20:00 整点高峰。
- **个人私有部署方案**：补充 Windows 本地个人版脚本及 Linux 用户级 `systemd` + SSH 隧道私有部署文档。

Linux 私有服务器部署与 SSH 管理见 [部署说明](deploy/README.md)。
放假暂停、返校恢复和日常查看状态，见 [日常操作指令大全](deploy/日常操作指令大全.md)。

## Windows 本地个人版

新增 `CSU_DK_NETWORK_MODE=direct` 模式，通过本机当前网络连接学校接口，可使用普通网络或学校 VPN，具体取决于实际连通与认证情况。
本地模式不强制要求 VPN，也不会自动连接或确认 VPN 在线。若普通网络可以正常完成学校登录和业务访问，就不需要额外使用 VPN。
原有 `proxy` 模式仍支持 `CSU_DK_PROXIES`，默认行为保持不变。

在本目录打开 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\start-local.ps1 -OpenBrowser
```

首次运行使用 `uv` 准备 Python 3.14 和项目依赖。程序在后台运行，入口固定为 <http://127.0.0.1:8443>。
页面的管理账号是 `local@example.com`，点击「获取验证码」，验证码会直接显示在本机页面，无需邮件服务。
学校账号和密码由你在本机页面输入；添加时会向学校验证账号，成功后默认启用自动打卡。
如果学校要求短信二次认证，页面会显示「学校短信认证」。由你点击「获取学校短信验证码」，
再填写学校发往绑定手机的验证码，点击「完成认证并保存账号」。验证流程复用同一个学校会话，
确认能访问打卡业务后才保存账号。短信不会自动发送，也不会自动设为受信任设备。
待认证流程在内存中保留 10 分钟；取消、退出管理页面登录或重启程序后，需要重新填写。
学校以后再次要求二次认证时，仍需你在本机页面手动完成，不能保证一直无人值守。
电脑需要在打卡时段保持开机、不休眠、程序运行且能访问学校接口；如果实际依赖 VPN，则还需要保持 VPN 连接。
当前默认将本地最早开始时间设为 `20:15` 并叠加 `0–30` 分钟每日随机延迟（即 `20:15–20:45` 之间随机打卡）。
账号的实际起止时段从学校接口读取；添加账号后需确认识别结果与该时段一致，再验证一次真实打卡。

停止服务：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\stop-local.ps1
```

启动脚本限制服务只监听 `127.0.0.1`，关闭邮件和代理头信任，并限制为一个管理账号、一个学校账号。
配置文件为 `.env.local`（首次从 `.env.local.example` 复制）；可修改打卡开始时间等配置。
本地默认关闭坐标随机偏移，原版的楼栋坐标处理方式保持不变。

数据库、密钥、日志存放在 `%LOCALAPPDATA%\CsuDkLocal\data`，启动脚本设置仅当前 Windows 用户和 SYSTEM 的继承访问权限。
密码及学校登录凭据加密保存，但同目录的 `master.key` 能解密，不能将整个数据目录公开分享或随源码发布。
这个文件权限设置不能阻止已控制当前用户会话的程序或系统管理员读取数据。
网页验证码及部分个人信息可能出现在本地日志中，日志也在该受限目录内。

本地运行不保证学校认证或打卡接口始终可用；本地版已增加手动短信认证，仍需用本人账号完成实际验证。
保留原项目 [barkure/csu_dk](https://github.com/barkure/csu_dk) 的 MIT 许可与作者署名。以下为上游原始说明。

一个妙妙道具。用户通过邮箱验证码登录，添加并验证学号后，系统自动完成每日打卡。

基于 Python 3.14+、FastAPI、SQLite、Jinja2 和 htmx。

## 启动

```bash
uv sync
cp .env.example .env
uv run python -m app
```

配置见 [`.env.example`](.env.example)。

## 项目结构

```text
.
├── app/
│   ├── main.py / ui.py        API 与网页入口
│   ├── accounts.py / auth.py  账号管理与邮箱登录
│   ├── checkin.py             学校登录与打卡
│   ├── scheduler.py           自动调度与重试
│   ├── stats.py               公开统计
│   ├── buildings.py           楼栋定位与坐标缓存
│   ├── db.py / schema.sql     数据访问与表结构
│   ├── config.py / crypto.py  配置与凭据加密
│   ├── csu/                   学校接口客户端
│   ├── templates/             页面与邮件模板
│   └── static/                样式与脚本
├── test/                      测试
└── tools/                     工具
```

## 测试

```bash
uv run pytest
uv run ruff check .
```

## 致谢

- 上游原项目：[barkure/csu_dk](https://github.com/barkure/csu_dk)（MIT License）
- CAS 登录流程参考自 [@Dislink](https://github.com/Dislink)
- 管理界面使用 [htmx 4.0.0](https://htmx.org/)（MIT License）

## 许可证

[MIT](LICENSE)
