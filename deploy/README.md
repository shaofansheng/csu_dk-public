# Linux 私有部署

已经部署完成后的放假暂停、返校恢复、窗口区分和常用命令，见 [日常操作指令大全](日常操作指令大全.md)。

适用于 Ubuntu 24.04 x86_64、Python 3.14 和当前项目的 `uv.lock`。使用独立 Unix 账号运行，服务仅监听 `127.0.0.1:18443`，通过 SSH 隧道打开管理页面。以下连接示例使用 `USER@YOUR_SERVER_IP`，实际部署时替换为你的服务器 SSH 登录目标。

同一 Unix 账号下的其他程序、服务器 root 和系统管理员仍能读取数据库及 `master.key`，进而解密学校凭据。不要使用多人共享的 Unix 账号。服务器其他普通用户也能访问服务器的 loopback 端口，因此必须保留 `CSU_DK_DEV_CODE_IN_BROWSER=false`，管理验证码只通过 SSH 从私有日志读取。

## 目录与依赖

目录布局如下，源码与运行数据分开：

```text
~/csu-dk-private/                 0700
├── app/                         项目源码与 .venv
├── data/                        0700，数据库、master.key、server.log
└── server.env                   0600，服务配置
~/.config/systemd/user/csu-dk.service
```

以下命令在服务器以部署账号执行。先准备目录，再通过 SSH/SCP 上传项目源码至 `app/`；包含 `app/`、`deploy/`、`pyproject.toml`、`uv.lock` 等源码，排除 Windows `.venv`、真实 `.env*`、数据、密钥和日志。

```bash
umask 077
install -d -m 700 "$HOME/csu-dk-private" "$HOME/csu-dk-private/app" "$HOME/csu-dk-private/data"
```

当前用户需已安装 `uv`，随后安装用户目录下的 Python 和锁定依赖：

```bash
cd "$HOME/csu-dk-private/app"
uv python install 3.14
uv sync --locked --no-dev --python 3.14
```

不要使用 Ubuntu 默认 Python 代替项目要求的 Python 3.14，也不要上传 Windows 虚拟环境。

## 配置与服务

首次部署时生成配置；已有部署更新源码时保留原 `server.env`。

```bash
cd "$HOME/csu-dk-private/app"
sed "s|/home/USER/csu-dk-private/data|$HOME/csu-dk-private/data|" \
  deploy/linux.env.example > "$HOME/csu-dk-private/server.env"
chmod 600 "$HOME/csu-dk-private/server.env"
install -d -m 700 "$HOME/.config/systemd/user"
install -m 600 deploy/csu-dk.service.example "$HOME/.config/systemd/user/csu-dk.service"
systemctl --user daemon-reload
```

确认 `CSU_DK_DATA_DIR` 已替换为实际绝对路径；例如 `/home/USER/csu-dk-private/data`。`EnvironmentFile` 不会展开配置值中的 `$HOME` 或 `~`。`CSU_DK_ENV_FILE=/dev/null` 防止项目目录中的 `.env` 意外参与配置，实际值由 systemd 加载 `server.env` 提供。

模板设置单一管理标识 `local@example.com`、最多一个学校账号、禁用邮件、禁用代理头信任、关闭浏览器/API 验证码返回。此管理标识无需真实邮箱。`direct` 使用服务器当前网络，不会自动连接 VPN；服务器必须能访问学校接口。HTTP Cookie 的 `Secure` 关闭以支持本地 HTTP 页面，远程连接由 SSH 加密。不要将监听地址改为 `0.0.0.0`，也无需开放公网 18443 端口。

业务时区为 `Asia/Shanghai`，模板默认最早自动打卡时间为 `20:15` 并叠加 `0–30` 分钟每日随机延迟（即 `20:15–20:45` 之间随机触发），账号实际起止窗口仍由学校接口读取，不在这里硬编码结束时间。默认关闭坐标随机偏移。

## 迁移现有 Windows 账号（可选，须在首次启动前完成）

新部署可以跳过此节，启动后在页面添加学校账号。添加成功默认启用自动调度，因此先停止其他机器上同一账号的服务。

迁移现有账号时，原数据位于 `%LOCALAPPDATA%\CsuDkLocal\data`。只操作副本，不直接修改原库：

1. 在仅当前用户可访问的临时目录中，使用 Python 的 `sqlite3.Connection.backup()` 从原 `csu_dk.db` 创建一致快照，同时备份与它配对的 `master.key`。运行中的 SQLite 可能使用 WAL，不要直接复制正在使用的数据库文件，也不要生成新密钥替代原密钥。
2. 留存一份未修改的恢复备份，对用于迁移的数据库副本执行下列 SQL，清除旧管理登录与待处理任务、暂停全部学校账号。清除 `verifications` 很重要：复核任务不以 `accounts.enabled` 为过滤条件，仅禁用账号仍可能发出学校请求。
3. 通过 SSH/SCP 将处理后的 `csu_dk.db` 与配对的 `master.key` 传入服务器私有 `data/`，两者均设为 `0600`。不迁移旧日志、缓存、虚拟环境或旧管理会话。若目标已有数据，先停止服务器服务并备份目标库与密钥，避免覆盖正在使用的数据库。
4. 在服务器启动并完成管理登录，检查迁移账号仍为停用状态。切换前停止 Windows 服务，按需完成服务器上的学校认证并核对时间窗口，最后才在服务器启用自动调度。确认迁移后清理传输临时文件，恢复备份仍须私密保存。

仅在迁移数据库副本上执行：

```sql
BEGIN;
UPDATE accounts SET enabled = 0;
DELETE FROM sessions;
DELETE FROM login_codes;
DELETE FROM verifications;
DELETE FROM scheduler_lease;
DELETE FROM credential_notices;
DELETE FROM schedule_notices;
COMMIT;
```

不要在 Windows 和 Linux 同时启用同一学校账号的自动调度。调度租约仅协调使用同一个数据库的进程，无法协调两台机器上的独立数据库。新服务器出口可能触发学校短信二次认证；学校短信码仍由学校发到绑定手机，需要本人在页面完成，管理日志中的验证码不能替代它。

## 启动与 SSH 退出后运行

服务模板没有 `[Install]`，只手动启动，不配置开机自启：

```bash
systemctl --user start csu-dk.service
systemctl --user status csu-dk.service --no-pager
ss -ltn 'sport = :18443'
```

监听结果应只有 `127.0.0.1:18443`。进程异常退出会由 systemd 在 20 秒后尝试重启；手动停止不会触发重启。

为允许关闭 SSH 后用户服务继续运行，启用部署账号的 linger，并检查结果：

```bash
loginctl enable-linger --no-ask-password "$(id -un)"
loginctl show-user "$(id -un)" -p Linger
```

只有确认 `Linger=yes`，才能依赖用户管理器在退出 SSH 后继续运行。若服务器策略拒绝此操作，需要服务器管理员启用该账号的 linger，或暂时保持 SSH 会话；不要假定退出后服务仍在。linger 允许用户管理器驻留，不会自动启用本服务。此部署不运行 `systemctl --user enable`，服务器重启后需重新执行 `start`。

## 从 Windows 管理

在 Windows PowerShell 保持此 SSH 命令运行：

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18443:127.0.0.1:18443 USER@YOUR_SERVER_IP
```

浏览器打开 <http://127.0.0.1:18443>，使用 `local@example.com` 请求管理验证码。页面和 API 不会返回验证码。在另一终端通过 SSH 查看最新的 `[mailer]` 日志：

```powershell
ssh USER@YOUR_SERVER_IP "grep -F '[mailer]' ~/csu-dk-private/data/server.log | tail -n 1"
```

填写本次请求产生的验证码，默认有效期 10 分钟，请求间隔至少 60 秒。此日志包含登录验证码，不能公开分享。关闭 SSH 隧道只会断开浏览器访问；当 linger 已生效且服务器正常运行时，后台服务继续运行。之后重新建立隧道即可管理。

在页面核对账号、学校时间窗口和运行记录。如需学校短信验证，按页面流程获取并填写手机收到的学校验证码。服务器可用、管理页可访问不代表学校认证与打卡已验证；启用调度后需检查真实打卡结果。

## 维护与回退

```bash
# 修改 server.env 后应用配置
systemctl --user restart csu-dk.service
# 停止服务
systemctl --user stop csu-dk.service
# 状态与私有应用日志
systemctl --user status csu-dk.service --no-pager
tail -n 80 "$HOME/csu-dk-private/data/server.log"
```

更新源码前停止服务，保留 `server.env` 和 `data/`，更新后重新运行 `uv sync --locked --no-dev --python 3.14` 并手动启动。备份时使用 SQLite 在线备份 API，或先停止服务再备份完整数据目录；数据库与 `master.key` 必须成对保存，备份目录设为 `0700`，文件设为 `0600`。不要将备份放入源码仓库或公共网盘。

`server.log` 使用追加写入，需定期检查大小；归档或轮换时先停止服务，操作后的日志仍保持 `0600`。不要通过宽松权限解决日志或数据访问错误。

若需回退 Windows，先停止服务器服务，确认服务器不再自动调度，再启动 Windows 本地服务。Windows 旧库可能不包含服务器上后续产生的记录，恢复前应核对学校当天结果，避免重复操作。
