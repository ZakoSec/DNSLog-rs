# DNSLog-rs

[![Checks](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/check.yml/badge.svg)](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/check.yml)
[![Release](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/release.yml/badge.svg)](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Rust 编写的自托管 DNSLog / HTTP 回连记录平台，用于盲注、SSRF 等带外验证。单个可执行文件内嵌前端与 IPv4 归属地数据库，使用 SQLite 持久化，无需额外部署前端或数据库服务。

- **DNS / HTTP 记录**：用户专属子域名、请求报文查看、离线 IP 归属地。
- **多用户管理**：token 鉴权、随机后台路径、用户创建与删除。
- **实时控制台**：增量刷新、类型筛选、复制随机域名、payload 和 Agent 接入提示词。
- **跨平台分发**：Linux x86_64 / ARM64、macOS Intel / Apple Silicon、Windows x86_64。

## 平台截图

![用户控制台](images/dashboard.png)
![管理后台](images/admin.png)

## 快速开始

从 [Releases](https://github.com/ZakoSec/DNSLog-rs/releases) 下载对应平台的包，解压后执行：

```bash
cp .env.example .env
# 编辑 .env：设置 ADMIN_PASSWORD，本机调试将 DNS_ADDR 改为 127.0.0.1:15353
./dnslog-rs
```

Windows 使用 `.\dnslog-rs.exe`。发布包附带 `SHA256SUMS`；Linux 可在下载目录运行 `sha256sum --ignore-missing -c SHA256SUMS` 校验。

从源码构建需 Rust stable 和 C 编译工具链：

```bash
git clone https://github.com/ZakoSec/DNSLog-rs.git
cd DNSLog-rs
cargo build --release --locked
cp .env.example .env
# 编辑 .env 后启动
./target/release/dnslog-rs
```

程序会输出用户入口与管理后台地址。配置和数据库的相对路径以工作目录为准；环境变量优先于 `.env`。

## 使用

1. 打开日志中的管理后台地址，用管理员账号密码登录。
2. 创建用户 token 和子域名，例如 `alice`；推荐使用后台随机生成的 token。
3. 用户打开 `/` 输入 token，复制随机域名用于验证，并查看回连记录。

假设 `DNS_DOMAIN=log.example.com`，已创建用户 `alice`，本机 DNS 监听 15353：

```bash
# DNS 回连：默认应答 127.0.0.1，并产生记录
dig @127.0.0.1 -p 15353 probe.alice.log.example.com A +short

# HTTP 回连：返回 404，但会产生记录
curl -i 'http://127.0.0.1:8000/alice/probe?source=demo'
```

HTTP 按**路径第一段**匹配用户，不按 Host 匹配。`verifyHttp` 查询时只传 `/alice/probe`，不带域名或查询参数。

## 公网部署

以 `log.example.com` 和服务器地址 `203.0.113.10` 为例，在父域 DNS 平台添加：

| 名称 | 类型 | 值 |
|---|---|---|
| `ns1.example.com` | A | `203.0.113.10` |
| `log.example.com` | NS | `ns1.example.com` |

服务端设置 `DNS_DOMAIN=log.example.com`、`DNS_ADDR=0.0.0.0:53`，放行 UDP 53。需要 HTTP 回连时，将 `DNS_ANSWER` 设为可访问 HTTP 服务的地址。示例域名与 IP 均需替换。

Web 建议通过反向代理提供 HTTPS，应用监听 `127.0.0.1:8000` 并设置 `COOKIE_SECURE=true`。代理应保留路径、请求体和原始 404 响应。Linux 绑定 53 端口可授予 `CAP_NET_BIND_SERVICE`。

## 配置

完整模板见 [.env.example](.env.example)，变更后重启生效。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `HTTP_ADDR` | `0.0.0.0:8000` | Web、API 与 HTTP 打点监听地址 |
| `DNS_ADDR` | `0.0.0.0:53` | UDP DNS 监听地址；本机推荐 `127.0.0.1:15353` |
| `DNS_DOMAIN` | `demo.com` | 主域名 |
| `DNS_ANSWER` | `127.0.0.1` | 域内 A 查询统一返回的 IPv4 地址 |
| `ADMIN_USERNAME` | `admin` | 管理员用户名；修改不会撤销原管理员账号 |
| `ADMIN_PASSWORD` | 必填 | 不能留空或使用 `change-me`；变更时同步密码并轮换管理员 token |
| `ADMIN_SUBDOMAIN` | `admin` | 新建管理员使用的子域名，已有账号不自动更新 |
| `ADMIN_PATH` | 自动生成 | 后台地址为 `/admin/<ADMIN_PATH>`；随机值保存在数据库 |
| `COOKIE_SECURE` | `false` | HTTPS 部署设为 `true`，HTTP 本机调试保持 `false` |
| `DATABASE_URL` | `sqlite://dnslog.db` | SQLite 数据库地址 |

用户 token 为 1–256 个无空格的可见 ASCII 字符；子域名为 1–63 个字母、数字或连字符，首尾不能是连字符。token 与子域名分别唯一。

## API

用户接口使用 `token` 请求头鉴权。`verifyToken` 的 token 放在 JSON 中；`logout` 使用页面 cookie，不撤销长期 API token。

| 方法 | 路径 | 输入 / 作用 |
|---|---|---|
| POST | `/api/verifyToken` | `{"token":"..."}`，返回用户子域名并建立页面会话 |
| GET | `/api/records` | 最近 1000 条记录摘要，不含报文 |
| GET | `/api/records?after=<cursor>` | 增量读取，每页最多 1000 条 |
| GET | `/api/records/<Id>` | 获取自己的单条记录报文 |
| GET | `/api/getDnsData` | 最近 1000 条完整记录，兼容旧客户端 |
| POST | `/api/verifyDns` | `{"query":"完整域名"}` |
| POST | `/api/bulkVerifyDns` | `{"subdomain":["域名1","域名2"]}` |
| POST | `/api/verifyHttp` | `{"query":"/alice/probe"}` |
| POST | `/api/bulkVerifyHttp` | `{"query":["/alice/one","/alice/two"]}` |
| POST | `/api/clean` | 清空自己的记录 |
| POST | `/api/getDnsData_clear` | 返回并删除自己的全部保留记录 |
| POST | `/api/logout` | 撤销当前页面会话 |

```bash
BASE_URL='http://127.0.0.1:8000'
TOKEN='replace-with-your-user-token'

# 查询记录
curl -sS "$BASE_URL/api/records" -H "token: $TOKEN"

# 验证 DNS 回连，域名替换为自己的测试域名
curl -sS "$BASE_URL/api/verifyDns" \
  -H "token: $TOKEN" -H 'Content-Type: application/json' \
  --data '{"query":"probe.alice.log.example.com"}'
```

- 响应通常为 `{"code":200,"msg":"success","data":...}`。部分兼容接口使用 HTTP 200 返回业务错误，需同时检查 HTTP 状态和 `code`。
- 验证接口精确匹配记录；DNS 域名使用小写、无末尾点。单条未命中时 `data=null`，批量结果去重，空结果也为 `null`。
- 增量列表的 `data` 包含 `records`、`cursor`、`minId`、`hasMore`。保存 `cursor` 用于下次请求；`hasMore=true` 时继续翻页。首次不带 `after` 取最近 1000 条，`after=0` 从当前最早保留记录开始。
- 按 `Id` 合并记录，删除本地 ID 小于 `minId` 的项；`minId=0` 时清空本地列表。`Time` 为 Unix 秒级时间戳。

管理接口前缀为 `/admin/<ADMIN_PATH>/api`，除登录外需管理员 token：

| 方法 | 相对路径 | 输入 / 作用 |
|---|---|---|
| POST | `/login` | `{"username":"admin","password":"..."}`，返回管理员 token |
| GET | `/users` | 用户列表与记录数量 |
| POST | `/users` | `{"token":"...","subdomain":"alice"}`；子域名留空自动生成 |
| DELETE | `/users/<id>` | 删除普通用户及其记录，禁止删除管理员 |

- 未授权管理接口返回 404；用户接口无效 token 返回 HTTP 401；登录或 token 校验过于频繁时返回 429（token 连续失败 10 次触发 5 分钟封禁）。

## 运行说明

- **记录保留**：每用户保留最近 5000 条，控制台展示最近 1000 条。DNS 先应答再批量落库；队列满、写库失败或进程异常退出时可能丢失记录，需关注日志。
- **协议限制**：DNS 仅提供 UDP 和固定 A 应答，域外查询返回 REFUSED；暂不支持 TCP DNS、自定义 TXT/AAAA。
- **HTTP 报文**：请求体上限 64 KiB、读取期限 5 秒；超限或失败时保存省略标记，二进制内容按文本有损展示；报文中的平台会话 Cookie（dnsid）值脱敏为占位符。
- **来源 IP**：DNS 通常显示递归解析器出口；HTTP 经过反向代理时通常显示代理 IP。IPv6 暂无归属地。
- **凭据撤销**：管理员改密码并重启后旧 token 失效；后台退出仅清理浏览器凭据。普通用户更换 token 需删除后重建，记录也会被删除。
- **备份升级**：保留 `.env` 与数据库，从相同目录启动新二进制。运行中的 SQLite 使用在线备份；停服复制时保留尚存的 WAL，不要只复制主 `.db` 文件。

## 开发与发布

```bash
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
node --test tests/frontend.test.cjs
cargo build --locked
python3 tests/smoke.py
```

前端测试无需 npm 依赖，联调脚本使用 Python 标准库与临时数据库。推送 `main` 或创建 PR 运行检查；推送 `Releases` 在检查通过后构建五个平台的发布包。版本取自 `Cargo.toml`，需同步 `Cargo.lock`；手动触发只生成 Actions 产物。

## 致谢

感谢 [lanyi](https://github.com/lanyi1998) 提供的项目思路。

## 许可证

本项目采用 [Apache-2.0](LICENSE)，版权声明见 [NOTICE](NOTICE)。第三方依赖及 IP 数据遵循各自的授权条款。
