# DNSLog-rs

[![Release](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/release.yml/badge.svg)](https://github.com/ZakoSec/DNSLog-rs/actions/workflows/release.yml)

Rust 编写的 DNSLog 平台：单文件可执行 + 原生 HTML 前端 + SQLite 持久化。

## 功能

- **UDP DNS 服务**：记录命中主域名的解析查询，A 查询统一应答固定 IP
- **用户观察页 `/`**：原生弹窗输入 token 进入；token 由管理员生成（任意长度）
- **管理后台**：随机路径（默认自动生成，可用 `.env` 配置），账号密码登录，创建/删除用户 token
- **HTTP 打点捕获**：访问 `/<子域名>/任意路径` 即记录完整请求报文（SSRF 验证）
- **API**：token 鉴权接口（`getDnsData` / `verifyDns` / `bulkVerifyDns` / `verifyHttp` 等）
- **一键复制提示词**：控制台可复制一段完整的 Agent 接入提示词（含 API 用法与 curl 示例）
- **持久化**：用户、token 与记录存 SQLite，重启不丢；每用户自动保留最近 5000 条
- **隐蔽性**：管理后台路径与鉴权失败一律返回 404，与不存在的页面无法区分；用户页完整界面仅对有效 token 会话下发，匿名访问只返回无特征的输入壳
- **IP 归属地**：内嵌 ip2region 离线数据（IPv4），记录自动标注来源地；内网 IP 标记「内网」，查询不经过任何第三方 API

## 快速开始

首次启动会自动生成配置模板 `.env.example`；没有 `.env` 时会提示复制：

```bash
cp .env.example .env   # 修改 ADMIN_PASSWORD / DNS_DOMAIN
cargo run --release
```

启动后控制台输出：

```
[http] 用户入口: http://127.0.0.1:8000/ （输入 token 访问）
[admin] 管理后台: http://127.0.0.1:8000/admin/admin-becbafcaaa071ca2
```

生产部署（监听 53 端口需 root）：

```bash
cargo build --release
sudo DNS_ADDR=0.0.0.0:53 ./target/release/dnslog-rs
```

### 预编译下载

推送 `Releases` 分支后，GitHub Actions 会自动交叉编译打包（Linux/macOS/Windows，含 Linux 静态 musl 版）并发布到 [GitHub Releases](https://github.com/ZakoSec/DNSLog-rs/releases)：版本号取自 `Cargo.toml`，Release 说明自动汇总提交记录。发布新版本只需改版本号后推送到 `Releases` 分支。

## 使用流程

1. 打开控制台输出的管理后台地址，用 `.env` 中的管理员账号登录
2. 在「创建用户」里生成 token（可自定义任意长度，或点随机生成；子域名留空自动生成）
3. 把 token 发给用户；用户打开 `http://<host>/`，弹窗输入 token 即可看到自己的解析记录
4. 记录页支持：类型筛选（DNS/HTTP）、3 秒自动刷新、复制随机子域名（附 Log4j/Fastjson/SSRF/LDAP/RMI payload）、一键复制 Agent 提示词、清空记录、HTTP 报文展开
5. 管理后台支持：统计卡片（用户/记录数/主域名）、用户搜索、token 点击复制

## 配置项（.env）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `HTTP_ADDR` | `0.0.0.0:8000` | Web/API 监听地址 |
| `DNS_ADDR` | `0.0.0.0:53` | UDP DNS 监听地址（本机调试建议非 53/5353 端口，5353 是 mDNS） |
| `DNS_DOMAIN` | `demo.com` | 主域名，NS 记录需指向本服务 |
| `DNS_ANSWER` | `127.0.0.1` | A 查询统一应答 IP |
| `ADMIN_USERNAME` | `admin` | 管理员用户名（仅首次建库时写入） |
| `ADMIN_PASSWORD` | 无，必填 | 管理员密码（仅首次建库时写入） |
| `ADMIN_SUBDOMAIN` | `admin` | 管理员对应子域名 label |
| `ADMIN_PATH` | 留空随机 | 管理后台路径段，最终地址 `/admin/<ADMIN_PATH>`；留空则首次启动随机生成并持久化 |
| `DATABASE_URL` | `sqlite://dnslog.db` | SQLite 文件路径 |

> 管理员密码以 `.env` 为准：修改 `ADMIN_PASSWORD` 后重启即自动同步到数据库，无需删除 `dnslog.db`，用户与记录均保留。

## API

用户接口用 `token` 请求头鉴权（token 即管理后台发放的值）：

```bash
# 验证 token，返回对应子域名
curl -s -X POST http://127.0.0.1:8000/api/verifyToken \
  -H 'content-type: application/json' -d '{"token":"mytoken123"}'

# 查询记录
curl -s http://127.0.0.1:8000/api/getDnsData -H "token: mytoken123"
```

其余：`/api/clean`、`/api/getDnsData_clear`、`/api/verifyDns`、`/api/bulkVerifyDns`、`/api/verifyHttp`、`/api/bulkVerifyHttp`。

管理接口挂在 `/admin/<ADMIN_PATH>/api/` 下（登录 `POST login`、用户增删查 `GET/POST users`、`DELETE users/{id}`），未授权访问一律 404。

## 验证

```bash
dig @127.0.0.1 -p 15353 test.alice.demo.com A +short   # 127.0.0.1
curl -s http://127.0.0.1:8000/alice/anything            # 404，但产生 HTTP 记录
```

## 后续规划

- IPv6 归属地查询
- 自定义 A/TXT 记录
- 记录导出（CSV）
- 多协议识别（LDAP/RMI）
