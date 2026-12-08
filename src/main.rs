//! DNSLog-rs: DNSLog 平台
//!
//! - UDP DNS 服务：记录命中主域名的查询，A 查询统一应答 DNS_ANSWER
//! - HTTP 服务：内嵌单页控制台 + API + HTTP 打点捕获（/<子域名>/任意路径）
//! - SQLite 持久化，管理员账号由 .env 首次启动时初始化

use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, SaltString},
    Argon2, PasswordVerifier,
};
use axum::{
    body::{to_bytes, Body},
    extract::{rejection::JsonRejection, ConnectInfo, Form, Path, Request, State},
    http::{header, request::Parts, HeaderMap, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Response},
    routing::{any, delete, get, post},
    Extension, Router,
};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    SqlitePool,
};

type BoxError = Box<dyn Error + Send + Sync>;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const SHELL_HTML: &str = include_str!("../assets/shell.html");
const ADMIN_HTML: &str = include_str!("../assets/admin.html");
const ENV_EXAMPLE: &str = include_str!("../.env.example");

/// ip2region IPv4 离线数据（嵌入二进制，查询归属地不依赖外部 API）
const IP2REGION_XDB: &[u8] = include_bytes!("../data/ip2region_v4.xdb");

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    subdomain     TEXT NOT NULL UNIQUE,
    token         TEXT NOT NULL UNIQUE,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    subdomain   TEXT NOT NULL,
    ip          TEXT NOT NULL,
    ip_location TEXT NOT NULL DEFAULT '',
    request     TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_records_user ON records(user_id, id DESC);
"#;

// ---------- 配置 ----------

struct Config {
    http_addr: String,
    dns_addr: String,
    domain: String,
    answer_ip: Ipv4Addr,
    admin_username: String,
    admin_password: String,
    admin_subdomain: String,
    admin_path_override: Option<String>,
    database_url: String,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn load_config() -> Result<Config, BoxError> {
    let admin_password = env_or("ADMIN_PASSWORD", "");
    if admin_password.is_empty() {
        return Err("必须在 .env 或环境变量中设置 ADMIN_PASSWORD".into());
    }
    Ok(Config {
        http_addr: env_or("HTTP_ADDR", "0.0.0.0:8000"),
        dns_addr: env_or("DNS_ADDR", "0.0.0.0:53"),
        domain: env_or("DNS_DOMAIN", "demo.com")
            .trim()
            .trim_matches('.')
            .to_ascii_lowercase(),
        answer_ip: env_or("DNS_ANSWER", "127.0.0.1").parse()?,
        admin_username: env_or("ADMIN_USERNAME", "admin").to_ascii_lowercase(),
        admin_password,
        admin_subdomain: env_or("ADMIN_SUBDOMAIN", "admin").to_ascii_lowercase(),
        admin_path_override: std::env::var("ADMIN_PATH")
            .ok()
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty()),
        database_url: env_or("DATABASE_URL", "sqlite://dnslog.db"),
    })
}

/// 首次启动初始化：确保 .env.example 模板存在；没有 .env 时提醒用户复制配置
fn ensure_env_example() -> Result<(), BoxError> {
    // 模板缺失时自动生成（内容内嵌自仓库 .env.example，保持一致）
    if !std::path::Path::new(".env.example").exists() {
        std::fs::write(".env.example", ENV_EXAMPLE)?;
        println!("[init] 已生成配置模板 .env.example");
    }
    // 没有 .env 则提示复制后退出，避免用默认值裸跑
    if !std::path::Path::new(".env").exists() {
        eprintln!();
        eprintln!("[init] 未检测到 .env 配置文件：");
        eprintln!("  1. 复制模板:  cp .env.example .env");
        eprintln!("  2. 编辑 .env，设置 ADMIN_PASSWORD（生产环境建议同时修改 DNS_DOMAIN）");
        eprintln!("  3. 重新启动程序");
        std::process::exit(1);
    }
    Ok(())
}

// ---------- IP 归属地（ip2region 离线库） ----------

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_broadcast()
        || ip.is_unspecified()
        // 运营商级 NAT 100.64/10
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
}

/// "国家|区域|省份|城市|ISP" → 去掉 0 段后空格拼接，如 "中国 广东省 深圳 电信"
fn format_region(raw: &str) -> String {
    raw.split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
        .collect::<Vec<_>>()
        .join(" ")
}

/// 查询 IP 归属地。内网地址标记为「内网」，IPv6 暂不查询（返回空，前端显示 —）
fn ip_location(ip: &str) -> String {
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return String::new();
    };
    if is_private_ipv4(addr) {
        return "内网".into();
    }
    match xdb_parse::search_ip(addr, IP2REGION_XDB) {
        Ok(raw) => format_region(raw),
        Err(_) => String::new(),
    }
}

// ---------- 共享状态 ----------

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    domain: Arc<String>,
    answer_ip: Arc<Ipv4Addr>,
    admin_path: Arc<String>, // 管理后台路径（不含前后斜杠）
}

#[derive(Clone)]
struct AuthUser {
    id: i64,
    #[allow(dead_code)]
    username: String,
    #[allow(dead_code)]
    subdomain: String,
    #[allow(dead_code)]
    is_admin: bool,
}

// ---------- 工具 ----------

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// 随机生成一个可用作 DNS label 的子域名
fn random_label() -> String {
    const CHARS: &[u8] = b"abcdefghijkmnprstwxyz23456789";
    let mut buf = [0u8; 6];
    rand::rng().fill_bytes(&mut buf);
    buf.iter()
        .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
        .collect()
}

fn hash_password(password: &str) -> Result<String, BoxError> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt = SaltString::encode_b64(&salt)?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

// ---------- 数据库 ----------

/// 从 DATABASE_URL 提取数据库文件路径（内存库/纯内存参数返回 None）
fn db_file_path(url: &str) -> Option<PathBuf> {
    let p = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let p = p.split('?').next()?.trim();
    if p.is_empty() || p == ":memory:" {
        return None;
    }
    Some(PathBuf::from(p))
}

// ---------- 管理登录限流（每 IP 滑动窗口） ----------

const LOGIN_WINDOW_SECS: i64 = 300; // 5 分钟
const LOGIN_MAX_FAILURES: usize = 10;

struct LoginLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<i64>>>,
}

impl LoginLimiter {
    fn new() -> Self {
        Self {
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn blocked(&self, ip: IpAddr) -> bool {
        let mut map = self.failures.lock().unwrap();
        let now = now_unix();
        if let Some(q) = map.get_mut(&ip) {
            q.retain(|t| now - *t < LOGIN_WINDOW_SECS);
            if q.len() >= LOGIN_MAX_FAILURES {
                return true;
            }
        }
        false
    }

    fn record_failure(&self, ip: IpAddr) {
        let mut map = self.failures.lock().unwrap();
        let now = now_unix();
        let q = map.entry(ip).or_default();
        q.retain(|t| now - *t < LOGIN_WINDOW_SECS);
        q.push_back(now);
    }

    fn clear(&self, ip: IpAddr) {
        self.failures.lock().unwrap().remove(&ip);
    }
}

static LOGIN_LIMITER: LazyLock<LoginLimiter> = LazyLock::new(LoginLimiter::new);

/// 用于抹平「用户名不存在时跳过 argon2」的时序差异，防止枚举管理员用户名
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password("dnslog-rs-timing-equalizer").unwrap_or_default()
});

async fn init_db(cfg: &Config) -> Result<SqlitePool, BoxError> {
    let opts = SqliteConnectOptions::from_str(&cfg.database_url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;
    sqlx::raw_sql(SCHEMA_SQL).execute(&pool).await?;

    // 数据库含密码哈希与 token，收紧文件权限为仅属主可读写
    #[cfg(unix)]
    if let Some(path) = db_file_path(&cfg.database_url) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    // 旧库迁移：补充 is_admin 列（新库已含，重复执行会报错，忽略即可）
    let _ = sqlx::query("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        .execute(&pool)
        .await;

    // 管理员不存在时 seed；存在时把 .env 密码视为唯一事实来源自动同步
    let existing: Option<(i64, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE username = ?")
            .bind(&cfg.admin_username)
            .fetch_optional(&pool)
            .await?;
    match existing {
        None => {
            let hash = hash_password(&cfg.admin_password)?;
            let token = random_hex(16);
            sqlx::query(
                "INSERT INTO users (username, password_hash, subdomain, token, is_admin, created_at)
                 VALUES (?, ?, ?, ?, 1, ?)",
            )
            .bind(&cfg.admin_username)
            .bind(&hash)
            .bind(&cfg.admin_subdomain)
            .bind(&token)
            .bind(now_unix())
            .execute(&pool)
            .await?;
            println!(
                "[init] 已创建管理员 {}，API token: {}",
                cfg.admin_username, token
            );
        }
        Some((id, stored_hash)) => {
            // 保证 .env 对应的管理员始终是 is_admin
            sqlx::query("UPDATE users SET is_admin = 1 WHERE id = ?")
                .bind(id)
                .execute(&pool)
                .await?;
            // .env 密码与库中哈希不一致（如修改过 .env）则自动更新，无需删库
            if !verify_password(&stored_hash, &cfg.admin_password) {
                let new_hash = hash_password(&cfg.admin_password)?;
                sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
                    .bind(&new_hash)
                    .bind(id)
                    .execute(&pool)
                    .await?;
                println!("[init] 管理员密码已随 .env 更新");
            }
        }
    }
    Ok(pool)
}

/// 管理后台路径：.env 设置了 ADMIN_PATH 就用它；否则首次启动随机生成并持久化
async fn resolve_admin_path(
    pool: &SqlitePool,
    override_path: Option<String>,
) -> Result<String, BoxError> {
    if let Some(p) = override_path {
        return Ok(p);
    }
    if let Ok(Some((v,))) =
        sqlx::query_as::<_, (String,)>("SELECT value FROM settings WHERE key = 'admin_path' LIMIT 1")
            .fetch_optional(pool)
            .await
    {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let path = format!("admin-{}", random_hex(8));
    sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_path', ?)")
        .bind(&path)
        .execute(pool)
        .await?;
    Ok(path)
}

/// 用户可运行时增删，归属查询直接走库
async fn user_id_by_subdomain(pool: &SqlitePool, subdomain: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT id FROM users WHERE subdomain = ? LIMIT 1")
        .bind(subdomain)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

/// 每用户只保留最近 RECORDS_LIMIT 条，防止恶意刷查询撑爆数据库
const RECORDS_LIMIT: i64 = 5000;

async fn trim_records(pool: &SqlitePool, user_id: i64) {
    let sql = format!(
        "DELETE FROM records WHERE user_id = ? AND id <= \
         (SELECT id FROM records WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET {RECORDS_LIMIT})"
    );
    let _ = sqlx::query(&sql)
        .bind(user_id)
        .bind(user_id)
        .execute(pool)
        .await;
}

// 字段顺序与 SQL 一致: type, subdomain, ip, ip_location, request, created_at
type RecordRow = (String, String, String, String, String, i64);

async fn fetch_records(pool: &SqlitePool, user_id: i64) -> Result<Vec<Value>, sqlx::Error> {
    // 取最近 1000 条（DESC），再反转为时间正序展示；避免记录多于 1000 时只看到最旧的
    let mut rows = sqlx::query_as::<_, RecordRow>(
        "SELECT type, subdomain, ip, ip_location, request, created_at
         FROM records WHERE user_id = ? ORDER BY id DESC LIMIT 1000",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    rows.reverse();
    Ok(rows
        .into_iter()
        .map(|(kind, subdomain, ip, ip_location, request, time)| {
            // 记录字段 PascalCase，保持 API 兼容
            json!({
                "Type": kind,
                "Subdomain": subdomain,
                "Ipaddress": ip,
                "IpLocation": ip_location,
                "Request": request,
                "Time": time,
            })
        })
        .collect())
}

// ---------- DNS 服务（手写 UDP 报文） ----------

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

struct DnsQuestion {
    qname: String,       // lowercase，无末尾点
    qtype: u16,
    question_end: usize, // question 段结束偏移
}

fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = be16(pkt, 2)?;
    if flags & 0x8000 != 0 {
        return None; // 已是响应包
    }
    if be16(pkt, 4)? == 0 {
        return None; // 无 question
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let n = *pkt.get(pos)? as usize;
        pos += 1;
        if n == 0 {
            break;
        }
        if n & 0xC0 != 0 || n > 63 {
            return None; // 压缩指针 / 非法长度
        }
        let end = pos.checked_add(n)?;
        let label = pkt.get(pos..end)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos = end;
    }
    let qtype = be16(pkt, pos)?;
    if pkt.len() < pos + 4 {
        return None;
    }
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
        question_end: pos + 4,
    })
}

fn build_reply(pkt: &[u8], q: &DnsQuestion, answer_ip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + 28);
    out.extend_from_slice(&pkt[0..2]); // ID
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR | RD | RA
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    let an: u16 = if q.qtype == 1 { 1 } else { 0 };
    out.extend_from_slice(&an.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT（丢弃 EDNS OPT）
    out.extend_from_slice(&pkt[12..q.question_end]); // 原样回显 question
    if q.qtype == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // 名称指针指向偏移 12
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&answer_ip.octets());
    }
    out
}

async fn record_dns(st: &AppState, qname: &str, peer: SocketAddr) {
    let suffix = format!(".{}", st.domain);
    let Some(prefix) = qname.strip_suffix(&suffix) else {
        return; // 非主域名下的查询，不记录
    };
    if prefix.is_empty() {
        return;
    }
    // domain 前第一级 label 对应用户子域名
    let last = prefix.rsplit('.').next().unwrap_or("");
    let Some(user_id) = user_id_by_subdomain(&st.pool, last).await else {
        return;
    };
    let ip = peer.ip().to_canonical().to_string();
    let location = ip_location(&ip);
    let res = sqlx::query(
        "INSERT INTO records (user_id, type, subdomain, ip, ip_location, request, created_at)
         VALUES (?, 'DNS', ?, ?, ?, '', ?)",
    )
    .bind(user_id)
    .bind(qname)
    .bind(&ip)
    .bind(&location)
    .bind(now_unix())
    .execute(&st.pool)
    .await;
    match res {
        Ok(_) => trim_records(&st.pool, user_id).await,
        Err(e) => eprintln!("[dns] 写入记录失败: {e}"),
    }
}

async fn run_dns(state: AppState, dns_addr: String) -> Result<(), BoxError> {
    let socket = Arc::new(tokio::net::UdpSocket::bind(&dns_addr).await?);
    println!("[dns] UDP 监听已启动: {}", dns_addr);
    let mut buf = vec![0u8; 1500];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let pkt = buf[..len].to_vec();
        let sock = socket.clone();
        let st = state.clone();
        tokio::spawn(async move {
            let Some(q) = parse_question(&pkt) else {
                return;
            };
            // 先应答再落库，避免数据库慢拖住客户端
            let reply = build_reply(&pkt, &q, *st.answer_ip);
            let _ = sock.send_to(&reply, peer).await;
            record_dns(&st, &q.qname, peer).await;
        });
    }
}

// ---------- HTTP API ----------

fn ok_resp(data: Value) -> Json<Value> {
    Json(json!({"code": 200, "msg": "success", "data": data}))
}

fn err_resp(code: u16, msg: &str) -> Json<Value> {
    Json(json!({"code": code, "msg": msg, "data": null}))
}

// ---------- 页面会话：cookie 决定是否下发完整用户页 ----------

const PAGE_SESSION_TTL_SECS: i64 = 7 * 24 * 3600;

/// sid -> (token, created_at)；会话有效性跟随 token（用户被删/换 token 即失效）
static PAGE_SESSIONS: LazyLock<Mutex<HashMap<String, (String, i64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn issue_page_session(token: &str) -> String {
    let sid = random_hex(16);
    let mut map = PAGE_SESSIONS.lock().unwrap();
    let now = now_unix();
    // 顺带清理过期会话，防止无界增长
    map.retain(|_, (_, t)| now - *t < PAGE_SESSION_TTL_SECS);
    map.insert(sid.clone(), (token.to_string(), now));
    sid
}

/// 有效会话返回对应 token（页面注入用），无效返回 None
async fn page_session_token(pool: &SqlitePool, headers: &HeaderMap) -> Option<String> {
    let sid = cookie_value(headers, "dnsid")?;
    let (token, created) = {
        let map = PAGE_SESSIONS.lock().unwrap();
        map.get(&sid).cloned()?
    };
    if now_unix() - created >= PAGE_SESSION_TTL_SECS {
        PAGE_SESSIONS.lock().unwrap().remove(&sid);
        return None;
    }
    // token 仍有效（用户存在）才会话有效
    let valid = sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE token = ? LIMIT 1")
        .bind(&token)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some();
    valid.then_some(token)
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut it = pair.trim().splitn(2, '=');
        if it.next()? == name {
            return it.next().map(str::to_string);
        }
    }
    None
}

/// 把 token 以 JS 字面量安全注入页面（防 </script> 逃逸）
fn inject_boot_token(html: &str, token: &str) -> String {
    let lit = serde_json::to_string(token)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c");
    html.replacen("var BOOT = null;", &format!("var BOOT = {lit};"), 1)
}

async fn index(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // 页面内嵌于二进制，升级后必须看到新版：禁用浏览器缓存
    // 完整页面只对持有效会话者下发（token 随会话注入）；匿名访问只返回无特征的输入壳
    match page_session_token(&st.pool, &headers).await {
        Some(token) => (
            [(header::CACHE_CONTROL, "no-store")],
            Html(inject_boot_token(INDEX_HTML, &token)),
        )
            .into_response(),
        None => (
            [(header::CACHE_CONTROL, "no-store")],
            Html(SHELL_HTML),
        )
            .into_response(),
    }
}

/// 壳页面表单提交入口：POST / 字段 t=token
async fn index_submit(
    State(st): State<AppState>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let token = form.get("t").map(|v| v.trim()).unwrap_or("");
    let valid = !token.is_empty()
        && sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE token = ? LIMIT 1")
            .bind(token)
            .fetch_optional(&st.pool)
            .await
            .ok()
            .flatten()
            .is_some();
    if valid {
        let sid = issue_page_session(token);
        let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
        if let Ok(val) =
            format!("dnsid={sid}; Path=/; Max-Age={PAGE_SESSION_TTL_SECS}; SameSite=Lax").parse()
        {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
        resp
    } else {
        // 无效：跳回壳页并带错误标记（壳页清存储后重新弹窗）
        (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/?e")],
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct TokenReq {
    token: String,
}

async fn verify_token(
    State(st): State<AppState>,
    payload: Result<Json<TokenReq>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(j) => j,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };
    if req.token.is_empty() {
        return err_resp(400, "Token cannot be empty").into_response();
    }
    let row = sqlx::query_as::<_, (String,)>("SELECT subdomain FROM users WHERE token = ? LIMIT 1")
        .bind(&req.token)
        .fetch_optional(&st.pool)
        .await;
    match row {
        Ok(Some((subdomain,))) => {
            // 校验通过即建立页面会话，后续 GET / 下发完整页面
            let sid = issue_page_session(&req.token);
            let mut resp = ok_resp(json!({
                "subdomain": format!("{}.{}", subdomain, st.domain),
                "token": req.token,
            }))
            .into_response();
            if let Ok(val) =
                format!("dnsid={sid}; Path=/; Max-Age={PAGE_SESSION_TTL_SECS}; SameSite=Lax").parse()
            {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        Ok(None) => {
            // 失败加少量延迟，提高穷举 token 的成本
            tokio::time::sleep(Duration::from_millis(150)).await;
            Json(json!({"code": 401, "msg": "Invalid token", "data": null})).into_response()
        }
        Err(e) => {
            eprintln!("[api] verifyToken 查询失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

async fn require_auth(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get("token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth = if token.is_empty() {
        None
    } else {
        sqlx::query_as::<_, (i64, String, String)>(
            "SELECT id, username, subdomain FROM users WHERE token = ? LIMIT 1",
        )
        .bind(token)
        .fetch_optional(&st.pool)
        .await
        .ok()
        .flatten()
        .map(|(id, username, subdomain)| AuthUser {
            id,
            username,
            subdomain,
            is_admin: false,
        })
    };
    match auth {
        Some(user) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        // HTTP 401 + 字符串 code（兼容既有客户端）
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code": "401", "msg": "Invalid token"})),
        )
            .into_response(),
    }
}

async fn get_dns_data(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Json<Value> {
    match fetch_records(&st.pool, user.id).await {
        Ok(list) => ok_resp(Value::Array(list)),
        Err(e) => {
            eprintln!("[api] getDnsData 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

async fn get_dns_data_clear(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Json<Value> {
    // 事务内取走并删除，避免间隙中新写入的记录被误删
    let mut tx = match st.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("[api] getDnsData_clear 开启事务失败: {e}");
            return err_resp(500, "database error");
        }
    };
    let rows = match sqlx::query_as::<_, RecordRow>(
        "SELECT type, subdomain, ip, ip_location, request, created_at
         FROM records WHERE user_id = ? ORDER BY id ASC",
    )
    .bind(user.id)
    .fetch_all(&mut *tx)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            eprintln!("[api] getDnsData_clear 查询失败: {e}");
            return err_resp(500, "database error");
        }
    };
    let deleted = sqlx::query("DELETE FROM records WHERE user_id = ?")
        .bind(user.id)
        .execute(&mut *tx)
        .await;
    if let Err(e) = deleted {
        eprintln!("[api] getDnsData_clear 清理失败: {e}");
        let _ = tx.rollback().await;
        return err_resp(500, "database error");
    }
    if let Err(e) = tx.commit().await {
        eprintln!("[api] getDnsData_clear 提交失败: {e}");
        return err_resp(500, "database error");
    }
    ok_resp(Value::Array(
        rows.into_iter()
            .map(|(kind, subdomain, ip, ip_location, request, time)| {
                json!({
                    "Type": kind,
                    "Subdomain": subdomain,
                    "Ipaddress": ip,
                    "IpLocation": ip_location,
                    "Request": request,
                    "Time": time,
                })
            })
            .collect(),
    ))
}

async fn clean(State(st): State<AppState>, Extension(user): Extension<AuthUser>) -> Json<Value> {
    if let Err(e) = sqlx::query("DELETE FROM records WHERE user_id = ?")
        .bind(user.id)
        .execute(&st.pool)
        .await
    {
        eprintln!("[api] clean 清理失败: {e}");
        return err_resp(500, "database error");
    }
    Json(json!({"code": 200, "msg": "success", "data": null}))
}

#[derive(Deserialize)]
struct QueryReq {
    query: String,
}

async fn verify_dns(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    payload: Result<Json<QueryReq>, JsonRejection>,
) -> Json<Value> {
    let Json(req) = match payload {
        Ok(j) => j,
        Err(_) => return err_resp(400, "Invalid request body"),
    };
    let row = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT subdomain, ip, created_at FROM records
         WHERE user_id = ? AND type = 'DNS' AND subdomain = ? ORDER BY id ASC LIMIT 1",
    )
    .bind(user.id)
    .bind(req.query.trim())
    .fetch_optional(&st.pool)
    .await;
    match row {
        Ok(Some((subdomain, ip, time))) => ok_resp(json!({
            "subdomain": subdomain,
            "ipaddress": ip,
            "time": time,
            "type": "DNS",
        })),
        Ok(None) => Json(json!({"code": 200, "msg": "Not Found", "data": null})),
        Err(e) => {
            eprintln!("[api] verifyDns 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

#[derive(Deserialize)]
struct BulkDnsReq {
    subdomain: Vec<String>,
}

#[derive(Deserialize)]
struct BulkHttpReq {
    query: Vec<String>,
}

async fn distinct_subdomains(
    pool: &SqlitePool,
    user_id: i64,
    record_type: &str,
) -> Result<HashSet<String>, sqlx::Error> {
    let rows = sqlx::query_scalar(
        "SELECT DISTINCT subdomain FROM records WHERE user_id = ? AND type = ?",
    )
    .bind(user_id)
    .bind(record_type)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

fn intersect_unique(input: &[String], set: &HashSet<String>) -> Value {
    let mut seen = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for s in input {
        if set.contains(s) && seen.insert(s.clone()) {
            out.push(s.clone());
        }
    }
    // 空结果序列化为 null（兼容既有客户端）
    if out.is_empty() {
        Value::Null
    } else {
        json!(out)
    }
}

async fn bulk_verify_dns(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    payload: Result<Json<BulkDnsReq>, JsonRejection>,
) -> Json<Value> {
    let Json(req) = match payload {
        Ok(j) => j,
        Err(_) => return err_resp(400, "Invalid request body"),
    };
    match distinct_subdomains(&st.pool, user.id, "DNS").await {
        Ok(set) => ok_resp(intersect_unique(&req.subdomain, &set)),
        Err(e) => {
            eprintln!("[api] bulkVerifyDns 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

async fn verify_http(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    payload: Result<Json<QueryReq>, JsonRejection>,
) -> Json<Value> {
    let Json(req) = match payload {
        Ok(j) => j,
        Err(_) => return err_resp(400, "Invalid request body"),
    };
    let row = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT subdomain, ip, created_at FROM records
         WHERE user_id = ? AND type = 'HTTP' AND subdomain = ? ORDER BY id ASC LIMIT 1",
    )
    .bind(user.id)
    .bind(req.query.trim())
    .fetch_optional(&st.pool)
    .await;
    match row {
        Ok(Some((subdomain, ip, time))) => ok_resp(json!({
            "subdomain": subdomain,
            "ipaddress": ip,
            "time": time,
            "type": "HTTP",
        })),
        Ok(None) => Json(json!({"code": 200, "msg": "Not Found", "data": null})),
        Err(e) => {
            eprintln!("[api] verifyHttp 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

async fn bulk_verify_http(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    payload: Result<Json<BulkHttpReq>, JsonRejection>,
) -> Json<Value> {
    let Json(req) = match payload {
        Ok(j) => j,
        Err(_) => return err_resp(400, "Invalid request body"),
    };
    match distinct_subdomains(&st.pool, user.id, "HTTP").await {
        Ok(set) => ok_resp(intersect_unique(&req.query, &set)),
        Err(e) => {
            eprintln!("[api] bulkVerifyHttp 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

// ---------- HTTP 打点捕获（fallback 与管理后台错误路径共用） ----------

fn format_request(method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> String {
    let mut out = format!(
        "{} {} HTTP/1.1\r\n",
        method.as_str(),
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
    );
    for (name, value) in headers {
        out.push_str(&format!(
            "{}: {}\r\n",
            name.as_str(),
            value.to_str().unwrap_or("")
        ));
    }
    out.push_str("\r\n");
    out.push_str(&String::from_utf8_lossy(body));
    out
}

fn not_found_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "404 Not Found"})),
    )
        .into_response()
}

/// path 首段等于某用户子域名则记录完整请求报文
async fn capture_core(st: &AppState, peer: SocketAddr, parts: Parts, body: Body) {
    let path = parts.uri.path().to_string();
    let segment = path.split('/').nth(1).unwrap_or("").to_ascii_lowercase();

    if let Some(user_id) = user_id_by_subdomain(&st.pool, &segment).await {
        let bytes = to_bytes(body, 64 * 1024).await.unwrap_or_default();
        let dump = format_request(&parts.method, &parts.uri, &parts.headers, &bytes);
        let ip = peer.ip().to_canonical().to_string();
        let location = ip_location(&ip);
        let res = sqlx::query(
            "INSERT INTO records (user_id, type, subdomain, ip, ip_location, request, created_at)
             VALUES (?, 'HTTP', ?, ?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(&path)
        .bind(&ip)
        .bind(&location)
        .bind(&dump)
        .bind(now_unix())
        .execute(&st.pool)
        .await;
        match res {
            Ok(_) => trim_records(&st.pool, user_id).await,
            Err(e) => eprintln!("[http] 写入打点失败: {e}"),
        }
    }
}

async fn capture_http(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    capture_core(&st, peer, parts, body).await;
    // 无论是否命中都返回 404，不暴露打点是否生效
    not_found_response()
}

// ---------- 管理后台（随机/自定义路径，未授权一律 404） ----------

async fn admin_page(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    if path != *st.admin_path {
        let (parts, body) = req.into_parts();
        capture_core(&st, peer, parts, body).await;
        return not_found_response();
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(ADMIN_HTML),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AdminLoginReq {
    username: String,
    password: String,
}

async fn admin_login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    if path != *st.admin_path {
        let (parts, body) = req.into_parts();
        capture_core(&st, peer, parts, body).await;
        return not_found_response();
    }
    let client_ip = peer.ip().to_canonical();
    if LOGIN_LIMITER.blocked(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"code": 429, "msg": "Too many attempts, try again later", "data": null})),
        )
            .into_response();
    }
    let body = req.into_body();
    let bytes = match to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };
    let req: AdminLoginReq = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };
    if req.username.is_empty() || req.password.is_empty() {
        return err_resp(400, "Username and password must not be empty").into_response();
    }
    let row = sqlx::query_as::<_, (i64, String, String, String, String)>(
        "SELECT id, username, password_hash, subdomain, token
         FROM users WHERE username = ? AND is_admin = 1 LIMIT 1",
    )
    .bind(req.username.trim())
    .fetch_optional(&st.pool)
    .await;
    match row {
        Ok(Some((_id, username, hash, subdomain, token)))
            if verify_password(&hash, &req.password) =>
        {
            LOGIN_LIMITER.clear(client_ip);
            ok_resp(json!({
                "token": token,
                "username": username,
                "subdomain": format!("{}.{}", subdomain, st.domain),
                "domain": st.domain,
            }))
            .into_response()
        }
        Ok(row) => {
            // 用户名不存在时同样跑一次 argon2，抹平时序差异防枚举
            if row.is_none() {
                let _ = verify_password(&DUMMY_HASH, &req.password);
            }
            LOGIN_LIMITER.record_failure(client_ip);
            // 失败延迟返回，增加爆破成本
            tokio::time::sleep(Duration::from_millis(300)).await;
            err_resp(401, "Invalid username or password").into_response()
        }
        Err(e) => {
            eprintln!("[admin] login 查询失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

/// 管理接口鉴权：失败与 404 混淆，不暴露管理接口存在
async fn require_admin(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get("token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth = if token.is_empty() {
        None
    } else {
        sqlx::query_as::<_, (i64, String, String)>(
            "SELECT id, username, subdomain FROM users WHERE token = ? AND is_admin = 1 LIMIT 1",
        )
        .bind(token)
        .fetch_optional(&st.pool)
        .await
        .ok()
        .flatten()
        .map(|(id, username, subdomain)| AuthUser {
            id,
            username,
            subdomain,
            is_admin: true,
        })
    };
    match auth {
        Some(user) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        None => not_found_response(),
    }
}

async fn admin_list_users(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(path): Path<String>,
    Extension(_admin): Extension<AuthUser>,
    req: Request,
) -> Response {
    if path != *st.admin_path {
        let (parts, body) = req.into_parts();
        capture_core(&st, peer, parts, body).await;
        return not_found_response();
    }
    // (id, username, subdomain, token, is_admin, created_at, record_count)
    let rows = sqlx::query_as::<_, (i64, String, String, String, i64, i64, i64)>(
        "SELECT u.id, u.username, u.subdomain, u.token, u.is_admin, u.created_at,
                (SELECT COUNT(*) FROM records r WHERE r.user_id = u.id) AS record_count
         FROM users u ORDER BY u.id",
    )
    .fetch_all(&st.pool)
    .await;
    match rows {
        Ok(rows) => ok_resp(Value::Array(
            rows.into_iter()
                .map(|(id, username, subdomain, token, is_admin, created_at, record_count)| {
                    json!({
                        "id": id,
                        "username": username,
                        "subdomain": subdomain,
                        "fqdn": format!("{}.{}", subdomain, st.domain),
                        "token": token,
                        "isAdmin": is_admin == 1,
                        "recordCount": record_count,
                        "createdAt": created_at,
                    })
                })
                .collect(),
        ))
        .into_response(),
        Err(e) => {
            eprintln!("[admin] 用户列表查询失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

#[derive(Deserialize)]
struct CreateUserReq {
    token: String,
    subdomain: Option<String>,
}

async fn admin_create_user(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(path): Path<String>,
    Extension(_admin): Extension<AuthUser>,
    req: Request,
) -> Response {
    if path != *st.admin_path {
        let (parts, body) = req.into_parts();
        capture_core(&st, peer, parts, body).await;
        return not_found_response();
    }
    let body = req.into_body();
    let bytes = match to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };
    let req: CreateUserReq = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };

    // token 由管理员指定，限制长度上限（内容任意）
    let token = req.token.trim().to_string();
    if token.is_empty() {
        return err_resp(400, "Token must not be empty").into_response();
    }
    if token.len() > 256 {
        return err_resp(400, "Token too long (max 256 chars)").into_response();
    }

    // 子域名：单个合法 DNS label，留空则自动生成
    let subdomain = match req
        .subdomain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => {
            let s = s.to_ascii_lowercase();
            let valid = (1..=63).contains(&s.len())
                && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !s.starts_with('-')
                && !s.ends_with('-');
            if !valid {
                return err_resp(400, "Subdomain must be 1-63 chars of a-z/0-9/-").into_response();
            }
            s
        }
        None => {
            let mut label = random_label();
            for _ in 0..5 {
                if user_id_by_subdomain(&st.pool, &label)
                    .await
                    .is_none()
                {
                    break;
                }
                label = random_label();
            }
            label
        }
    };

    // 普通用户 username 与 token 一致（不参与登录）
    let res = sqlx::query(
        "INSERT INTO users (username, password_hash, subdomain, token, is_admin, created_at)
         VALUES (?, '', ?, ?, 0, ?)",
    )
    .bind(&token)
    .bind(&subdomain)
    .bind(&token)
    .bind(now_unix())
    .execute(&st.pool)
    .await;
    match res {
        Ok(r) => ok_resp(json!({
            "id": r.last_insert_rowid(),
            "token": token,
            "subdomain": subdomain,
            "fqdn": format!("{}.{}", subdomain, st.domain),
        }))
        .into_response(),
        Err(_) => err_resp(400, "Token or subdomain already exists").into_response(),
    }
}

async fn admin_delete_user(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((path, id)): Path<(String, i64)>,
    Extension(_admin): Extension<AuthUser>,
    req: Request,
) -> Response {
    if path != *st.admin_path {
        let (parts, body) = req.into_parts();
        capture_core(&st, peer, parts, body).await;
        return not_found_response();
    }
    let _ = sqlx::query("DELETE FROM records WHERE user_id = ?")
        .bind(id)
        .execute(&st.pool)
        .await;
    match sqlx::query("DELETE FROM users WHERE id = ? AND is_admin = 0")
        .bind(id)
        .execute(&st.pool)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => ok_resp(Value::Null).into_response(),
        Ok(_) => err_resp(400, "Cannot delete this user").into_response(),
        Err(e) => {
            eprintln!("[admin] 删除用户失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

// ---------- 路由与启动 ----------

fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/getDnsData", any(get_dns_data))
        .route("/api/clean", any(clean))
        .route("/api/getDnsData_clear", any(get_dns_data_clear))
        .route("/api/verifyDns", any(verify_dns))
        .route("/api/bulkVerifyDns", any(bulk_verify_dns))
        .route("/api/verifyHttp", any(verify_http))
        .route("/api/bulkVerifyHttp", any(bulk_verify_http))
        // route_layer: 不包裹 fallback，保证打点捕获无需鉴权
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    let admin_api = Router::new()
        .route(
            "/admin/{path}/api/users",
            get(admin_list_users).post(admin_create_user),
        )
        .route("/admin/{path}/api/users/{id}", delete(admin_delete_user))
        // 管理接口未授权一律 404，与不存在路径混淆
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin,
        ));

    Router::new()
        .route("/", get(index).post(index_submit))
        .route("/api/verifyToken", post(verify_token))
        .route("/admin/{path}", any(admin_page))
        .route("/admin/{path}/api/login", any(admin_login))
        .merge(protected)
        .merge(admin_api)
        .fallback(capture_http)
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    dotenvy::dotenv().ok();
    ensure_env_example()?;
    let cfg = load_config()?;

    let pool = init_db(&cfg).await?;
    let admin_path = resolve_admin_path(&pool, cfg.admin_path_override.clone()).await?;
    let state = AppState {
        pool,
        domain: Arc::new(cfg.domain.clone()),
        answer_ip: Arc::new(cfg.answer_ip),
        admin_path: Arc::new(admin_path.clone()),
    };

    let dns_state = state.clone();
    let dns_addr = cfg.dns_addr.clone();
    tokio::spawn(async move {
        if let Err(e) = run_dns(dns_state, dns_addr).await {
            eprintln!("[dns] 启动失败: {e}");
            std::process::exit(1);
        }
    });

    let listener = tokio::net::TcpListener::bind(&cfg.http_addr).await?;
    let display_addr = cfg.http_addr.replace("0.0.0.0", "127.0.0.1");
    println!("[http] Web 服务已启动: http://{}", cfg.http_addr);
    println!("[http] 主域名: {}", cfg.domain);
    println!("[http] 用户入口: http://{}/ （输入 token 访问）", display_addr);
    println!("[admin] 管理后台: http://{}/admin/{}", display_addr, admin_path);

    let app = build_router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_format_strips_zero_segments() {
        assert_eq!(format_region("中国|0|广东省|深圳|电信"), "中国 广东省 深圳 电信");
        assert_eq!(format_region("美国|0|0|0|"), "美国");
        assert_eq!(format_region("0|0|0|0|0"), "");
        assert_eq!(format_region(""), "");
    }

    #[test]
    fn private_and_v6_handling() {
        assert_eq!(ip_location("127.0.0.1"), "内网");
        assert_eq!(ip_location("192.168.1.2"), "内网");
        assert_eq!(ip_location("10.0.0.9"), "内网");
        assert_eq!(ip_location("172.16.5.5"), "内网");
        assert_eq!(ip_location("100.100.1.1"), "内网"); // CGNAT
        assert_eq!(ip_location("::1"), ""); // IPv6 暂不查询
    }

    #[test]
    fn public_ip_lookup() {
        let us = ip_location("8.8.8.8");
        assert!(!us.is_empty(), "8.8.8.8 应有归属地, 实际为空");
        let cn = ip_location("114.114.114.114");
        assert!(!cn.is_empty(), "114.114.114.114 应有归属地, 实际为空");
    }
}
