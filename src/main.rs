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
    extract::{rejection::JsonRejection, ConnectInfo, Form, Path, Query, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode, Uri},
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
    cookie_secure: bool,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn load_config() -> Result<Config, BoxError> {
    let admin_password = env_or("ADMIN_PASSWORD", "");
    if admin_password.is_empty() || admin_password == "change-me" {
        return Err("必须设置 ADMIN_PASSWORD，且不能使用模板密码 change-me".into());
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
        cookie_secure: env_or("COOKIE_SECURE", "false").parse()?,
    })
}

/// 首次启动初始化：确保 .env.example 模板存在；没有 .env 时提醒用户复制配置
fn ensure_env_example() -> Result<(), BoxError> {
    // 模板缺失时自动生成（内容内嵌自仓库 .env.example，保持一致）
    if !std::path::Path::new(".env.example").exists() {
        std::fs::write(".env.example", ENV_EXAMPLE)?;
        println!("[init] 已生成配置模板 .env.example");
    }
    // 容器可直接通过环境变量配置，无需额外挂载 .env。
    if !std::path::Path::new(".env").exists() && std::env::var("ADMIN_PASSWORD").is_err() {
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
    cookie_secure: bool,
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
        map.retain(|_, q| {
            q.retain(|t| now - *t < LOGIN_WINDOW_SECS);
            !q.is_empty()
        });
        if map.len() >= 4096 && !map.contains_key(&ip) {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied())
                .map(|(ip, _)| *ip)
            {
                map.remove(&oldest);
            }
        }
        let q = map.entry(ip).or_default();
        if q.len() < LOGIN_MAX_FAILURES {
            q.push_back(now);
        }
    }

    fn clear(&self, ip: IpAddr) {
        self.failures.lock().unwrap().remove(&ip);
    }
}

static LOGIN_HASH_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

static LOGIN_LIMITER: LazyLock<LoginLimiter> = LazyLock::new(LoginLimiter::new);

/// 用户 token 校验（verifyToken / POST /）失败限流：参数与登录限流一致，实例独立
static TOKEN_LIMITER: LazyLock<LoginLimiter> = LazyLock::new(LoginLimiter::new);

/// 用于抹平「用户名不存在时跳过 argon2」的时序差异，防止枚举管理员用户名
static DUMMY_HASH: LazyLock<String> =
    LazyLock::new(|| hash_password("dnslog-rs-timing-equalizer").unwrap_or_default());

async fn init_db(cfg: &Config) -> Result<SqlitePool, BoxError> {
    let opts = SqliteConnectOptions::from_str(&cfg.database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;
    sqlx::raw_sql(SCHEMA_SQL).execute(&pool).await?;

    // 数据库和 WAL/SHM 均可能包含 token，启动完成前收紧权限。
    #[cfg(unix)]
    if let Some(path) = db_file_path(&cfg.database_url) {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_os_string();
            file.push(suffix);
            match std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
    }

    // 只在缺列时迁移，其他迁移错误必须阻止启动。
    let has_admin: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'is_admin'",
    )
    .fetch_one(&pool)
    .await?;
    if has_admin == 0 {
        sqlx::query("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
            .execute(&pool)
            .await?;
    }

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
            println!("[init] 已创建管理员 {}", cfg.admin_username);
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
                sqlx::query("UPDATE users SET password_hash = ?, token = ? WHERE id = ?")
                    .bind(&new_hash)
                    .bind(random_hex(16))
                    .bind(id)
                    .execute(&pool)
                    .await?;
                println!("[init] 管理员密码已随配置更新，旧 token 已撤销");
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
    if let Ok(Some((v,))) = sqlx::query_as::<_, (String,)>(
        "SELECT value FROM settings WHERE key = 'admin_path' LIMIT 1",
    )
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
    if let Err(e) = sqlx::query(&sql)
        .bind(user_id)
        .bind(user_id)
        .execute(pool)
        .await
    {
        eprintln!("[http] 清理用户 {user_id} 的旧记录失败: {e}");
    }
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
    qname: String, // lowercase，无末尾点
    qtype: u16,
    question_end: usize, // question 段结束偏移
}

fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = be16(pkt, 2)?;
    if flags & 0xF800 != 0 || be16(pkt, 4)? != 1 {
        return None; // 只接受标准单 question 查询，不处理响应及其他 opcode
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
    if pos - 12 > 255 || be16(pkt, pos + 2)? != 1 {
        return None; // 名称 wire 长度不得超过 255，只处理 IN class
    }
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
        question_end: pos + 4,
    })
}

fn build_reply(pkt: &[u8], q: &DnsQuestion, answer_ip: Ipv4Addr, in_zone: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + 28);
    out.extend_from_slice(&pkt[0..2]); // ID
    let rd = be16(pkt, 2).unwrap_or(0) & 0x0100;
    let flags: u16 = 0x8000 | rd | if in_zone { 0x0400 } else { 5 };
    out.extend_from_slice(&flags.to_be_bytes()); // QR，保留 RD；域内 AA，域外 REFUSED；不声明 RA
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    let an: u16 = if in_zone && q.qtype == 1 { 1 } else { 0 };
    out.extend_from_slice(&an.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT（丢弃 EDNS OPT）
    out.extend_from_slice(&pkt[12..q.question_end]); // 原样回显 question
    if in_zone && q.qtype == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // 名称指针指向偏移 12
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&answer_ip.octets());
    }
    out
}

const DNS_QUEUE_CAPACITY: usize = 4096;
const DNS_BATCH_SIZE: usize = 128;

struct DnsEvent {
    qname: String,
    label: String,
    ip: String,
    created_at: i64,
}

fn dns_event(domain: &str, qname: String, peer: SocketAddr) -> Option<DnsEvent> {
    let prefix = qname.strip_suffix(&format!(".{domain}"))?;
    let label = prefix.rsplit('.').next()?.to_string();
    if label.is_empty() {
        return None;
    }
    Some(DnsEvent {
        qname,
        label,
        ip: peer.ip().to_canonical().to_string(),
        created_at: now_unix(),
    })
}

async fn write_dns_batch(pool: &SqlitePool, batch: &[DnsEvent]) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let mut users = HashMap::new();
    let mut locations = HashMap::new();
    let mut affected = HashSet::new();
    for event in batch {
        let user_id = if let Some(id) = users.get(&event.label) {
            *id
        } else {
            let id: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE subdomain = ?")
                .bind(&event.label)
                .fetch_optional(&mut *tx)
                .await?;
            users.insert(event.label.clone(), id);
            id
        };
        let Some(user_id) = user_id else { continue };
        let location = locations
            .entry(event.ip.clone())
            .or_insert_with(|| ip_location(&event.ip));
        sqlx::query(
            "INSERT INTO records (user_id, type, subdomain, ip, ip_location, request, created_at)
             VALUES (?, 'DNS', ?, ?, ?, '', ?)",
        )
        .bind(user_id)
        .bind(&event.qname)
        .bind(&event.ip)
        .bind(&*location)
        .bind(event.created_at)
        .execute(&mut *tx)
        .await?;
        affected.insert(user_id);
    }
    // 同批次每用户只清理一次，并与写入一同提交。
    for user_id in affected {
        sqlx::query(
            "DELETE FROM records WHERE user_id = ? AND id <=
             (SELECT id FROM records WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)",
        )
        .bind(user_id)
        .bind(user_id)
        .bind(RECORDS_LIMIT)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

async fn dns_writer(pool: SqlitePool, mut rx: tokio::sync::mpsc::Receiver<DnsEvent>) {
    let mut batch = Vec::with_capacity(DNS_BATCH_SIZE);
    while let Some(first) = rx.recv().await {
        batch.push(first);
        // 最多等待 20ms 聚合一批，低流量也及时落库。
        let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
        while batch.len() < DNS_BATCH_SIZE {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(event)) => batch.push(event),
                _ => break,
            }
        }
        if let Err(e) = write_dns_batch(&pool, &batch).await {
            eprintln!("[dns] 批量写入失败，丢弃 {} 条记录: {e}", batch.len());
        }
        batch.clear();
    }
}

async fn run_dns(state: AppState, dns_addr: String) -> Result<(), BoxError> {
    let socket = tokio::net::UdpSocket::bind(&dns_addr).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(DNS_QUEUE_CAPACITY);
    let writer = tokio::spawn(dns_writer(state.pool.clone(), rx));
    println!("[dns] UDP 监听已启动: {dns_addr}");
    let mut buf = vec![0u8; 1500];
    let mut dropped = 0u64;
    let mut reported = 0u64;
    let mut report_tick = tokio::time::interval(Duration::from_secs(5));
    report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let (len, peer) = tokio::select! {
            result = socket.recv_from(&mut buf) => result?,
            _ = report_tick.tick() => {
                if dropped != reported {
                    eprintln!("[dns] 写入队列过载，累计丢弃 {dropped} 条记录（DNS 仍应答）");
                    reported = dropped;
                }
                continue;
            }
        };
        let pkt = &buf[..len];
        let Some(q) = parse_question(pkt) else {
            continue;
        };
        // 接收循环直接应答；数据库写入由单个有界后台任务处理。
        let in_zone = q.qname == *state.domain || q.qname.ends_with(&format!(".{}", state.domain));
        let reply = build_reply(pkt, &q, *state.answer_ip, in_zone);
        let _ = socket.send_to(&reply, peer).await;
        if let Some(event) = dns_event(&state.domain, q.qname, peer) {
            match tx.try_send(event) {
                Ok(()) => (),
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    dropped += 1;
                    if dropped == 1 {
                        eprintln!("[dns] 写入队列已满，累计丢弃 {dropped} 条记录（DNS 仍应答）");
                        reported = dropped;
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return Err(format!("DNS 写入任务已退出: {:?}", writer.await).into());
                }
            }
        }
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
const PAGE_SESSION_LIMIT: usize = 4096;

/// sid -> (token, created_at)；会话有效性跟随 token（用户被删/换 token 即失效）
static PAGE_SESSIONS: LazyLock<Mutex<HashMap<String, (String, i64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn issue_page_session(token: &str) -> String {
    let sid = random_hex(16);
    let mut map = PAGE_SESSIONS.lock().unwrap();
    let now = now_unix();
    // 顺带清理过期会话，防止无界增长
    map.retain(|_, (_, t)| now - *t < PAGE_SESSION_TTL_SECS);
    if map.len() >= PAGE_SESSION_LIMIT {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, (_, created))| *created)
            .map(|(sid, _)| sid.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(sid.clone(), (token.to_string(), now));
    sid
}

fn page_cookie(sid: &str, max_age: i64, secure: bool) -> String {
    format!(
        "dnsid={sid}; Path=/; Max-Age={max_age}; SameSite=Lax; HttpOnly{}",
        if secure { "; Secure" } else { "" }
    )
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(sid) = cookie_value(&headers, "dnsid") {
        PAGE_SESSIONS.lock().unwrap().remove(&sid);
    }
    let mut response = ok_resp(Value::Null).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        page_cookie("", 0, st.cookie_secure).parse().unwrap(),
    );
    response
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
        None => ([(header::CACHE_CONTROL, "no-store")], Html(SHELL_HTML)).into_response(),
    }
}

/// 登录 CSRF 防护：现代浏览器跨站表单必带 `Sec-Fetch-Site: cross-site`，命中即拒绝。
/// 刻意不比较 Host/Origin，兼容反代改写 Host 的部署；旧浏览器不带该头时放行
/// （登录 CSRF 影响=证据污染，非凭据窃取，fail-open 可接受）。
fn is_cross_site_form(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
}

/// 壳页面表单提交入口：POST / 字段 t=token
async fn index_submit(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if is_cross_site_form(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"code": 403, "msg": "cross-site form rejected", "data": null})),
        )
            .into_response();
    }
    let client_ip = peer.ip().to_canonical();
    if TOKEN_LIMITER.blocked(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts, try again later",
        )
            .into_response();
    }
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
        TOKEN_LIMITER.clear(client_ip);
        let sid = issue_page_session(token);
        let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
        if let Ok(val) = page_cookie(&sid, PAGE_SESSION_TTL_SECS, st.cookie_secure).parse() {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
        resp
    } else {
        TOKEN_LIMITER.record_failure(client_ip);
        // 无效：跳回壳页并带错误标记（壳页清存储后重新弹窗）
        (StatusCode::SEE_OTHER, [(header::LOCATION, "/?e")]).into_response()
    }
}

#[derive(Deserialize)]
struct TokenReq {
    token: String,
}

async fn verify_token(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    payload: Result<Json<TokenReq>, JsonRejection>,
) -> Response {
    let client_ip = peer.ip().to_canonical();
    if TOKEN_LIMITER.blocked(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            err_resp(429, "Too many attempts, try again later"),
        )
            .into_response();
    }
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
            TOKEN_LIMITER.clear(client_ip);
            // 校验通过即建立页面会话，后续 GET / 下发完整页面
            let sid = issue_page_session(&req.token);
            let mut resp = ok_resp(json!({
                "subdomain": format!("{}.{}", subdomain, st.domain),
                "token": req.token,
            }))
            .into_response();
            if let Ok(val) = page_cookie(&sid, PAGE_SESSION_TTL_SECS, st.cookie_secure).parse() {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        Ok(None) => {
            TOKEN_LIMITER.record_failure(client_ip);
            // 失败加少量延迟 + 失败计数限流，提高穷举 token 的成本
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
        let row = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT id, username, subdomain FROM users WHERE token = ? LIMIT 1",
        )
        .bind(token)
        .fetch_optional(&st.pool)
        .await;
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                eprintln!("[api] token 鉴权查询失败: {e}");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    err_resp(503, "database unavailable"),
                )
                    .into_response();
            }
        };
        row.map(|(id, username, subdomain)| AuthUser {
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

#[derive(Default, Deserialize)]
struct RecordsQuery {
    after: Option<i64>,
}

// 列表省略报文；旧 getDnsData 接口保持不变。
async fn fetch_record_page(
    pool: &SqlitePool,
    user_id: i64,
    after: Option<i64>,
) -> Result<Value, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let (min_id, max_id): (i64, i64) = sqlx::query_as(
        "SELECT
           COALESCE((SELECT id FROM records WHERE user_id = ? ORDER BY id ASC LIMIT 1), 0),
           COALESCE((SELECT id FROM records WHERE user_id = ? ORDER BY id DESC LIMIT 1), 0)",
    )
    .bind(user_id)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let sql = if after.is_some() {
        "SELECT id, type, subdomain, ip, ip_location, created_at, length(request) > 0
         FROM records WHERE user_id = ? AND id > ? ORDER BY id ASC LIMIT 1000"
    } else {
        "SELECT id, type, subdomain, ip, ip_location, created_at, length(request) > 0
         FROM records WHERE user_id = ? AND id > ? ORDER BY id DESC LIMIT 1000"
    };
    #[allow(clippy::type_complexity)]
    let mut rows: Vec<(i64, String, String, String, String, i64, bool)> = sqlx::query_as(sql)
        .bind(user_id)
        .bind(after.unwrap_or(0).max(0))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    if after.is_none() {
        rows.reverse();
    }
    let cursor = rows
        .last()
        .map(|r| r.0)
        .unwrap_or(after.unwrap_or(0).max(0));
    let records: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, subdomain, ip, location, time, has_request)| {
            json!({"Id": id, "Type": kind, "Subdomain": subdomain,
               "Ipaddress": ip, "IpLocation": location, "Time": time,
               "HasRequest": has_request})
        })
        .collect();
    Ok(
        json!({"records": records, "cursor": cursor, "minId": min_id,
              "hasMore": cursor < max_id}),
    )
}

async fn get_record_page(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<RecordsQuery>,
) -> Json<Value> {
    match fetch_record_page(&st.pool, user.id, query.after).await {
        Ok(page) => ok_resp(page),
        Err(e) => {
            eprintln!("[api] records 查询失败: {e}");
            err_resp(500, "database error")
        }
    }
}

async fn fetch_record_request(
    pool: &SqlitePool,
    user_id: i64,
    id: i64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT request FROM records WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
}

async fn get_record_request(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Response {
    match fetch_record_request(&st.pool, user.id, id).await {
        Ok(Some(request)) => ok_resp(json!({"Id": id, "Request": request})).into_response(),
        Ok(None) => not_found_response(),
        Err(e) => {
            eprintln!("[api] record request 查询失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

async fn get_dns_data_clear(
    State(st): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Json<Value> {
    // 事务内取走并删除，避免间隙中新写入的记录被误删
    let mut tx = match st.pool.begin_with("BEGIN IMMEDIATE").await {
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
    let rows =
        sqlx::query_scalar("SELECT DISTINCT subdomain FROM records WHERE user_id = ? AND type = ?")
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

/// 打点报文脱敏：Cookie 中的 dnsid 页面会话值替换为占位符，其余内容原样保留。
/// 不脱敏时受害者被诱导访问打点路径，浏览器自动携带的会话会落入攻击者日志，
/// 可被重放后从 GET / 换取受害者 API token（会话劫持）。
fn redact_cookie_value(value: &str) -> String {
    value
        .split(';')
        .map(|pair| {
            let pair = pair.trim();
            if pair.starts_with("dnsid=") {
                "dnsid=<redacted>"
            } else {
                pair
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_request(method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> String {
    let mut out = format!(
        "{} {} HTTP/1.1\r\n",
        method.as_str(),
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
    );
    for (name, value) in headers {
        let text = value.to_str().unwrap_or("");
        let text = if name.as_str() == "cookie" {
            redact_cookie_value(text)
        } else {
            text.to_string()
        };
        out.push_str(&format!("{}: {}\r\n", name.as_str(), text));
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

async fn read_capture_body(body: Body) -> Vec<u8> {
    match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, 64 * 1024)).await {
        Ok(Ok(bytes)) => bytes.to_vec(),
        Ok(Err(_)) => b"[body omitted: exceeds 64 KiB or read failed]".to_vec(),
        Err(_) => b"[body omitted: read timed out after 5s]".to_vec(),
    }
}

/// path 首段等于某用户子域名则记录完整请求报文
async fn capture_core(st: &AppState, peer: SocketAddr, parts: Parts, body: Body) {
    let path = parts.uri.path().to_string();
    let segment = path.split('/').nth(1).unwrap_or("").to_ascii_lowercase();

    if let Some(user_id) = user_id_by_subdomain(&st.pool, &segment).await {
        let body = read_capture_body(body).await;
        let dump = format_request(&parts.method, &parts.uri, &parts.headers, &body);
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
    ([(header::CACHE_CONTROL, "no-store")], Html(ADMIN_HTML)).into_response()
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
    let bytes = match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, 64 * 1024)).await
    {
        Ok(Ok(b)) => b,
        _ => return err_resp(400, "Invalid or timed out request body").into_response(),
    };
    let req: AdminLoginReq = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return err_resp(400, "Invalid request body").into_response(),
    };
    if req.username.is_empty() || req.password.is_empty() {
        return err_resp(400, "Username and password must not be empty").into_response();
    }
    let permit = match LOGIN_HASH_SLOTS.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                err_resp(429, "Login busy, try again later"),
            )
                .into_response()
        }
    };
    let row = sqlx::query_as::<_, (i64, String, String, String, String)>(
        "SELECT id, username, password_hash, subdomain, token
         FROM users WHERE username = ? AND is_admin = 1 LIMIT 1",
    )
    .bind(req.username.trim())
    .fetch_optional(&st.pool)
    .await;
    match row {
        Ok(row) => {
            let hash = row.as_ref().map(|r| r.2.clone());
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let hash = hash.as_deref().unwrap_or(&DUMMY_HASH);
                verify_password(hash, &req.password)
            })
            .await;
            let verified = match verified {
                Ok(valid) => valid,
                Err(e) => {
                    eprintln!("[admin] 密码校验任务失败: {e}");
                    return err_resp(500, "login error").into_response();
                }
            };
            if verified {
                if let Some((_id, username, _hash, subdomain, token)) = row {
                    LOGIN_LIMITER.clear(client_ip);
                    return ok_resp(json!({
                        "token": token,
                        "username": username,
                        "subdomain": format!("{}.{}", subdomain, st.domain),
                        "domain": st.domain,
                    }))
                    .into_response();
                }
            }
            LOGIN_LIMITER.record_failure(client_ip);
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
                .map(
                    |(id, username, subdomain, token, is_admin, created_at, record_count)| {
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
                    },
                )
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
    let bytes = match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, 64 * 1024)).await
    {
        Ok(Ok(b)) => b,
        _ => return err_resp(400, "Invalid or timed out request body").into_response(),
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
    if token.len() > 256 || !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return err_resp(
            400,
            "Token must be 1-256 visible ASCII characters without spaces",
        )
        .into_response();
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
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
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
                if user_id_by_subdomain(&st.pool, &label).await.is_none() {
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
    match delete_regular_user(&st.pool, id).await {
        Ok(true) => ok_resp(Value::Null).into_response(),
        Ok(false) => err_resp(400, "Cannot delete this user").into_response(),
        Err(e) => {
            eprintln!("[admin] 删除用户失败: {e}");
            err_resp(500, "database error").into_response()
        }
    }
}

async fn delete_regular_user(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // 条件删除同时完成管理员保护，记录由外键级联删除。
    let result = sqlx::query("DELETE FROM users WHERE id = ? AND is_admin = 0")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

// ---------- 路由与启动 ----------

/// 全局安全响应头：禁止嵌入 iframe（点击劫持），禁 MIME 嗅探
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/records", get(get_record_page))
        .route("/api/records/{id}", get(get_record_request))
        .route("/api/getDnsData", any(get_dns_data))
        .route("/api/clean", any(clean))
        .route("/api/getDnsData_clear", any(get_dns_data_clear))
        .route("/api/verifyDns", any(verify_dns))
        .route("/api/bulkVerifyDns", any(bulk_verify_dns))
        .route("/api/verifyHttp", any(verify_http))
        .route("/api/bulkVerifyHttp", any(bulk_verify_http))
        // route_layer: 不包裹 fallback，保证打点捕获无需鉴权
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let admin_api = Router::new()
        .route(
            "/admin/{path}/api/users",
            get(admin_list_users).post(admin_create_user),
        )
        .route("/admin/{path}/api/users/{id}", delete(admin_delete_user))
        // 管理接口未授权一律 404，与不存在路径混淆
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    Router::new()
        .route("/", get(index).post(index_submit))
        .route("/api/verifyToken", post(verify_token))
        .route("/api/logout", post(logout))
        .route("/admin/{path}", any(admin_page))
        .route("/admin/{path}/api/login", any(admin_login))
        .merge(protected)
        .merge(admin_api)
        .fallback(capture_http)
        .layer(middleware::from_fn(security_headers))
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
        cookie_secure: cfg.cookie_secure,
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
    println!("[http] 用户入口: http://{display_addr}/ （输入 token 访问）");
    println!("[admin] 管理后台: http://{display_addr}/admin/{admin_path}");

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
    use axum::http::HeaderName;

    async fn test_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::from_str("sqlite::memory:")
                    .unwrap()
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql(SCHEMA_SQL).execute(&pool).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO users (id, username, password_hash, subdomain, token, is_admin, created_at)
             VALUES (1, 'admin', '', 'admin', 'admin-token', 1, 0),
                    (2, 'alice', '', 'alice', 'alice-token', 0, 0),
                    (3, 'bob', '', 'bob', 'bob-token', 0, 0);"
        ).execute(&pool).await.unwrap();
        pool
    }

    async fn seed_records(pool: &SqlitePool, user_id: i64, count: i64) {
        sqlx::query(
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < ?)
             INSERT INTO records (user_id, type, subdomain, ip, request, created_at)
             SELECT ?, 'HTTP', '/alice/same', '127.0.0.1', 'large request body', 1 FROM n",
        )
        .bind(count)
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deletion_protects_admin_and_cascades_only_target_user() {
        let pool = test_pool().await;
        for id in 1..=3 {
            seed_records(&pool, id, 1).await;
        }
        assert!(!delete_regular_user(&pool, 1).await.unwrap());
        assert!(!delete_regular_user(&pool, 999).await.unwrap());
        assert!(delete_regular_user(&pool, 2).await.unwrap());
        let remaining: Vec<i64> =
            sqlx::query_scalar("SELECT user_id FROM records ORDER BY user_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec![1, 3]);
    }

    #[tokio::test]
    async fn deletion_rolls_back_when_cascade_fails() {
        let pool = test_pool().await;
        seed_records(&pool, 2, 1).await;
        sqlx::raw_sql("CREATE TRIGGER prevent_delete BEFORE DELETE ON records BEGIN SELECT RAISE(ABORT, 'test failure'); END;")
            .execute(&pool).await.unwrap();
        assert!(delete_regular_user(&pool, 2).await.is_err());
        assert_eq!(user_id_by_subdomain(&pool, "alice").await, Some(2));
        assert_eq!(fetch_records(&pool, 2).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn incremental_pages_are_ordered_isolated_and_omit_bodies() {
        let pool = test_pool().await;
        seed_records(&pool, 2, 1005).await;
        seed_records(&pool, 3, 1).await;
        let first = fetch_record_page(&pool, 2, None).await.unwrap();
        let rows = first["records"].as_array().unwrap();
        assert_eq!(rows.len(), 1000);
        assert_eq!(rows[0]["Id"], 6);
        assert_eq!(first["cursor"], 1005);
        assert_eq!(first["hasMore"], false);
        assert!(rows[0].get("Request").is_none());
        assert_eq!(rows[0]["HasRequest"], true);
        assert_eq!(fetch_record_request(&pool, 3, 6).await.unwrap(), None);
        assert_eq!(
            fetch_record_request(&pool, 2, 6).await.unwrap().as_deref(),
            Some("large request body")
        );
        let older = fetch_record_page(&pool, 2, Some(0)).await.unwrap();
        assert_eq!(older["cursor"], 1000);
        assert_eq!(older["hasMore"], true);
        let rest = fetch_record_page(&pool, 2, Some(1000)).await.unwrap();
        assert_eq!(rest["records"].as_array().unwrap().len(), 5);
        seed_records(&pool, 2, 2).await;
        let next = fetch_record_page(&pool, 2, Some(1005)).await.unwrap();
        assert_eq!(next["records"].as_array().unwrap().len(), 2);
        assert_eq!(next["records"][0]["Id"], 1007);
        assert_eq!(next["cursor"], 1008);
        sqlx::query("DELETE FROM records WHERE user_id = 2 AND id < 1007")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            fetch_record_page(&pool, 2, Some(1008)).await.unwrap()["minId"],
            1007
        );
        sqlx::query("DELETE FROM records WHERE user_id = 2")
            .execute(&pool)
            .await
            .unwrap();
        let empty = fetch_record_page(&pool, 2, Some(1008)).await.unwrap();
        assert_eq!(empty["minId"], 0);
        assert_eq!(empty["cursor"], 1008);
        assert_eq!(empty["hasMore"], false);
    }

    #[tokio::test]
    async fn dns_batch_routes_users_and_enforces_retention() {
        let pool = test_pool().await;
        seed_records(&pool, 2, RECORDS_LIMIT).await;
        let peer = "127.0.0.1:1234".parse().unwrap();
        assert!(dns_event("demo.com", "alice.other.com".into(), peer).is_none());
        assert!(dns_event("demo.com", "demo.com".into(), peer).is_none());
        let names = [
            "one.alice.demo.com",
            "two.alice.demo.com",
            "bob.demo.com",
            "unknown.demo.com",
        ];
        let batch: Vec<_> = names
            .into_iter()
            .map(|name| dns_event("demo.com", name.into(), peer).unwrap())
            .collect();
        write_dns_batch(&pool, &batch).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE user_id = 2")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, RECORDS_LIMIT);
        let records = fetch_records(&pool, 2).await.unwrap();
        assert_eq!(records.last().unwrap()["Subdomain"], "two.alice.demo.com");
        assert_eq!(fetch_records(&pool, 3).await.unwrap().len(), 1);
        assert!(delete_regular_user(&pool, 2).await.unwrap());
        write_dns_batch(&pool, &batch[..2]).await.unwrap();
        assert!(fetch_records(&pool, 2).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn dns_queue_is_bounded_and_writer_drains_on_close() {
        let pool = test_pool().await;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let event = || {
            dns_event(
                "demo.com",
                "alice.demo.com".into(),
                "127.0.0.1:1234".parse().unwrap(),
            )
            .unwrap()
        };
        assert!(tx.try_send(event()).is_ok());
        assert!(matches!(
            tx.try_send(event()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));
        drop(tx);
        dns_writer(pool.clone(), rx).await;
        assert_eq!(fetch_records(&pool, 2).await.unwrap().len(), 1);
    }

    fn dns_packet(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet
    }

    #[test]
    fn dns_replies_are_authoritative_only_inside_zone() {
        let mut packet = dns_packet("Test.Alice.demo.com", 1);
        let q = parse_question(&packet).unwrap();
        assert_eq!(q.qname, "test.alice.demo.com");
        let response = build_reply(&packet, &q, Ipv4Addr::LOCALHOST, true);
        assert_eq!(be16(&response, 2), Some(0x8500)); // AA + RD, no RA
        assert_eq!(be16(&response, 6), Some(1));
        let refused = build_reply(&packet, &q, Ipv4Addr::LOCALHOST, false);
        assert_eq!(be16(&refused, 2), Some(0x8105));
        assert_eq!(be16(&refused, 6), Some(0));
        packet[2] = 0;
        let response = build_reply(&packet, &q, Ipv4Addr::LOCALHOST, true);
        assert_eq!(be16(&response, 2), Some(0x8400)); // RD remains unset
        let aaaa = dns_packet("alice.demo.com", 28);
        let q = parse_question(&aaaa).unwrap();
        assert_eq!(
            be16(&build_reply(&aaaa, &q, Ipv4Addr::LOCALHOST, true), 6),
            Some(0)
        );
    }

    #[test]
    fn dns_parser_rejects_malformed_and_unsupported_questions() {
        let packet = dns_packet("alice.demo.com", 1);
        for len in 0..packet.len() {
            assert!(parse_question(&packet[..len]).is_none());
        }
        for (offset, value) in [(2, 0x80), (2, 0x08), (5, 2), (12, 0xc0)] {
            let mut invalid = packet.clone();
            invalid[offset] = value;
            assert!(parse_question(&invalid).is_none());
        }
        let mut non_in = packet.clone();
        *non_in.last_mut().unwrap() = 3;
        assert!(parse_question(&non_in).is_none());
        let long = dns_packet(&vec!["a".repeat(63); 4].join("."), 1);
        assert!(parse_question(&long).is_none());
    }

    #[tokio::test]
    async fn capture_body_marks_oversize_instead_of_silent_empty_body() {
        assert_eq!(read_capture_body(Body::from("hello")).await, b"hello");
        let oversized = read_capture_body(Body::from(vec![b'a'; 65537])).await;
        assert!(String::from_utf8(oversized)
            .unwrap()
            .contains("body omitted"));
    }

    #[tokio::test]
    async fn logout_revokes_server_session_and_expires_httponly_cookie() {
        let pool = test_pool().await;
        let st = AppState {
            pool: pool.clone(),
            domain: Arc::new("demo.com".into()),
            answer_ip: Arc::new(Ipv4Addr::LOCALHOST),
            admin_path: Arc::new("test".into()),
            cookie_secure: true,
        };
        let sid = issue_page_session("alice-token");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, format!("dnsid={sid}").parse().unwrap());
        assert_eq!(
            page_session_token(&pool, &headers).await.as_deref(),
            Some("alice-token")
        );
        let response = logout(State(st), headers.clone()).await;
        assert!(page_session_token(&pool, &headers).await.is_none());
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        for expected in ["Max-Age=0", "HttpOnly", "SameSite=Lax", "Secure"] {
            assert!(cookie.contains(expected));
        }
    }

    #[tokio::test]
    async fn password_change_rotates_admin_token_and_preserves_records() {
        let directory = std::env::temp_dir().join(format!("dnslog-admin-test-{}", random_hex(8)));
        std::fs::create_dir(&directory).unwrap();
        let mut cfg = Config {
            http_addr: "127.0.0.1:0".into(),
            dns_addr: "127.0.0.1:0".into(),
            domain: "demo.com".into(),
            answer_ip: Ipv4Addr::LOCALHOST,
            admin_username: "admin".into(),
            admin_password: "first-password".into(),
            admin_subdomain: "admin".into(),
            admin_path_override: None,
            database_url: format!("sqlite://{}", directory.join("test.db").display()),
            cookie_secure: false,
        };
        let pool = init_db(&cfg).await.unwrap();
        seed_records(&pool, 1, 1).await;
        let first: String = sqlx::query_scalar("SELECT token FROM users WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        cfg.admin_password = "second-password".into();
        let pool = init_db(&cfg).await.unwrap();
        let (token, hash): (String, String) =
            sqlx::query_as("SELECT token, password_hash FROM users WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_ne!(token, first);
        assert!(verify_password(&hash, "second-password"));
        assert!(!verify_password(&hash, "first-password"));
        assert_eq!(fetch_records(&pool, 1).await.unwrap().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for entry in std::fs::read_dir(&directory).unwrap() {
                assert_eq!(
                    entry.unwrap().metadata().unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        pool.close().await;
        let pool = init_db(&cfg).await.unwrap();
        let unchanged: String = sqlx::query_scalar("SELECT token FROM users WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(unchanged, token);
        pool.close().await;
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn login_limiter_expires_failures_and_caps_each_ip() {
        let limiter = LoginLimiter::new();
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..20 {
            limiter.record_failure(ip);
        }
        assert!(limiter.blocked(ip));
        assert_eq!(
            limiter.failures.lock().unwrap()[&ip].len(),
            LOGIN_MAX_FAILURES
        );
        limiter
            .failures
            .lock()
            .unwrap()
            .insert(ip, VecDeque::from([now_unix() - LOGIN_WINDOW_SECS]));
        assert!(!limiter.blocked(ip));
        limiter.record_failure("127.0.0.2".parse().unwrap());
        assert!(!limiter.failures.lock().unwrap().contains_key(&ip));
    }

    #[test]
    fn region_format_strips_zero_segments() {
        assert_eq!(
            format_region("中国|0|广东省|深圳|电信"),
            "中国 广东省 深圳 电信"
        );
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

    #[test]
    fn capture_dumps_redact_page_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "theme=dark; dnsid=73caf3797b8d053780d01591b2393507; other=1"
                .parse()
                .unwrap(),
        );
        headers.insert(header::USER_AGENT, "curl/8.4".parse().unwrap());
        let dump = format_request(
            &Method::GET,
            &"/attacker/pwn".parse().unwrap(),
            &headers,
            b"",
        );
        assert!(dump.contains("theme=dark; dnsid=<redacted>; other=1"));
        assert!(!dump.contains("73caf379"), "dnsid 值不得落库");
        assert!(dump.contains("curl/8.4"), "其他请求头不受影响");
    }

    #[test]
    fn cross_site_form_posts_are_flagged() {
        assert!(!is_cross_site_form(&HeaderMap::new())); // 非浏览器客户端放行
        let mut same = HeaderMap::new();
        same.insert(
            HeaderName::from_static("sec-fetch-site"),
            "same-origin".parse().unwrap(),
        );
        assert!(!is_cross_site_form(&same));
        let mut cross = HeaderMap::new();
        cross.insert(
            HeaderName::from_static("sec-fetch-site"),
            "Cross-Site".parse().unwrap(),
        );
        assert!(is_cross_site_form(&cross));
    }
}
