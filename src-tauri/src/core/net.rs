//! 零信任网络请求的守卫层：SSRF 防御。
//!
//! # 威胁模型
//!
//! 一个桌面应用往往会"按用户给的地址去请求"——填个订阅链接、贴个图片 URL、导入配置。
//! 如果这个地址由外部内容决定，攻击者就能让它指向应用所在网络里的东西：
//!
//! - `http://127.0.0.1:8080/admin` —— 打本机管理接口
//! - `http://169.254.169.254/latest/meta-data/` —— 读云主机元数据里的临时凭证
//! - `http://10.0.0.5:6379` —— 摸内网 Redis
//! - `https://trusted.example.com@evil.com/` —— 用 userinfo 把真域名藏在 @ 后面骗人眼
//!
//! 只在字符串层面校验域名是不够的，因为解析结果可以是任意 IP。所以判断必须落在 IP 上，
//! 而且要**在建立连接之前**落在 IP 上。
//!
//! # 三层校验
//!
//! 1. **URL 结构**：只认 https，拒 userinfo，端口显式化。
//! 2. **解析结果**：把域名解析成 IP 列表，**任何一个是内网就整体拒绝**。
//!    只检查"第一个"是最常见的漏洞——DNS 轮询或重绑定会让第二次解析返回另一个地址。
//! 3. **重定向**：每一跳重新走一遍 1 和 2，拒绝 https→http 的协议降级。
//!    只校验初始 URL 而放过重定向，等于没校验。
//!
//! # 关于 DNS 重绑定
//!
//! 校验完拿到 IP 之后，**必须用这份 IP 去连接**，不能交给 HTTP 客户端再解析一次。
//! 本模块返回 `Vec<IpAddr>` 就是为了这个目的：调用方应当把 socket 钉死在这些地址上
//! （reqwest 的 `resolve()` / `resolve_to_addrs`，或用 `resolve` 覆写）。
//! 否则校验通过之后的那次重新解析，仍然是可控的。

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

/// IP 的用途分类。名字即结论，比 `is_private` 之类的布尔值好读也好测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Public,
    Unspecified,
    Loopback,
    Private,
    LinkLocal,
    UniqueLocal,
    Cgnat,
    Benchmark,
    Documentation,
    Multicast,
    Broadcast,
    Reserved,
}

impl IpClass {
    /// 只有 Public 允许出站。这是 fail-closed：新增一个没见过的段，默认落在 Public 之外更安全。
    pub fn is_routable(self) -> bool {
        matches!(self, IpClass::Public)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    UnsupportedScheme(String),
    MissingScheme,
    UserInfo,
    EmptyHost,
    BadPort,
    BlockedAddress(IpAddr, IpClass),
    ResolutionFailed(String),
    CrossSchemeDowngrade { to: String },
    TooManyRedirects(u32),
    BodyTooLarge(u64),
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::UnsupportedScheme(scheme) => write!(f, "只允许 https，收到 {scheme}"),
            NetError::MissingScheme => write!(f, "地址缺少协议前缀"),
            NetError::UserInfo => write!(f, "地址包含 userinfo，疑似钓鱼"),
            NetError::EmptyHost => write!(f, "地址缺少主机名"),
            NetError::BadPort => write!(f, "端口不合法"),
            NetError::BlockedAddress(ip, class) => write!(f, "地址 {ip} 属于 {class:?}，禁止访问"),
            NetError::ResolutionFailed(message) => write!(f, "解析失败：{message}"),
            NetError::CrossSchemeDowngrade { to } => write!(f, "拒绝协议降级到 {to}"),
            NetError::TooManyRedirects(hops) => write!(f, "重定向超过 {hops} 跳"),
            NetError::BodyTooLarge(limit) => write!(f, "响应体超过 {limit} 字节"),
        }
    }
}

/// 解析后的目标。端口显式化，避免"默认端口"在不同实现里出现分歧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Target {
    pub fn origin(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

pub const MAX_REDIRECTS: u32 = 5;

/// 结构层校验：只允许 https，拒绝 userinfo，规范化主机名。
pub fn parse_target(raw: &str) -> Result<Target, NetError> {
    let raw = raw.trim();
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(NetError::MissingScheme);
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(NetError::UnsupportedScheme(scheme.to_ascii_lowercase()));
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = &rest[authority_end..];

    if authority.is_empty() {
        return Err(NetError::EmptyHost);
    }
    // https://trusted.example.com@evil.com 这种：浏览器会连 evil.com，人眼只看前半段
    if authority.contains('@') {
        return Err(NetError::UserInfo);
    }

    let (host_raw, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 字面量：[::1]:8443
        let close = stripped.find(']').ok_or(NetError::EmptyHost)?;
        let host = &stripped[..close];
        let tail = &stripped[close + 1..];
        let port = if tail.is_empty() {
            443
        } else {
            let digits = tail.strip_prefix(':').ok_or(NetError::BadPort)?;
            digits.parse::<u16>().map_err(|_| NetError::BadPort)?
        };
        (host, port)
    } else if let Some((host, digits)) = authority.rsplit_once(':') {
        (host, digits.parse::<u16>().map_err(|_| NetError::BadPort)?)
    } else {
        (authority, 443)
    };

    // 末尾的点是合法 FQDN 写法，但会让 allowlist 比较出现两种写法，统一去掉
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(NetError::EmptyHost);
    }

    Ok(Target {
        host,
        port,
        path: path.to_owned(),
    })
}

pub fn classify(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let octets = ip.octets();
    match octets[0] {
        0 => IpClass::Unspecified,
        10 => IpClass::Private,
        100 if (64..=127).contains(&octets[1]) => IpClass::Cgnat,
        127 => IpClass::Loopback,
        // 169.254.169.254 就是公有云元数据服务，SSRF 最经典的目标
        169 if octets[1] == 254 => IpClass::LinkLocal,
        172 if (16..=31).contains(&octets[1]) => IpClass::Private,
        192 if octets[1] == 0 && octets[2] == 2 => IpClass::Documentation,
        192 if octets[1] == 168 => IpClass::Private,
        198 if octets[1] == 18 || octets[1] == 19 => IpClass::Benchmark,
        198 if octets[1] == 51 && octets[2] == 100 => IpClass::Documentation,
        203 if octets[1] == 0 && octets[2] == 113 => IpClass::Documentation,
        224..=239 => IpClass::Multicast,
        255 => IpClass::Broadcast,
        240..=254 => IpClass::Reserved,
        _ => IpClass::Public,
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    // ::ffff:127.0.0.1 是 IPv4 映射地址。只按 v6 规则判断会把它当成公网，
    // 这是绕过 IP 黑名单的老手法，必须先还原成 v4 再判。
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    // NAT64 的 64:ff9b::/96 同理：前缀看着是公网 v6，尾部可以内嵌内网 v4
    let segments = ip.segments();
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6].iter().all(|s| *s == 0) {
        let v4 = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        );
        return classify_v4(v4);
    }

    if ip.is_unspecified() {
        return IpClass::Unspecified;
    }
    if ip.is_loopback() {
        return IpClass::Loopback;
    }
    if (segments[0] & 0xfe00) == 0xfc00 {
        return IpClass::UniqueLocal;
    }
    if (segments[0] & 0xffc0) == 0xfe80 {
        return IpClass::LinkLocal;
    }
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return IpClass::Documentation;
    }
    if (segments[0] & 0xff00) == 0xff00 {
        return IpClass::Multicast;
    }
    IpClass::Public
}

/// 解析抽象。生产用系统解析器，测试用假解析器。
pub trait Resolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        Ok(addrs.into_iter().map(|addr| addr.ip()).collect())
    }
}

/// 解析并校验。**任意一个结果落在非公网段就整体拒绝**。
///
/// 为什么不是"过滤掉坏的、用剩下的好的"：如果域名同时解析到 1.2.3.4 和 10.0.0.5，
/// 说明它本来就不该被信任，挑一个用只是把攻击窗口推迟到下一次解析。
pub fn resolve_and_check<R: Resolver>(
    resolver: &R,
    target: &Target,
) -> Result<Vec<IpAddr>, NetError> {
    let addrs = resolver
        .resolve(&target.host, target.port)
        .map_err(|error| NetError::ResolutionFailed(error.to_string()))?;

    if addrs.is_empty() {
        return Err(NetError::ResolutionFailed("没有任何解析结果".to_owned()));
    }

    for ip in &addrs {
        let class = classify(*ip);
        if !class.is_routable() {
            return Err(NetError::BlockedAddress(*ip, class));
        }
    }
    Ok(addrs)
}

/// 校验一次重定向。每一跳都要调用。
pub fn inspect_redirect(from: &Target, location: &str, hops_used: u32) -> Result<Target, NetError> {
    if hops_used >= MAX_REDIRECTS {
        return Err(NetError::TooManyRedirects(MAX_REDIRECTS));
    }

    let location = location.trim();
    if location.is_empty() {
        return Err(NetError::EmptyHost);
    }

    // 相对跳转：沿用原主机，不构成降级
    if let Some(path) = location.strip_prefix('/') {
        return Ok(Target {
            host: from.host.clone(),
            port: from.port,
            path: format!("/{path}"),
        });
    }
    // 协议相对形式 //host/path
    if let Some(rest) = location.strip_prefix("//") {
        return parse_target(&format!("https://{rest}"));
    }

    if let Some((scheme, _)) = location.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(NetError::CrossSchemeDowngrade {
                to: scheme.to_ascii_lowercase(),
            });
        }
    }

    parse_target(location)
}

/// 限制读取长度的包装器。超过上限直接报错，不做静默截断——
/// 截断会让调用方以为拿到的是完整数据，反而更难排查。
pub struct CappedReader<R> {
    inner: R,
    limit: u64,
    consumed: u64,
}

impl<R: Read> CappedReader<R> {
    pub fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            limit,
            consumed: 0,
        }
    }

    pub fn consumed(&self) -> u64 {
        self.consumed
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.consumed >= self.limit {
            return Err(io::Error::other(format!("响应体超过 {} 字节", self.limit)));
        }
        let remaining = (self.limit - self.consumed) as usize;
        let capacity = remaining.min(buf.len());
        let read = self.inner.read(&mut buf[..capacity])?;
        self.consumed += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeResolver {
        addrs: Vec<IpAddr>,
    }

    impl Resolver for FakeResolver {
        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<IpAddr>> {
            Ok(self.addrs.clone())
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("测试里的 IP 字面量应当合法")
    }

    #[test]
    fn parses_https_target() {
        let target = parse_target("https://Example.COM./a/b?c=1").unwrap();
        assert_eq!(target.host, "example.com"); // 大小写与末尾点都被规范化
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/a/b?c=1");
    }

    #[test]
    fn parses_explicit_port_and_ipv6_literal() {
        assert_eq!(
            parse_target("https://example.com:8443/x").unwrap().port,
            8443
        );
        let v6 = parse_target("https://[::1]:9443/x").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 9443);
    }

    #[test]
    fn rejects_plain_http_and_garbage() {
        assert_eq!(
            parse_target("http://example.com/"),
            Err(NetError::UnsupportedScheme("http".to_owned()))
        );
        assert_eq!(parse_target("example.com/x"), Err(NetError::MissingScheme));
        assert_eq!(parse_target("https://"), Err(NetError::EmptyHost));
        assert_eq!(
            parse_target("https://example.com:notaport/"),
            Err(NetError::BadPort)
        );
    }

    #[test]
    fn rejects_userinfo_trap() {
        // 视觉上像 example.com，实际连的是 evil.com
        assert_eq!(
            parse_target("https://www.example.com@evil.com/"),
            Err(NetError::UserInfo)
        );
    }

    #[test]
    fn classifies_ipv4_ranges() {
        assert_eq!(classify(ip("8.8.8.8")), IpClass::Public);
        assert_eq!(classify(ip("127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify(ip("10.1.2.3")), IpClass::Private);
        assert_eq!(classify(ip("172.16.0.1")), IpClass::Private);
        assert_eq!(classify(ip("172.32.0.1")), IpClass::Public);
        assert_eq!(classify(ip("192.168.1.1")), IpClass::Private);
        assert_eq!(classify(ip("169.254.169.254")), IpClass::LinkLocal);
        assert_eq!(classify(ip("100.64.0.1")), IpClass::Cgnat);
        assert_eq!(classify(ip("0.0.0.0")), IpClass::Unspecified);
        assert_eq!(classify(ip("255.255.255.255")), IpClass::Broadcast);
    }

    #[test]
    fn classifies_ipv6_and_mapped_addresses() {
        assert_eq!(classify(ip("::1")), IpClass::Loopback);
        assert_eq!(classify(ip("fc00::1")), IpClass::UniqueLocal);
        assert_eq!(classify(ip("fe80::1")), IpClass::LinkLocal);
        assert_eq!(classify(ip("2001:4860:4860::8888")), IpClass::Public);
        // 关键：IPv4 映射地址必须还原成 v4 再判，否则 127.0.0.1 会伪装成公网
        assert_eq!(classify(ip("::ffff:127.0.0.1")), IpClass::Loopback);
        // NAT64 同理
        assert_eq!(classify(ip("64:ff9b::a00:1")), IpClass::Private);
    }

    #[test]
    fn accepts_public_resolution() {
        let resolver = FakeResolver {
            addrs: vec![ip("93.184.216.34")],
        };
        let target = parse_target("https://example.com/").unwrap();
        assert_eq!(
            resolve_and_check(&resolver, &target).unwrap(),
            vec![ip("93.184.216.34")]
        );
    }

    #[test]
    fn one_private_address_poisons_the_whole_answer() {
        // DNS 轮询把公网和元数据地址混在一起，是典型的绕过手法
        let resolver = FakeResolver {
            addrs: vec![ip("93.184.216.34"), ip("169.254.169.254")],
        };
        let target = parse_target("https://example.com/").unwrap();
        match resolve_and_check(&resolver, &target) {
            Err(NetError::BlockedAddress(addr, class)) => {
                assert_eq!(addr, ip("169.254.169.254"));
                assert_eq!(class, IpClass::LinkLocal);
            }
            other => panic!("应当整体拒绝，实际 {other:?}"),
        }
    }

    #[test]
    fn empty_resolution_is_an_error_not_a_pass() {
        let resolver = FakeResolver { addrs: vec![] };
        let target = parse_target("https://example.com/").unwrap();
        assert!(matches!(
            resolve_and_check(&resolver, &target),
            Err(NetError::ResolutionFailed(_))
        ));
    }

    #[test]
    fn redirect_downgrade_is_refused() {
        let from = parse_target("https://example.com/").unwrap();
        assert_eq!(
            inspect_redirect(&from, "http://example.com/next", 0),
            Err(NetError::CrossSchemeDowngrade {
                to: "http".to_owned()
            })
        );
    }

    #[test]
    fn redirect_keeps_origin_for_relative_paths() {
        let from = parse_target("https://example.com:8443/a").unwrap();
        let next = inspect_redirect(&from, "/b/c", 0).unwrap();
        assert_eq!(next.host, "example.com");
        assert_eq!(next.port, 8443);
        assert_eq!(next.path, "/b/c");
    }

    #[test]
    fn redirect_chain_is_capped() {
        let from = parse_target("https://example.com/").unwrap();
        assert_eq!(
            inspect_redirect(&from, "https://example.com/again", MAX_REDIRECTS),
            Err(NetError::TooManyRedirects(MAX_REDIRECTS))
        );
    }

    #[test]
    fn redirect_to_userinfo_is_refused() {
        let from = parse_target("https://example.com/").unwrap();
        assert_eq!(
            inspect_redirect(&from, "https://example.com@evil.com/", 0),
            Err(NetError::UserInfo)
        );
    }

    #[test]
    fn capped_reader_refuses_oversized_body() {
        let payload = [b'x'; 64];
        let mut reader = CappedReader::new(&payload[..], 16);
        let mut sink = Vec::new();
        // 读满 16 字节之后就应当报错，而不是继续吞
        let error = loop {
            let mut chunk = [0u8; 8];
            match reader.read(&mut chunk) {
                Ok(0) => panic!("不该正常结束"),
                Ok(n) => sink.extend_from_slice(&chunk[..n]),
                Err(error) => break error,
            }
        };
        assert_eq!(sink.len(), 16);
        assert!(error.to_string().contains("超过 16 字节"));
    }

    #[test]
    fn capped_reader_passes_through_small_body() {
        let payload = b"{\"ok\":true}".to_vec();
        let mut reader = CappedReader::new(&payload[..], 1024);
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        assert_eq!(text, "{\"ok\":true}");
        assert_eq!(reader.consumed(), 11);
    }
}
