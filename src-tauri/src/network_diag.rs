//! Diagnóstico completo de red: salida a Internet, DNS, latencia (Cloudflare, Google y dtvurquiza.com),
//! IP local, puerta de enlace e interfaces activas con semáforo simple en español.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::net::TcpStream;

use crate::storage;

const TCP_TIMEOUT_SECS: u64 = 3;
const DNS_TIMEOUT_SECS: u64 = 4;

/// Resultado individual de latencia TCP hacia un servidor de referencia.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LatencyTargetResult {
    pub id: String,
    pub name: String,
    pub host: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub level: String,
    pub detail: String,
}

/// Interfaz de red activa detectada en el equipo.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ipv4: Option<String>,
    pub kind: String,
}

/// Informe completo de diagnóstico de red con semáforo simple (*Óptima / Lenta / Sin conexión*).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagReport {
    /// `"emerald"`, `"amber"` o `"rose"`.
    pub level: String,
    /// `"Óptima"`, `"Lenta"` o `"Sin conexión"`.
    pub status_label: String,
    pub headline: String,
    pub summary: String,
    pub internet_connected: bool,
    pub dns_ok: bool,
    pub dns_resolve_ms: Option<u64>,
    pub resolved_dtv_ip: Option<String>,
    pub local_ip: Option<String>,
    pub gateway: Option<String>,
    pub active_interfaces: Vec<NetworkInterfaceInfo>,
    pub targets: Vec<LatencyTargetResult>,
    pub average_latency_ms: Option<u64>,
    pub advice: Vec<String>,
    pub checked_at: String,
}

/// Parsea `/proc/net/route` de Linux para extraer `(interfaz, gateway_ipv4)` de la ruta por defecto (`00000000`).
pub fn parse_linux_proc_route_gateway(content: &str) -> Option<(String, String)> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest_hex = cols[1];
        let gw_hex = cols[2];
        if dest_hex == "00000000" && gw_hex.len() == 8 {
            if let Ok(raw) = u32::from_str_radix(gw_hex, 16) {
                if raw != 0 {
                    // En x86/ARM little-endian `/proc/net/route` almacena bytes en orden inverso respecto a big-endian IPv4.
                    let ip = Ipv4Addr::from(u32::from_le(raw).to_be());
                    return Some((iface.to_string(), ip.to_string()));
                }
            }
        }
    }
    None
}

/// Parsea la salida de `ipconfig` en Windows (español o inglés) para extraer la puerta de enlace IPv4 activa.
pub fn parse_windows_ipconfig_gateway(output: &str) -> Option<String> {
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("puerta de enlace") || lower.contains("default gateway") {
            if let Some((_, val)) = line.split_once(':') {
                let candidate = val.trim();
                if candidate.parse::<Ipv4Addr>().is_ok() {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn detect_local_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let addr = sock.local_addr().ok()?;
    let ip = addr.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

#[cfg(not(target_os = "windows"))]
fn infer_interface_kind(name: &str) -> String {
    let l = name.to_ascii_lowercase();
    if l.starts_with("wl") || l.contains("wi-fi") || l.contains("wifi") || l.contains("wlan") {
        "Wi-Fi".to_string()
    } else if l.starts_with("en") || l.starts_with("eth") || l.contains("ethernet") {
        "Ethernet".to_string()
    } else if l.contains("tun") || l.contains("wg") || l.contains("vpn") {
        "Túnel / VPN".to_string()
    } else {
        "Red activa".to_string()
    }
}

#[cfg(not(target_os = "windows"))]
fn find_ip_binary() -> Option<std::path::PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("ip");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fallback in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"] {
        let p = std::path::Path::new(fallback);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
async fn detect_gateway_and_interfaces() -> (Option<String>, Vec<NetworkInterfaceInfo>) {
    let route_content = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let gw_info = parse_linux_proc_route_gateway(&route_content);
    let gateway = gw_info.as_ref().map(|(_, gw)| gw.clone());

    let mut ipv4_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(ip_bin) = find_ip_binary() {
        let mut cmd = tokio::process::Command::new(&ip_bin);
        cmd.args(["-o", "-4", "addr", "show", "up"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(2), cmd.output()).await {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let iface = parts[1].trim_end_matches(':');
                    if iface == "lo" {
                        continue;
                    }
                    if let Some(idx) = parts.iter().position(|&p| p == "inet") {
                        if let Some(cidr) = parts.get(idx + 1) {
                            let ip = cidr.split('/').next().unwrap_or(cidr).to_string();
                            ipv4_map.insert(iface.to_string(), ip);
                        }
                    }
                }
            }
        }
    }

    let mut interfaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" || name.starts_with("docker") || name.starts_with("veth") {
                continue;
            }
            let oper = std::fs::read_to_string(entry.path().join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let ip = ipv4_map.get(&name).cloned();
            if oper == "up" || ip.is_some() {
                interfaces.push(NetworkInterfaceInfo {
                    kind: infer_interface_kind(&name),
                    name,
                    ipv4: ip,
                });
            }
        }
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    (gateway, interfaces)
}

#[cfg(target_os = "windows")]
async fn detect_gateway_and_interfaces() -> (Option<String>, Vec<NetworkInterfaceInfo>) {
    let mut gateway = None;
    let mut interfaces = Vec::new();

    let mut cmd = tokio::process::Command::new("ipconfig.exe");
    cmd.creation_flags(0x0800_0000);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await {
        let text = String::from_utf8_lossy(&out.stdout);
        gateway = parse_windows_ipconfig_gateway(&text);
    }

    if let Some(local_ip) = detect_local_ip() {
        interfaces.push(NetworkInterfaceInfo {
            name: "Adaptador principal".to_string(),
            ipv4: Some(local_ip),
            kind: "Red activa".to_string(),
        });
    }

    (gateway, interfaces)
}

async fn measure_tcp_latency(id: &str, name: &str, host: &str, addr: SocketAddr) -> LatencyTargetResult {
    let started = Instant::now();
    match tokio::time::timeout(Duration::from_secs(TCP_TIMEOUT_SECS), TcpStream::connect(addr)).await
    {
        Ok(Ok(_stream)) => {
            let ms = started.elapsed().as_millis().max(1) as u64;
            let level = if ms > 150 { "amber" } else { "emerald" };
            LatencyTargetResult {
                id: id.to_string(),
                name: name.to_string(),
                host: host.to_string(),
                reachable: true,
                latency_ms: Some(ms),
                level: level.to_string(),
                detail: format!("Respuesta correcta en {ms} ms"),
            }
        }
        Ok(Err(err)) => LatencyTargetResult {
            id: id.to_string(),
            name: name.to_string(),
            host: host.to_string(),
            reachable: false,
            latency_ms: None,
            level: "rose".to_string(),
            detail: format!("No responde ({err})"),
        },
        Err(_) => LatencyTargetResult {
            id: id.to_string(),
            name: name.to_string(),
            host: host.to_string(),
            reachable: false,
            latency_ms: None,
            level: "rose".to_string(),
            detail: "Tiempo de espera agotado (> 3 s)".to_string(),
        },
    }
}

async fn resolve_dns_host(host_port: &str) -> (bool, Option<u64>, Option<IpAddr>) {
    let started = Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(DNS_TIMEOUT_SECS),
        tokio::net::lookup_host(host_port),
    )
    .await
    {
        Ok(Ok(mut addrs)) => {
            let ms = started.elapsed().as_millis().max(1) as u64;
            let first_ip = addrs
                .find(|a| a.is_ipv4())
                .map(|a| a.ip())
                .or_else(|| None);
            (true, Some(ms), first_ip)
        }
        _ => (false, None, None),
    }
}

/// Clasifica la calidad de red en semáforo simple (*Óptima / Lenta / Sin conexión*) con consejos en español.
pub fn classify_network_status(
    targets: &[LatencyTargetResult],
    dns_ok: bool,
    dns_resolve_ms: Option<u64>,
) -> (String, String, String, String, bool, Option<u64>, Vec<String>) {
    let reachable_latencies: Vec<u64> = targets
        .iter()
        .filter(|t| t.reachable)
        .filter_map(|t| t.latency_ms)
        .collect();
    let reachable_count = targets.iter().filter(|t| t.reachable).count();
    let avg_latency = if reachable_latencies.is_empty() {
        None
    } else {
        Some(reachable_latencies.iter().sum::<u64>() / reachable_latencies.len() as u64)
    };

    if reachable_count == 0 {
        return (
            "rose".to_string(),
            "Sin conexión".to_string(),
            "No se detecta salida a Internet".to_string(),
            "El equipo no consigue alcanzar los servidores externos de comprobación (Cloudflare, Google ni dtvurquiza.com).".to_string(),
            false,
            avg_latency,
            vec![
                "Comprueba que el Wi-Fi esté conectado o que el cable de red Ethernet tenga luz encendida.".to_string(),
                "Reinicia el router durante 30 segundos si otros dispositivos tampoco navegan.".to_string(),
                "Si el icono de red marca triángulo amarillo o modo avión, desactiva el modo avión y reconecta.".to_string(),
            ],
        );
    }

    if !dns_ok {
        return (
            "rose".to_string(),
            "Sin conexión".to_string(),
            "Tienes salida IP pero falla la resolución DNS".to_string(),
            "Tu conexión llega por IP a servidores externos, pero el DNS no traduce nombres de páginas web.".to_string(),
            false,
            avg_latency,
            vec![
                "El servidor DNS de tu router o proveedor no responde correctamente en este momento.".to_string(),
                "Prueba a reiniciar el router o configurar DNS públicos rápidos como 1.1.1.1 (Cloudflare) o 8.8.8.8 (Google).".to_string(),
            ],
        );
    }

    let avg = avg_latency.unwrap_or(0);
    let dns_ms = dns_resolve_ms.unwrap_or(0);
    let partial_drop = reachable_count < targets.len();

    if partial_drop || avg > 140 || dns_ms > 400 {
        let mut advice = Vec::new();
        if partial_drop {
            advice.push(
                "Uno de los destinos externos no respondió; puede haber microcortes o mantenimiento puntual."
                    .to_string(),
            );
        }
        if avg > 140 {
            advice.push(format!(
                "La latencia media es elevada ({avg} ms). Acércate al router Wi-Fi o usa cable Ethernet para mayor estabilidad."
            ));
        }
        if dns_ms > 400 {
            advice.push(format!(
                "La resolución DNS tardó {dns_ms} ms. Cambiar a DNS 1.1.1.1 / 8.8.8.8 puede acelerar la apertura de webs."
            ));
        }
        advice.push(
            "Comprueba si otro dispositivo está realizando descargas pesadas o copias en la nube."
                .to_string(),
        );
        return (
            "amber".to_string(),
            "Lenta".to_string(),
            "Conexión activa pero con latencia o avisos".to_string(),
            format!(
                "Hay acceso a Internet y DNS operativo, aunque la respuesta media ({avg} ms) es mejorable."
            ),
            true,
            avg_latency,
            advice,
        );
    }

    (
        "emerald".to_string(),
        "Óptima".to_string(),
        "Tu conexión a Internet es rápida y estable".to_string(),
        format!(
            "Salida a Internet, resolución DNS ({dns_ms} ms) y latencia media ({avg} ms) en niveles óptimos."
        ),
        true,
        avg_latency,
        vec![
            "Todo funciona correctamente: puedes navegar, descargar firmas de ClamAV y sincronizar con dtvurquiza.com sin cortes."
                .to_string(),
        ],
    )
}

/// Ejecuta el diagnóstico completo de red de forma asíncrona y no intrusiva.
pub async fn run_network_diagnostics() -> NetworkDiagReport {
    let local_ip = detect_local_ip();
    let ((gateway, active_interfaces), (dtv_dns_ok, dtv_dns_ms, dtv_ip), (cf_dns_ok, cf_dns_ms, _)) =
        tokio::join!(
            detect_gateway_and_interfaces(),
            resolve_dns_host("dtvurquiza.com:443"),
            resolve_dns_host("cloudflare.com:443")
        );

    let dns_ok = dtv_dns_ok || cf_dns_ok;
    let dns_resolve_ms = dtv_dns_ms.or(cf_dns_ms);
    let resolved_dtv_ip = dtv_ip.map(|ip| ip.to_string());

    let cf_fut = measure_tcp_latency(
        "cloudflare",
        "Cloudflare DNS",
        "1.1.1.1",
        SocketAddr::from(([1, 1, 1, 1], 443)),
    );
    let google_fut = measure_tcp_latency(
        "google",
        "Google DNS",
        "8.8.8.8",
        SocketAddr::from(([8, 8, 8, 8], 443)),
    );
    let dtv_fut = async {
        if let Some(ip) = dtv_ip {
            measure_tcp_latency(
                "dtvurquiza",
                "DTV Urquiza Web",
                "dtvurquiza.com",
                SocketAddr::new(ip, 443),
            )
            .await
        } else {
            LatencyTargetResult {
                id: "dtvurquiza".to_string(),
                name: "DTV Urquiza Web".to_string(),
                host: "dtvurquiza.com".to_string(),
                reachable: false,
                latency_ms: None,
                level: "rose".to_string(),
                detail: "No se pudo resolver el dominio dtvurquiza.com".to_string(),
            }
        }
    };

    let (cf_res, google_res, dtv_res) = tokio::join!(cf_fut, google_fut, dtv_fut);
    let targets = vec![cf_res, google_res, dtv_res];

    let (level, status_label, headline, summary, internet_connected, average_latency_ms, advice) =
        classify_network_status(&targets, dns_ok, dns_resolve_ms);

    NetworkDiagReport {
        level,
        status_label,
        headline,
        summary,
        internet_connected,
        dns_ok,
        dns_resolve_ms,
        resolved_dtv_ip,
        local_ip,
        gateway,
        active_interfaces,
        targets,
        average_latency_ms,
        advice,
        checked_at: storage::format_timestamp_es(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_net_route_default_gateway() {
        let sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
enp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp3s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let (iface, gw) = parse_linux_proc_route_gateway(sample).expect("parsear gateway");
        assert_eq!(iface, "enp3s0");
        assert_eq!(gw, "192.168.1.1");
    }

    #[test]
    fn parses_windows_ipconfig_gateway_spanish_and_english() {
        let es = "   Puerta de enlace predeterminada . . . . . : 192.168.18.1\r\n";
        assert_eq!(
            parse_windows_ipconfig_gateway(es).as_deref(),
            Some("192.168.18.1")
        );

        let en = "   Default Gateway . . . . . . . . . : 10.0.0.1\r\n";
        assert_eq!(
            parse_windows_ipconfig_gateway(en).as_deref(),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn classifies_optimal_slow_dns_error_and_offline_networks() {
        let optimal_targets = vec![
            LatencyTargetResult {
                id: "cloudflare".to_string(),
                name: "Cloudflare".to_string(),
                host: "1.1.1.1".to_string(),
                reachable: true,
                latency_ms: Some(18),
                level: "emerald".to_string(),
                detail: "ok".to_string(),
            },
            LatencyTargetResult {
                id: "google".to_string(),
                name: "Google".to_string(),
                host: "8.8.8.8".to_string(),
                reachable: true,
                latency_ms: Some(24),
                level: "emerald".to_string(),
                detail: "ok".to_string(),
            },
        ];
        let (lvl, label, _, _, conn, avg, _) =
            classify_network_status(&optimal_targets, true, Some(22));
        assert_eq!(lvl, "emerald");
        assert_eq!(label, "Óptima");
        assert!(conn);
        assert_eq!(avg, Some(21));

        let (_, dns_err_label, _, _, conn_dns, _, advice_dns) =
            classify_network_status(&optimal_targets, false, None);
        assert_eq!(dns_err_label, "Sin conexión");
        assert!(!conn_dns);
        assert!(advice_dns.iter().any(|a| a.contains("DNS")));

        let slow_targets = vec![LatencyTargetResult {
            id: "cloudflare".to_string(),
            name: "Cloudflare".to_string(),
            host: "1.1.1.1".to_string(),
            reachable: true,
            latency_ms: Some(240),
            level: "amber".to_string(),
            detail: "lento".to_string(),
        }];
        let (slow_lvl, slow_label, _, _, _, _, _) =
            classify_network_status(&slow_targets, true, Some(30));
        assert_eq!(slow_lvl, "amber");
        assert_eq!(slow_label, "Lenta");

        let down_targets = vec![LatencyTargetResult {
            id: "cloudflare".to_string(),
            name: "Cloudflare".to_string(),
            host: "1.1.1.1".to_string(),
            reachable: false,
            latency_ms: None,
            level: "rose".to_string(),
            detail: "timeout".to_string(),
        }];
        let (down_lvl, down_label, _, _, down_conn, _, _) =
            classify_network_status(&down_targets, false, None);
        assert_eq!(down_lvl, "rose");
        assert_eq!(down_label, "Sin conexión");
        assert!(!down_conn);
    }
}
