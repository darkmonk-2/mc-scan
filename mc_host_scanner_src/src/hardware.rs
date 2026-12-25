use std::path::PathBuf;
use std::thread;

#[derive(Debug, Clone)]
pub struct HardwareProfile {
    pub cpu_threads: usize,
    pub total_ram_gb: f64,
    pub avail_ram_gb: f64,
    pub bandwidth_mbps: u64,
    pub recommended_ping_workers: usize,
    pub recommended_bots: usize,
    pub max_bots: usize,
    pub prism_detected: bool,
    pub prism_path: Option<String>,
}

pub fn detect_hardware(bandwidth_mbps: u64) -> HardwareProfile {
    let cpu_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let (total_ram_gb, avail_ram_gb) = query_ram_gb();
    let bw = bandwidth_mbps.max(10);

    // Budget per headless Rust bot (bounded 5x5 chunk window, parsed into counters):
    //   RAM: ~6 MB active burst / ~24 MB safe reserve per concurrent bot
    //   Bandwidth: ~1.5-2.5 Mbps initial chunk burst average across staggered joins
    //   CPU: ~12-16 bots per logical thread comfortably for I/O-bound VarInt+zlib decoding
    let bots_by_cpu = (cpu_threads * 16).clamp(8, 512);
    let bots_by_ram = ((avail_ram_gb * 1024.0 * 0.40) / 16.0).floor() as usize;
    let bots_by_bw = ((bw as f64) / 2.0).floor() as usize;

    let max_bots = bots_by_cpu
        .min(bots_by_ram.max(16))
        .min(bots_by_bw.max(16))
        .min(320);

    let recommended_bots = ((max_bots as f64) * 0.50).round() as usize;
    let recommended_bots = recommended_bots.clamp(8, max_bots.max(8));

    let recommended_ping_workers = (cpu_threads * 12).clamp(32, 256);

    let (prism_detected, prism_path) = detect_prism_launcher();

    HardwareProfile {
        cpu_threads,
        total_ram_gb,
        avail_ram_gb,
        bandwidth_mbps: bw,
        recommended_ping_workers,
        recommended_bots,
        max_bots: max_bots.max(8),
        prism_detected,
        prism_path,
    }
}

/// Checks only whether Prism Launcher executable is installed.
/// Never reads, copies, or inspects Prism accounts/tokens.
fn detect_prism_launcher() -> (bool, Option<String>) {
    let mut candidates = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Programs").join("PrismLauncher").join("prismlauncher.exe"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join("PrismLauncher").join("prismlauncher.exe"));
    }
    for path in candidates {
        if path.exists() {
            return (true, Some(path.display().to_string()));
        }
    }
    (false, None)
}

#[cfg(windows)]
fn query_ram_gb() -> (f64, f64) {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        return (16.0, 8.0);
    }
    let gb = 1024.0 * 1024.0 * 1024.0;
    (
        status.ull_total_phys as f64 / gb,
        status.ull_avail_phys as f64 / gb,
    )
}

#[cfg(not(windows))]
fn query_ram_gb() -> (f64, f64) {
    (16.0, 8.0)
}
