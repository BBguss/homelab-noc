//! Indonesian alert texts, made from the alert code and its values. A code without a text here,
//! or one whose values are missing (an older hub), falls back to the English title and detail.
use noc_domain::event::Fields;

fn gb(bytes: &str) -> Option<String> {
    let v: f64 = bytes.parse().ok()?;
    let g = v / 1_073_741_824.0;
    Some(if g >= 1.0 {
        format!("{g:.1} GB")
    } else {
        format!("{:.0} MB", v / 1_048_576.0)
    })
}

/// `8d`, `30h` (as the rules write an age) in words.
fn age(s: &str) -> String {
    match s.split_at_checked(s.len().saturating_sub(1)) {
        Some((n, "d")) => format!("{n} hari"),
        Some((n, "h")) => format!("{n} jam"),
        _ => s.to_string(),
    }
}

/// Title and detail for `code`; None when they cannot be made.
pub(crate) fn alert(code: &str, p: &Fields) -> Option<(String, String)> {
    let g = |k: &str| p.get(k).map(String::as_str);
    let opt = |k: &str| g(k).unwrap_or("");
    let temp = |what: String| -> Option<(String, String)> {
        Some((
            what,
            format!(
                "{} °C (batas {} / {} °C)",
                g("temp")?,
                g("warn")?,
                g("crit")?
            ),
        ))
    };
    let err = |fallback: &str| match opt("err") {
        "" => fallback.to_string(),
        e => e.to_string(),
    };
    let failed = || match (g("failed"), g("tried")) {
        (Some(f), Some(t)) if t != "1" => format!("{f} dari {t} tujuan gagal"),
        _ => "tidak ada jawaban".to_string(),
    };
    let (title, mut detail) = match code {
        "host.down" => (
            "Agent tidak melapor".to_string(),
            "Host mati, jaringannya putus, atau agent berhenti".to_string(),
        ),
        "hub.link" => (
            format!(
                "{} dari {} host berhenti melapor bersamaan",
                g("n")?,
                g("total")?
            ),
            format!(
                "{}. Periksa dulu koneksi jaringan hub",
                g("hosts")?.replace(',', ", ")
            ),
        ),
        "disk.full" => (
            "Disk / hampir penuh".into(),
            format!("Terpakai {}% (batas {}%)", g("pct")?, g("limit")?),
        ),
        "mount.full" => (
            format!("Disk {} hampir penuh", g("path")?),
            format!("Terpakai {}% (batas {}%)", g("pct")?, g("limit")?),
        ),
        "capacity.soon" => (
            format!("Disk {} diperkirakan segera penuh", g("path")?),
            format!(
                "Penuh dalam sekitar {} hari menurut tren pemakaian",
                g("days")?
            ),
        ),
        "mem.high" => (
            "Memori hampir habis".into(),
            match opt("top") {
                "" => format!("Terpakai {}% (batas {}%)", g("pct")?, g("limit")?),
                top => format!("Terpakai {}% (batas {}%) · {top}", g("pct")?, g("limit")?),
            },
        ),
        "mem.locked" => (
            "Banyak memori terkunci di RAM".into(),
            format!("{}, {}% dari RAM", gb(g("bytes")?)?, g("pct")?),
        ),
        "mem.oom" => (
            "Proses dihentikan karena memori habis".into(),
            g("what")?.into(),
        ),
        "mem.pressure" => ("Sistem kekurangan memori".into(), g("what")?.into()),
        "load.high" => (
            "Beban CPU tinggi".into(),
            format!(
                "Load {} pada {} core (batas {})",
                g("load")?,
                g("cores")?,
                g("limit")?
            ),
        ),
        "wifi.weak" => (
            "Sinyal Wi-Fi lemah".into(),
            format!(
                "{} {} dBm (batas {} dBm)",
                g("iface")?,
                g("dbm")?,
                g("limit")?
            ),
        ),
        "route.none" => (
            "Tidak ada rute default".into(),
            "Host kehilangan jalur ke luar".into(),
        ),
        "units.failed" => (
            match opt("platform") {
                "darwin" | "windows" => format!("{} layanan gagal", g("n")?),
                _ => format!("{} unit systemd gagal", g("n")?),
            },
            g("units")?.into(),
        ),
        "pm2.nopid" => (
            format!("PM2 {} tidak punya proses", g("name")?),
            "Statusnya online, tetapi prosesnya tidak ada".into(),
        ),
        "pm2.stopped" => (
            format!("PM2 {} dihentikan", g("name")?),
            format!("Restart: {}", g("restarts")?),
        ),
        "pm2.waiting" => (
            format!("PM2 {} menunggu restart", g("name")?),
            format!("Restart: {}", g("restarts")?),
        ),
        "pm2.down" => (
            format!("PM2 {} berhenti ({})", g("name")?, g("status")?),
            format!("Restart: {}", g("restarts")?),
        ),
        "ssh.brute" => (
            format!("Percobaan login SSH bertubi-tubi dari {}", g("ip")?),
            format!("{} kali gagal dalam 5 menit", g("n")?),
        ),
        "web.repeat" => (
            format!("Login web berulang: {} dari {}", g("user")?, g("ip")?),
            format!("{} kali dalam 1 jam", g("n")?),
        ),
        "service.flap" => (
            format!("{} berulang kali restart", g("name")?),
            format!("{} restart dalam 1 jam", g("n")?),
        ),
        "gpu.temp" => (
            format!("GPU{} panas", g("gpu")?),
            format!("{} °C (batas {} °C)", g("temp")?, g("limit")?),
        ),
        "gpu.vram" => (
            format!("VRAM GPU{} hampir habis", g("gpu")?),
            format!("Sisa {} dari {}", gb(g("free")?)?, gb(g("total")?)?),
        ),
        "gpu.lost" => (
            format!("GPU {} berhenti merespons", g("bus")?),
            match opt("name") {
                "" => "Nyalakan ulang komputernya".into(),
                n => format!("{n} tidak lagi menjawab driver. Nyalakan ulang komputernya"),
            },
        ),
        "temp.cpu" => temp("CPU panas".into())?,
        "temp.disk" => temp(format!("Disk {} panas", g("name")?))?,
        "reach.internet" => ("Internet putus".into(), failed()),
        "reach.gateway" => (
            format!("Gateway {} tidak terjangkau", g("target")?),
            err("Tidak ada jawaban"),
        ),
        "reach.dns" => ("DNS gagal".into(), failed()),
        "reach.host" => (
            format!("{} tidak terjangkau", g("target")?),
            err("Tidak ada jawaban"),
        ),
        "ctr.stopped" => (
            format!("Container {} berhenti", g("name")?),
            format!("Kode keluar {}", g("exit")?),
        ),
        "ctr.oom" => (
            format!("Container {} dihentikan karena memori habis", g("name")?),
            format!("Kode keluar {}", g("exit")?),
        ),
        "ctr.unhealthy" => (
            format!("Container {} tidak sehat", g("name")?),
            g("status")?.into(),
        ),
        "ctr.restarting" => (
            format!("Container {} terus restart", g("name")?),
            g("status")?.into(),
        ),
        "ctr.mem" => (
            format!("Memori container {} hampir mencapai batas", g("name")?),
            format!("{}% dari batasnya", g("pct")?),
        ),
        "fw.off" => (
            "Firewall mati".into(),
            "Semua port yang terbuka bisa dijangkau dari jaringan".into(),
        ),
        "port.exposed" => (
            format!("{} port terbuka ke internet", g("n")?),
            g("ports")?.into(),
        ),
        "smart.failed" => (
            format!("Disk {} dinyatakan rusak oleh SMART", g("dev")?),
            "Segera salin datanya, lalu ganti disk ini".into(),
        ),
        "smart.sectors" => (
            format!("Disk {} punya sektor rusak", g("dev")?),
            g("what")?.into(),
        ),
        "smart.wear" => (
            format!("SSD {} hampir habis umur pakainya", g("dev")?),
            format!("Umur terpakai {}%", g("n")?),
        ),
        "smart.trend" => (
            format!("Kerusakan disk {} bertambah", g("dev")?),
            g("what")?.into(),
        ),
        "updates.security" => (
            format!("{} pembaruan keamanan tersedia", g("security")?),
            format!("{} paket bisa diperbarui", g("pending")?),
        ),
        "reboot.required" => ("Perlu reboot".into(), opt("pkgs").into()),
        "zpool.bad" => (
            format!("Pool ZFS {} berstatus {}", g("name")?, g("state")?),
            String::new(),
        ),
        "raid.none" => (
            format!("{} tidak punya salinan cadangan", g("name")?),
            format!(
                "{}: satu disk rusak berarti semua datanya hilang. Simpan backup di tempat lain",
                g("level")?
            ),
        ),
        "backup.stale" => (
            format!("Backup {} sudah lama", g("name")?),
            format!(
                "Terakhir {} lalu (batas {})",
                age(g("age")?),
                age(g("limit")?)
            ),
        ),
        "backup.missing" => (
            format!("Backup {} tidak ditemukan", g("name")?),
            String::new(),
        ),
        "cert.expiring" => {
            let (t, d) = (g("target")?, g("days")?);
            if d.starts_with('-') {
                (format!("Sertifikat {t} kedaluwarsa"), String::new())
            } else {
                (
                    format!("Sertifikat {t} segera kedaluwarsa"),
                    format!("Sisa {d} hari"),
                )
            }
        }
        "ups.onbattery" => (
            format!("Listrik padam, UPS {} memakai baterai", g("name")?),
            match opt("pct") {
                "" => String::new(),
                b => format!("Baterai {b}%"),
            },
        ),
        "ups.battery" => (
            format!("Baterai UPS {} hampir habis", g("name")?),
            match opt("pct") {
                "" => String::new(),
                b => format!("Baterai {b}%"),
            },
        ),
        "ups.replace" => (
            format!("Baterai UPS {} perlu diganti", g("name")?),
            String::new(),
        ),
        "vm.nobackup" => (
            format!("{} guest tanpa backup", g("n")?),
            format!(
                "{}: belum ada backup dan tidak ada jadwal backup",
                g("names")?
            ),
        ),
        "vm.stopped" => (
            format!("Guest {} tidak berjalan", g("name")?),
            format!(
                "Status {}, padahal diatur menyala bersama host",
                g("status")?
            ),
        ),
        "vm.neverbackup" => (
            format!("Guest {} belum pernah di-backup", g("name")?),
            "Jadwal backup ada, tetapi belum ada hasilnya".into(),
        ),
        "vm.backup" => (
            format!("Backup guest {} bermasalah", g("name")?),
            match (opt("err"), opt("age")) {
                ("", "") => "Belum pernah ada backup".into(),
                ("", a) => format!("Terakhir {} lalu (batas 7 hari)", age(a)),
                (e, _) => e.into(),
            },
        ),
        "syno.volume" => (
            format!("Volume {} berstatus {}", g("name")?, g("status")?),
            "Periksa Storage Manager".into(),
        ),
        "syno.package" => (
            format!("Paket {} berstatus {}", g("name")?, g("status")?),
            "Paket ini diatur menyala bersama DSM".into(),
        ),
        "syno.backup" => (
            format!("Tugas backup {} bermasalah", g("name")?),
            match (opt("err"), opt("age")) {
                ("", "") => format!("Hasil terakhir: {}", g("result")?),
                ("", a) => format!("Terakhir berhasil {} lalu", age(a)),
                (e, _) => e.into(),
            },
        ),
        "agent.old" => (
            "Agent lebih lama dari hub".into(),
            format!(
                "Agent {}, hub {}. Perbarui agent",
                g("build")?,
                g("hub_build")?
            ),
        ),
        _ => return None,
    };
    if let Some(n) = g("recur") {
        let sep = if detail.is_empty() { "" } else { " · " };
        detail.push_str(&format!("{sep}berulang, {n} kali dalam 24 jam"));
    }
    Some((title, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(kv: &[(&str, &str)]) -> Fields {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn made_from_values_or_not_at_all() {
        let v = p(&[
            ("temp", "88"),
            ("warn", "85"),
            ("crit", "95"),
            ("name", "cpu"),
        ]);
        assert_eq!(
            alert("temp.cpu", &v).unwrap(),
            ("CPU panas".into(), "88 °C (batas 85 / 95 °C)".into())
        );
        assert_eq!(alert("temp.cpu", &p(&[])), None);
        assert_eq!(alert("something.new", &v), None);
        assert_eq!(alert("", &v), None);
        let u = |os| p(&[("n", "1"), ("units", "tunnel"), ("platform", os)]);
        let title = |os| alert("units.failed", &u(os)).unwrap().0;
        assert_eq!(title("darwin"), "1 layanan gagal");
        assert_eq!(title("linux"), "1 unit systemd gagal");
        // `detail` is taken by the event itself; the reason travels as `what`.
        let oom = p(&[("what", "killed db (2.0 GB)"), ("n", "1")]);
        assert_eq!(alert("mem.oom", &oom).unwrap().1, "killed db (2.0 GB)");
        let bare = p(&[("n", "2"), ("names", "web, db")]);
        assert_eq!(
            alert("vm.nobackup", &bare).unwrap().0,
            "2 guest tanpa backup"
        );
        let v = p(&[
            ("name", "nas"),
            ("age", "3d"),
            ("limit", "26h"),
            ("recur", "4"),
        ]);
        assert_eq!(
            alert("backup.stale", &v).unwrap().1,
            "Terakhir 3 hari lalu (batas 26 jam) · berulang, 4 kali dalam 24 jam"
        );
    }
}
