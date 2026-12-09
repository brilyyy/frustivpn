//! Monochrome status icons cut from the frustivpn logo: the outer ring plus the crab (its eyes
//! and face stay as holes), so the mark is the real one. State is the opacity: full when
//! connected, lighter while connecting, faint when disconnected, faint and struck through when
//! the daemon is not running. macOS gets black template images (the menu bar recolours them for
//! light/dark); Linux panels are mostly dark, so white there.

use std::sync::OnceLock;

use tray_icon::Icon;

const SIZE: usize = 64;
const LOGO: &[u8] = include_bytes!("../../../assets/logo.png");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Offline,
    Disconnected,
    Connecting,
    Connected,
}

/// Ink coverage 0..=1 of the logo mask, `SIZE` x `SIZE`.
fn mask() -> &'static [f32] {
    static MASK: OnceLock<Vec<f32>> = OnceLock::new();
    MASK.get_or_init(|| {
        let mut dec = png::Decoder::new(std::io::Cursor::new(LOGO));
        dec.set_transformations(png::Transformations::EXPAND);
        let mut r = dec.read_info().expect("logo.png is a valid PNG");
        let mut buf = vec![0; r.output_buffer_size().expect("logo.png size")];
        let info = r.next_frame(&mut buf).expect("logo.png decodes");
        let (w, h) = (info.width as usize, info.height as usize);
        let bpp = info.color_type.samples();
        let (cx, cy, radius) = (w as f32 / 2.0, h as f32 / 2.0, w as f32 * 0.45);
        let ink = |x: usize, y: usize| {
            let p = &buf[(y * w + x) * bpp..][..bpp];
            let (r, g, b) = (i32::from(p[0]), i32::from(p[1]), i32::from(p[2]));
            if bpp == 4 && p[3] < 128 {
                return false;
            }
            let crab = r > 150 && r > b + 20;
            let teal = g > 150 && b > 130 && r < 100;
            let d = ((x as f32 - cx).powi(2) + (y as f32 - cy).powi(2)).sqrt();
            // Only the outer ring of the teal lattice; the inner octagon would be mush at 22 pt.
            crab || (teal && d > radius * 0.86)
        };
        let (bw, bh) = (w / SIZE, h / SIZE);
        let mut out = vec![0.0; SIZE * SIZE];
        for oy in 0..SIZE {
            for ox in 0..SIZE {
                let mut n = 0;
                for y in oy * bh..(oy + 1) * bh {
                    for x in ox * bw..(ox + 1) * bw {
                        n += u32::from(ink(x, y));
                    }
                }
                out[oy * SIZE + ox] = n as f32 / (bw * bh) as f32;
            }
        }
        out
    })
}

fn near_diagonal(x: f32, y: f32) -> f32 {
    // Distance to the line from top-left to bottom-right, in unit coordinates.
    (x - y).abs() / std::f32::consts::SQRT_2
}

pub fn rgba(kind: Kind) -> Vec<u8> {
    let tone = if cfg!(target_os = "macos") { 0 } else { 255 };
    let level = match kind {
        Kind::Connected => 1.0,
        Kind::Connecting => 0.6,
        Kind::Disconnected | Kind::Offline => 0.3,
    };
    let mut out = Vec::with_capacity(SIZE * SIZE * 4);
    for (i, &m) in mask().iter().enumerate() {
        let (x, y) = (
            (i % SIZE) as f32 / SIZE as f32,
            (i / SIZE) as f32 / SIZE as f32,
        );
        let mut a = m * level;
        if kind == Kind::Offline {
            let d = near_diagonal(x, y);
            if d < 0.025 {
                a = 1.0;
            } else if d < 0.06 {
                a = 0.0;
            }
        }
        out.extend_from_slice(&[tone, tone, tone, (a * 255.0).round() as u8]);
    }
    out
}

pub fn icon(kind: Kind) -> Icon {
    Icon::from_rgba(rgba(kind), SIZE as u32, SIZE as u32).expect("icon size matches its buffer")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage(k: Kind) -> u64 {
        rgba(k).chunks(4).map(|p| u64::from(p[3])).sum()
    }

    #[test]
    fn the_logo_survives_the_cut() {
        let m = mask();
        let ink: f32 = m.iter().sum();
        let share = ink / m.len() as f32;
        assert!((0.12..0.6).contains(&share), "ink share {share}");
        // The corners are outside the badge.
        assert_eq!(m[0] + m[SIZE - 1] + m[SIZE * SIZE - 1], 0.0);
    }

    #[test]
    fn opacity_follows_the_state() {
        let (d, c, on) = (
            coverage(Kind::Disconnected),
            coverage(Kind::Connecting),
            coverage(Kind::Connected),
        );
        assert!(d > 0 && c > d && on > c, "{d} {c} {on}");
        assert_ne!(coverage(Kind::Offline), d);
    }
}
