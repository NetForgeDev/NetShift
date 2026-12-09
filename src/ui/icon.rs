use std::fs;
use std::path::Path;

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (pax, pay) = (px - ax, py - ay);
    let (bax, bay) = (bx - ax, by - ay);
    let h = ((pax * bax + pay * bay) / (bax * bax + bay * bay)).clamp(0.0, 1.0);
    (pax - bax * h).hypot(pay - bay * h)
}

fn sample_pixel(u: f32, v: f32) -> [f32; 4] {
    let d_box = sd_rounded_box(u, v, 0.88, 0.88, 0.24);
    if d_box > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }
    let t = ((u + v + 1.76) / 3.52).clamp(0.0, 1.0);
    let (mut r, mut g, mut b) = (15.0 + 18.0 * t, 23.0 + 68.0 * t, 46.0 + 178.0 * t);
    if d_box > -0.05 {
        (r, g, b) = (56.0, 189.0, 248.0);
    }

    let top_arrow = sd_segment(u, v, -0.45, -0.24, 0.45, -0.24)
        .min(sd_segment(u, v, 0.16, -0.48, 0.45, -0.24))
        .min(sd_segment(u, v, 0.16, 0.0, 0.45, -0.24));
    let bot_arrow = sd_segment(u, v, -0.45, 0.24, 0.45, 0.24)
        .min(sd_segment(u, v, -0.16, 0.0, -0.45, 0.24))
        .min(sd_segment(u, v, -0.16, 0.48, -0.45, 0.24));

    if top_arrow < 0.085 {
        return [244.0, 248.0, 255.0, 255.0];
    }
    if bot_arrow < 0.085 {
        return [16.0, 210.0, 145.0, 255.0];
    }
    [r, g, b, 255.0]
}

pub fn render_rgba(size: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    let s = size as f32;
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let u = ((x as f32 + (sx as f32 + 0.5) / 4.0) / s) * 2.0 - 1.0;
                    let v = ((y as f32 + (sy as f32 + 0.5) / 4.0) / s) * 2.0 - 1.0;
                    let c = sample_pixel(u, v);
                    for i in 0..4 { acc[i] += c[i]; }
                }
            }
            for c in acc { out.push((c / 16.0).round().clamp(0.0, 255.0) as u8); }
        }
    }
    out
}

pub fn write_ico(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let sizes: [u32; 4] = [16, 32, 48, 128];
    let mut ico = Vec::new();
    ico.extend_from_slice(&[0, 0, 1, 0]);
    ico.extend_from_slice(&(sizes.len() as u16).to_le_bytes());

    let mut images = Vec::new();
    let mut offset = 6u32 + (sizes.len() as u32) * 16;
    for &sz in &sizes {
        let rgba = render_rgba(sz);
        let mask_stride = sz.div_ceil(32) * 4;
        let mask_bytes = mask_stride * sz;
        let bmp_bytes = 40 + sz * sz * 4 + mask_bytes;

        ico.extend_from_slice(&[sz as u8, sz as u8, 0, 0]);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&bmp_bytes.to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += bmp_bytes;

        let mut img = Vec::with_capacity(bmp_bytes as usize);
        img.extend_from_slice(&40u32.to_le_bytes());
        img.extend_from_slice(&(sz as i32).to_le_bytes());
        img.extend_from_slice(&((sz * 2) as i32).to_le_bytes());
        img.extend_from_slice(&1u16.to_le_bytes());
        img.extend_from_slice(&32u16.to_le_bytes());
        img.extend_from_slice(&0u32.to_le_bytes());
        img.extend_from_slice(&(sz * sz * 4).to_le_bytes());
        img.extend_from_slice(&[0u8; 16]);
        for y in (0..sz).rev() {
            for x in 0..sz {
                let idx = ((y * sz + x) * 4) as usize;
                img.extend_from_slice(&[rgba[idx + 2], rgba[idx + 1], rgba[idx], rgba[idx + 3]]);
            }
        }
        img.resize(bmp_bytes as usize, 0);
        images.push(img);
    }
    for img in images { ico.extend_from_slice(&img); }
    fs::write(path, ico)
}