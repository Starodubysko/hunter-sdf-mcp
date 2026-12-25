//! Pure 4x4 matrix math and base64 encoding helpers for MMB export.

pub(super) const NORM_EPS: f32 = 1.1920929e-7;

pub(super) const MAT4_IDENTITY: [f32; 16] = [
    1.0, 0.0, 0.0, 0.0,
    0.0, 1.0, 0.0, 0.0,
    0.0, 0.0, 1.0, 0.0,
    0.0, 0.0, 0.0, 1.0,
];

// Rotation matrix mapping Snowdrop row-vectors (x, y, z) to (+z, -x, +y).
const SWIZZLE_P: [f32; 16] = [
    0.0, -1.0, 0.0, 0.0,
    0.0,  0.0, 1.0, 0.0,
    1.0,  0.0, 0.0, 0.0,
    0.0,  0.0, 0.0, 1.0,
];

const SWIZZLE_P_T: [f32; 16] = [
     0.0, 0.0, 1.0, 0.0,
    -1.0, 0.0, 0.0, 0.0,
     0.0, 1.0, 0.0, 0.0,
     0.0, 0.0, 0.0, 1.0,
];

pub(super) fn swizzle_bind_matrix(raw: &[f32; 16]) -> [f32; 16] {
    mat4_mul_row(&mat4_mul_row(&SWIZZLE_P_T, raw), &SWIZZLE_P)
}

pub(super) fn mat4_mul_row(a: &[f32; 16], b: &[f32; 16]) -> [f32; 16] {
    let mut out = [0.0f32; 16];
    for r in 0..4 {
        for c in 0..4 {
            out[r * 4 + c] = a[r * 4] * b[c]
                + a[r * 4 + 1] * b[4 + c]
                + a[r * 4 + 2] * b[8 + c]
                + a[r * 4 + 3] * b[12 + c];
        }
    }
    out
}

pub(super) fn decompose_matrix_trs_raw(m: &[f32; 16]) -> ([f32; 3], [f32; 4], [f32; 3]) {
    let translation = [m[12], m[13], m[14]];
    let mut r0 = [m[0], m[1], m[2]];
    let mut r1 = [m[4], m[5], m[6]];
    let mut r2 = [m[8], m[9], m[10]];

    let mut sx = vec3_len(r0);
    let sy = vec3_len(r1);
    let sz = vec3_len(r2);

    if sx > NORM_EPS {
        r0 = [r0[0] / sx, r0[1] / sx, r0[2] / sx];
    } else {
        r0 = [1.0, 0.0, 0.0];
        sx = 1.0;
    }
    if sy > NORM_EPS {
        r1 = [r1[0] / sy, r1[1] / sy, r1[2] / sy];
    } else {
        r1 = [0.0, 1.0, 0.0];
    }
    if sz > NORM_EPS {
        r2 = [r2[0] / sz, r2[1] / sz, r2[2] / sz];
    } else {
        r2 = [0.0, 0.0, 1.0];
    }

    let det = r0[0] * (r1[1] * r2[2] - r1[2] * r2[1])
        - r0[1] * (r1[0] * r2[2] - r1[2] * r2[0])
        + r0[2] * (r1[0] * r2[1] - r1[1] * r2[0]);
    if det < 0.0 {
        sx = -sx;
        r0 = [-r0[0], -r0[1], -r0[2]];
    }

    // Transpose to column-vector rotation so quaternion matches glTF conventions.
    let c00 = r0[0];
    let c01 = r1[0];
    let c02 = r2[0];
    let c10 = r0[1];
    let c11 = r1[1];
    let c12 = r2[1];
    let c20 = r0[2];
    let c21 = r1[2];
    let c22 = r2[2];

    let trace = c00 + c11 + c22;
    let mut q = if trace > 0.0 {
        let s = (trace + 1.0).sqrt() * 2.0;
        [(c21 - c12) / s, (c02 - c20) / s, (c10 - c01) / s, 0.25 * s]
    } else if c00 > c11 && c00 > c22 {
        let s = (1.0 + c00 - c11 - c22).sqrt() * 2.0;
        [0.25 * s, (c01 + c10) / s, (c02 + c20) / s, (c21 - c12) / s]
    } else if c11 > c22 {
        let s = (1.0 + c11 - c00 - c22).sqrt() * 2.0;
        [(c01 + c10) / s, 0.25 * s, (c12 + c21) / s, (c02 - c20) / s]
    } else {
        let s = (1.0 + c22 - c00 - c11).sqrt() * 2.0;
        [(c02 + c20) / s, (c12 + c21) / s, 0.25 * s, (c10 - c01) / s]
    };
    let qlen = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
    if qlen > NORM_EPS {
        for x in &mut q {
            *x /= qlen;
        }
    } else {
        q = [0.0, 0.0, 0.0, 1.0];
    }

    let scale = [
        sx,
        if sy > NORM_EPS { sy } else { 1.0 },
        if sz > NORM_EPS { sz } else { 1.0 },
    ];
    (translation, q, scale)
}

pub(super) fn mat4_invert_affine(m: &[f32; 16]) -> [f32; 16] {
    let a00 = m[0];
    let a01 = m[1];
    let a02 = m[2];
    let a10 = m[4];
    let a11 = m[5];
    let a12 = m[6];
    let a20 = m[8];
    let a21 = m[9];
    let a22 = m[10];

    let c00 = a11 * a22 - a12 * a21;
    let c01 = -(a10 * a22 - a12 * a20);
    let c02 = a10 * a21 - a11 * a20;
    let det = a00 * c00 + a01 * c01 + a02 * c02;
    if det.abs() <= NORM_EPS {
        return MAT4_IDENTITY;
    }
    let inv_det = 1.0 / det;
    let r00 = c00 * inv_det;
    let r01 = (-(a01 * a22 - a02 * a21)) * inv_det;
    let r02 = (a01 * a12 - a02 * a11) * inv_det;
    let r10 = c01 * inv_det;
    let r11 = (a00 * a22 - a02 * a20) * inv_det;
    let r12 = (-(a00 * a12 - a02 * a10)) * inv_det;
    let r20 = c02 * inv_det;
    let r21 = (-(a00 * a21 - a01 * a20)) * inv_det;
    let r22 = (a00 * a11 - a01 * a10) * inv_det;

    let tx = m[12];
    let ty = m[13];
    let tz = m[14];
    let itx = -(tx * r00 + ty * r10 + tz * r20);
    let ity = -(tx * r01 + ty * r11 + tz * r21);
    let itz = -(tx * r02 + ty * r12 + tz * r22);

    [
        r00, r01, r02, 0.0,
        r10, r11, r12, 0.0,
        r20, r21, r22, 0.0,
        itx, ity, itz, 1.0,
    ]
}

fn vec3_len(v: [f32; 3]) -> f32 {
    (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt()
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_swizzle_and_affine_inverse_roundtrip() {
        let mut raw = MAT4_IDENTITY;
        raw[12] = 2.0;
        raw[13] = 3.0;
        raw[14] = 5.0;
        let swiz = swizzle_bind_matrix(&raw);
        let (translation, _, _) = decompose_matrix_trs_raw(&swiz);
        assert!((translation[0] - 5.0).abs() < 1e-6);
        assert!((translation[1] + 2.0).abs() < 1e-6);
        assert!((translation[2] - 3.0).abs() < 1e-6);

        let inv = mat4_invert_affine(&swiz);
        let prod = mat4_mul_row(&swiz, &inv);
        for i in 0..16 {
            assert!(
                (prod[i] - MAT4_IDENTITY[i]).abs() < 1e-5,
                "mismatch at {i}: {}",
                prod[i]
            );
        }
    }

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }
}
