/// Linear-space Myers diff algorithm for arbitrary-size files without O(M*N) DP memory blowup.
use std::{borrow::Cow, collections::HashMap};

const MAX_MYERS_D: usize = 16_380; // 2 * 16_380 + 5 = 32_765 isizes (~256 KiB per buffer)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhitespaceMode {
    Exact,
    IgnoreSpaceChange,
    IgnoreAllSpace,
}

pub fn normalize_diff_line_with_mode(s: &str, ignore_case: bool, ws_mode: WhitespaceMode) -> String {
    let mut res = match ws_mode {
        WhitespaceMode::Exact => s.to_string(),
        WhitespaceMode::IgnoreSpaceChange => s.split_whitespace().collect::<Vec<_>>().join(" "),
        WhitespaceMode::IgnoreAllSpace => s.chars().filter(|c| !c.is_whitespace()).collect(),
    };
    if ignore_case {
        res.make_ascii_lowercase();
    }
    res
}

fn intern_lines<'a>(
    lines: &'a [String],
    ignore_case: bool,
    ws_mode: WhitespaceMode,
    map: &mut HashMap<Cow<'a, str>, u32>,
) -> Vec<u32> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let key = if ignore_case || ws_mode != WhitespaceMode::Exact {
            Cow::Owned(normalize_diff_line_with_mode(line, ignore_case, ws_mode))
        } else {
            Cow::Borrowed(line.as_str())
        };
        let next = map.len() as u32;
        out.push(*map.entry(key).or_insert(next));
    }
    out
}

#[cfg(test)]
pub fn compute_diff_ops(
    a: &[String],
    b: &[String],
    ignore_case: bool,
    ignore_ws: bool,
) -> Vec<DiffOp> {
    let ws_mode = if ignore_ws {
        WhitespaceMode::IgnoreSpaceChange
    } else {
        WhitespaceMode::Exact
    };
    compute_diff_ops_with_mode(a, b, ignore_case, ws_mode)
}

pub fn compute_diff_ops_with_mode(
    a: &[String],
    b: &[String],
    ignore_case: bool,
    ws_mode: WhitespaceMode,
) -> Vec<DiffOp> {
    let mut ids: HashMap<Cow<'_, str>, u32> = HashMap::new();
    let na = intern_lines(a, ignore_case, ws_mode, &mut ids);
    let nb = intern_lines(b, ignore_case, ws_mode, &mut ids);

    let mut prefix = 0usize;
    while prefix < na.len() && prefix < nb.len() && na[prefix] == nb[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (na.len() - prefix)
        && suffix < (nb.len() - prefix)
        && na[na.len() - 1 - suffix] == nb[nb.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for k in 0..prefix {
        ops.push(DiffOp::Equal(k, k));
    }

    let mid_a = &na[prefix..na.len() - suffix];
    let mid_b = &nb[prefix..nb.len() - suffix];
    if !mid_a.is_empty() || !mid_b.is_empty() {
        let top_max_d = (mid_a.len() + mid_b.len()).div_ceil(2).min(MAX_MYERS_D);
        let needs_myers = !mid_a.is_empty()
            && !mid_b.is_empty()
            && mid_a.len().saturating_mul(mid_b.len()) > 4096
            && mid_a.len().abs_diff(mid_b.len()) <= 2 * top_max_d;
        let (mut vf, mut vb) = if needs_myers {
            let vec_len = 2 * top_max_d + 5;
            (vec![-1isize; vec_len], vec![-1isize; vec_len])
        } else {
            (Vec::new(), Vec::new())
        };
        myers_hirschberg(
            mid_a,
            mid_b,
            prefix,
            prefix,
            &mut vf,
            &mut vb,
            top_max_d,
            &mut ops,
        );
    }

    for k in 0..suffix {
        ops.push(DiffOp::Equal(na.len() - suffix + k, nb.len() - suffix + k));
    }
    ops
}

#[allow(clippy::too_many_arguments)]
fn myers_hirschberg(
    mut a: &[u32],
    mut b: &[u32],
    mut off_a: usize,
    mut off_b: usize,
    vf: &mut [isize],
    vb: &mut [isize],
    max_d: usize,
    ops: &mut Vec<DiffOp>,
) {
    // Strip common prefix and suffix on every recursive call so middle-snake
    // always operates on trimmed cores (a[0] != b[0] and a[n-1] != b[m-1]).
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        ops.push(DiffOp::Equal(off_a + prefix, off_b + prefix));
        prefix += 1;
    }
    a = &a[prefix..];
    b = &b[prefix..];
    off_a += prefix;
    off_b += prefix;

    let mut suffix = 0usize;
    while suffix < a.len()
        && suffix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mid_n = a.len() - suffix;
    let mid_m = b.len() - suffix;
    let mid_a = &a[..mid_n];
    let mid_b = &b[..mid_m];

    if mid_n == 0 {
        for j in 0..mid_m {
            ops.push(DiffOp::Insert(off_b + j));
        }
    } else if mid_m == 0 {
        for i in 0..mid_n {
            ops.push(DiffOp::Delete(off_a + i));
        }
    } else if mid_n.saturating_mul(mid_m) <= 4096 {
        // Small-slice fast path using compact DP (at most ~4096 cells)
        let mut dp = vec![0usize; (mid_n + 1) * (mid_m + 1)];
        let stride = mid_m + 1;
        for i in (0..mid_n).rev() {
            for j in (0..mid_m).rev() {
                dp[i * stride + j] = if mid_a[i] == mid_b[j] {
                    dp[(i + 1) * stride + j + 1] + 1
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + j + 1])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < mid_n && j < mid_m {
            if mid_a[i] == mid_b[j] {
                ops.push(DiffOp::Equal(off_a + i, off_b + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + j + 1] {
                ops.push(DiffOp::Delete(off_a + i));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(off_b + j));
                j += 1;
            }
        }
        while i < mid_n {
            ops.push(DiffOp::Delete(off_a + i));
            i += 1;
        }
        while j < mid_m {
            ops.push(DiffOp::Insert(off_b + j));
            j += 1;
        }
    } else if let Some((x, y, u, v)) = find_middle_snake(mid_a, mid_b, vf, vb, max_d) {
        // Strict progress guarantee: both subproblems must be strictly smaller than (mid_n, mid_m).
        if (x < mid_n || y < mid_m) && (u > 0 || v > 0) {
            if x > 0 || y > 0 {
                myers_hirschberg(&mid_a[..x], &mid_b[..y], off_a, off_b, vf, vb, max_d, ops);
            }
            let mut sx = x;
            let mut sy = y;
            while sx < u && sy < v {
                ops.push(DiffOp::Equal(off_a + sx, off_b + sy));
                sx += 1;
                sy += 1;
            }
            if u < mid_n || v < mid_m {
                myers_hirschberg(
                    &mid_a[u..],
                    &mid_b[v..],
                    off_a + u,
                    off_b + v,
                    vf,
                    vb,
                    max_d,
                    ops,
                );
            }
        } else {
            for i in 0..mid_n {
                ops.push(DiffOp::Delete(off_a + i));
            }
            for j in 0..mid_m {
                ops.push(DiffOp::Insert(off_b + j));
            }
        }
    } else {
        // Fallback when edit distance exceeds practical Myers bound
        for i in 0..mid_n {
            ops.push(DiffOp::Delete(off_a + i));
        }
        for j in 0..mid_m {
            ops.push(DiffOp::Insert(off_b + j));
        }
    }

    for k in 0..suffix {
        ops.push(DiffOp::Equal(off_a + mid_n + k, off_b + mid_m + k));
    }
}

fn find_middle_snake(
    a: &[u32],
    b: &[u32],
    vf: &mut [isize],
    vb: &mut [isize],
    max_d: usize,
) -> Option<(usize, usize, usize, usize)> {
    let n_usize = a.len();
    let m_usize = b.len();
    let local_max_d = (n_usize + m_usize).div_ceil(2).min(max_d);
    if n_usize.abs_diff(m_usize) > 2 * local_max_d {
        return None;
    }

    let used = 2 * local_max_d + 5;
    if vf.len() < used || vb.len() < used {
        return None;
    }
    vf[..used].fill(-1);
    vb[..used].fill(-1);

    let n = n_usize as isize;
    let m = m_usize as isize;
    let delta = n - m;
    let odd = (delta & 1) != 0;
    let offset = local_max_d + 2;

    vf[offset + 1] = 0;
    vb[offset + 1] = 0;

    for d in 0..=(local_max_d as isize) {
        // Forward pass
        let mut k = -d;
        while k <= d {
            let idx = (offset as isize + k) as usize;
            let x_start = if d == 0 {
                Some(0isize)
            } else {
                let down = (k < d && vf[idx + 1] >= 0)
                    .then(|| {
                        let xd = vf[idx + 1];
                        let yd = xd - k;
                        (xd <= n && yd >= 0 && yd <= m).then_some(xd)
                    })
                    .flatten();
                let right = (k > -d && vf[idx - 1] >= 0)
                    .then(|| {
                        let xr = vf[idx - 1] + 1;
                        let yr = xr - k;
                        (xr <= n && yr >= 0 && yr <= m).then_some(xr)
                    })
                    .flatten();
                match (down, right) {
                    (Some(xd), Some(xr)) => Some(xd.max(xr)),
                    (Some(xd), None) => Some(xd),
                    (None, Some(xr)) => Some(xr),
                    (None, None) => None,
                }
            };
            let Some(mut x) = x_start else {
                vf[idx] = -1;
                k += 2;
                continue;
            };
            let mut y = x - k;
            let start_x = x;
            let start_y = y;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            vf[idx] = x;

            if odd && k >= delta - (d - 1) && k <= delta + (d - 1) {
                let bk = delta - k;
                let b_idx = (offset as isize + bk) as usize;
                if vb[b_idx] >= 0 {
                    let bx = n - vb[b_idx];
                    if x >= bx {
                        let sx = start_x as usize;
                        let sy = start_y as usize;
                        let ex = x as usize;
                        let ey = y as usize;
                        if (sx < n_usize || sy < m_usize) && (ex > 0 || ey > 0) {
                            return Some((sx, sy, ex, ey));
                        }
                    }
                }
            }
            k += 2;
        }

        // Backward pass
        let mut bk = -d;
        while bk <= d {
            let idx = (offset as isize + bk) as usize;
            let bx_start = if d == 0 {
                Some(0isize)
            } else {
                let up = (bk < d && vb[idx + 1] >= 0)
                    .then(|| {
                        let bxd = vb[idx + 1];
                        let byd = bxd - bk;
                        (bxd <= n && byd >= 0 && byd <= m).then_some(bxd)
                    })
                    .flatten();
                let left = (bk > -d && vb[idx - 1] >= 0)
                    .then(|| {
                        let bxr = vb[idx - 1] + 1;
                        let byr = bxr - bk;
                        (bxr <= n && byr >= 0 && byr <= m).then_some(bxr)
                    })
                    .flatten();
                match (up, left) {
                    (Some(bxd), Some(bxr)) => Some(bxd.max(bxr)),
                    (Some(bxd), None) => Some(bxd),
                    (None, Some(bxr)) => Some(bxr),
                    (None, None) => None,
                }
            };
            let Some(mut bx_rev) = bx_start else {
                vb[idx] = -1;
                bk += 2;
                continue;
            };
            let mut by_rev = bx_rev - bk;
            let end_x = n - bx_rev;
            let end_y = m - by_rev;
            while bx_rev < n
                && by_rev < m
                && a[(n - 1 - bx_rev) as usize] == b[(m - 1 - by_rev) as usize]
            {
                bx_rev += 1;
                by_rev += 1;
            }
            vb[idx] = bx_rev;

            if !odd && bk >= -d + delta && bk <= d + delta {
                let fk = delta - bk;
                let f_idx = (offset as isize + fk) as usize;
                let fx = vf[f_idx];
                if fx >= 0 {
                    let x = n - bx_rev;
                    if fx >= x {
                        let y = m - by_rev;
                        let sx = x as usize;
                        let sy = y as usize;
                        let ex = end_x as usize;
                        let ey = end_y as usize;
                        if (sx < n_usize || sy < m_usize) && (ex > 0 || ey > 0) {
                            return Some((sx, sy, ex, ey));
                        }
                    }
                }
            }
            bk += 2;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_ops(a: &[String], b: &[String], ops: &[DiffOp]) -> Vec<String> {
        let mut out = Vec::with_capacity(b.len());
        let mut ai = 0usize;
        let mut bi = 0usize;
        for &op in ops {
            match op {
                DiffOp::Equal(i, j) => {
                    assert_eq!(i, ai, "Equal a index out of order");
                    assert_eq!(j, bi, "Equal b index out of order");
                    assert_eq!(a[i], b[j], "Equal lines mismatch");
                    out.push(a[i].clone());
                    ai += 1;
                    bi += 1;
                }
                DiffOp::Delete(i) => {
                    assert_eq!(i, ai, "Delete index out of order");
                    ai += 1;
                }
                DiffOp::Insert(j) => {
                    assert_eq!(j, bi, "Insert index out of order");
                    out.push(b[j].clone());
                    bi += 1;
                }
            }
        }
        assert_eq!(ai, a.len(), "did not consume all of a");
        assert_eq!(bi, b.len(), "did not consume all of b");
        out
    }

    #[test]
    fn myers_handles_large_files_with_scattered_edits() {
        let a: Vec<String> = (0..1200).map(|i| format!("line_{i:04}")).collect();
        let mut b = a.clone();
        b[100] = "CHANGED_100".to_string();
        b.insert(500, "INSERTED_500".to_string());
        b.remove(900);
        b[1150] = "CHANGED_END".to_string();

        let ops = compute_diff_ops(&a, &b, false, false);
        assert_eq!(apply_ops(&a, &b, &ops), b);
        let dels = ops.iter().filter(|o| matches!(o, DiffOp::Delete(_))).count();
        let ins = ops.iter().filter(|o| matches!(o, DiffOp::Insert(_))).count();
        assert_eq!(dels, 3);
        assert_eq!(ins, 3);
    }

    #[test]
    fn myers_no_stack_overflow_on_repetitive_boundary_shifts() {
        let mut a = vec!["X1".to_string(), "X2".to_string()];
        a.extend(std::iter::repeat_n("A".to_string(), 100));
        a.push("Z".to_string());
        let b: Vec<String> = std::iter::repeat_n("A".to_string(), 101).collect();

        let ops_ab = compute_diff_ops(&a, &b, false, false);
        assert_eq!(apply_ops(&a, &b, &ops_ab), b);

        let ops_ba = compute_diff_ops(&b, &a, false, false);
        assert_eq!(apply_ops(&b, &a, &ops_ba), a);

        // Additional boundary-shift pathologies that previously triggered (n,m,n,m)
        let mut a2 = vec!["X1".to_string(), "X2".to_string()];
        a2.extend(std::iter::repeat_n("A".to_string(), 100));
        a2.push("Z".to_string());
        let b2: Vec<String> = std::iter::repeat_n("A".to_string(), 100).collect();
        assert_eq!(apply_ops(&a2, &b2, &compute_diff_ops(&a2, &b2, false, false)), b2);
        assert_eq!(apply_ops(&b2, &a2, &compute_diff_ops(&b2, &a2, false, false)), a2);

        let mut a3 = vec!["X1".to_string()];
        a3.extend(std::iter::repeat_n("A".to_string(), 100));
        let mut b3: Vec<String> = std::iter::repeat_n("A".to_string(), 100).collect();
        b3.push("Z1".to_string());
        b3.push("Z2".to_string());
        assert_eq!(apply_ops(&a3, &b3, &compute_diff_ops(&a3, &b3, false, false)), b3);
        assert_eq!(apply_ops(&b3, &a3, &compute_diff_ops(&b3, &a3, false, false)), a3);
    }

    #[test]
    fn myers_handles_extreme_aspect_ratios_and_fast_fallback() {
        // Thin/tall matrix > 4096 where d exceeds min(n, m)
        let a_thin: Vec<String> = std::iter::repeat_n("A".to_string(), 5).collect();
        let b_tall: Vec<String> = std::iter::repeat_n("B".to_string(), 1000).collect();
        assert_eq!(
            apply_ops(&a_thin, &b_tall, &compute_diff_ops(&a_thin, &b_tall, false, false)),
            b_tall
        );
        assert_eq!(
            apply_ops(&b_tall, &a_thin, &compute_diff_ops(&b_tall, &a_thin, false, false)),
            a_thin
        );

        let mut b_sandwiched: Vec<String> = std::iter::repeat_n("B".to_string(), 500).collect();
        b_sandwiched.extend(std::iter::repeat_n("A".to_string(), 5));
        b_sandwiched.extend(std::iter::repeat_n("C".to_string(), 500));
        assert_eq!(
            apply_ops(
                &a_thin,
                &b_sandwiched,
                &compute_diff_ops(&a_thin, &b_sandwiched, false, false)
            ),
            b_sandwiched
        );

        // Fast-fallback when |n - m| > 2 * MAX_MYERS_D
        let a_one = vec!["X".to_string()];
        let b_huge: Vec<String> = (0..(2 * MAX_MYERS_D + 500))
            .map(|i| format!("L{i}"))
            .collect();
        assert_eq!(
            apply_ops(&a_one, &b_huge, &compute_diff_ops(&a_one, &b_huge, false, false)),
            b_huge
        );
        assert_eq!(
            apply_ops(&b_huge, &a_one, &compute_diff_ops(&b_huge, &a_one, false, false)),
            a_one
        );
    }

    #[test]
    fn myers_property_reconstruction_across_adversarial_inputs() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let shapes = [
            (0usize, 0usize, 3usize),
            (0, 150, 2),
            (150, 0, 2),
            (64, 65, 2),
            (65, 65, 2),
            (120, 120, 2),
            (150, 90, 3),
            (90, 150, 3),
            (220, 210, 4),
            (8, 700, 3),
            (700, 8, 3),
        ];

        for &(len_a, len_b, alpha) in &shapes {
            for _trial in 0..8 {
                let a: Vec<String> = (0..len_a)
                    .map(|_| format!("tok_{}", next_u64() % alpha as u64))
                    .collect();
                let b: Vec<String> = (0..len_b)
                    .map(|_| format!("tok_{}", next_u64() % alpha as u64))
                    .collect();
                let ops = compute_diff_ops(&a, &b, false, false);
                assert_eq!(
                    apply_ops(&a, &b, &ops),
                    b,
                    "reconstruction failed for shape ({len_a}, {len_b}, {alpha})"
                );
            }
        }
    }

    #[test]
    fn myers_ignore_case_and_ws_across_large_inputs() {
        let a: Vec<String> = (0..120).map(|i| format!("  Line   {i}  ")).collect();
        let mut b: Vec<String> = (0..120).map(|i| format!("line {i}")).collect();
        b[50] = "DIFFERENT".to_string();

        let ops = compute_diff_ops(&a, &b, true, true);
        let dels: Vec<_> = ops
            .iter()
            .filter_map(|o| match *o {
                DiffOp::Delete(i) => Some(i),
                _ => None,
            })
            .collect();
        let ins: Vec<_> = ops
            .iter()
            .filter_map(|o| match *o {
                DiffOp::Insert(j) => Some(j),
                _ => None,
            })
            .collect();
        assert_eq!(dels, vec![50]);
        assert_eq!(ins, vec![50]);
    }

    #[test]
    fn diff_whitespace_modes_distinguish_b_and_w() {
        let a = vec!["a+b".to_string()];
        let b = vec!["a + b".to_string()];
        let ops_b = compute_diff_ops_with_mode(&a, &b, false, WhitespaceMode::IgnoreSpaceChange);
        assert!(ops_b.iter().any(|op| !matches!(op, DiffOp::Equal(_, _))));
        let ops_w = compute_diff_ops_with_mode(&a, &b, false, WhitespaceMode::IgnoreAllSpace);
        assert!(ops_w.iter().all(|op| matches!(op, DiffOp::Equal(_, _))));
    }
}
