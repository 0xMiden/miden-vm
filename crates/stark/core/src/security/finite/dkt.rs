//! Mutual correlated agreement for words combined with powers of one challenge.
//!
//! Fix the input words. A challenge `gamma` is exceptional if the combination with weights
//! `1, gamma, ..., gamma^g` agrees with a polynomial of degree at most `d` on at least `A`
//! nodes, but some input has no such explanation on that same set. The set can depend on `gamma`.
//!
//! The bounds use Lemmas 3.2 and 5.3 of Dao, Kominers and Thaler (DKT),
//! *Reed-Solomon Codes Beyond Johnson*. Equation numbers refer to the September 2026
//! version at <https://opencryptology.org/2026/2056/versions/20260919T192511Z.pdf>
//! (SHA-256 cc537c7eafb1da7bd5f15357297b7a160e5a18e899c79a6c1fed89876540127b).

/// Bounds the number of exceptional challenges at agreement `A` on `n` nodes.
///
/// For positive `d` and `g`, interpolation gives a nonzero polynomial `Q(X,Z,Y)` such that
/// `Q(X,gamma,P(X)) = 0` whenever a polynomial `P` of degree at most `d` matches the combined
/// word at `gamma` on at least `A` nodes. Let `y` and `z` bound the degrees of `Q` in `Y` and `Z`,
/// respectively. For every integer `L` with `d < L <= A`, DKT Lemma 5.3 and (37)-(38)
/// bound the number of exceptional challenges by
///
/// ```text
/// Psi(y) = 1 + (2d - 1)(2y - 1) + 2 max(0, y - 2d - 1)
///
/// E(y, z, L) = (2y - 1)z
///            + (n - L + 1)/(A - L + 1) * (g*y + z*Psi(y))
///            + g*(n - L)*y
/// ```
///
/// The proof singles out witnesses that match the combined word on a fixed set of at least
/// `L` nodes for every challenge. Raising `L` leaves fewer nodes for accidental
/// agreements in the last term, but can increase the ratio in the middle term.
///
/// The closed-form Johnson choice of degrees gives `ceil(E(y, z, d + 1))`. We take
/// the minimum of this bound and all values of `floor(E(y, z, L))` for admissible
/// interpolation degrees with `1 <= y <= 64` and `d < L <= A`.
///
/// For `g = 0` the count is zero. For `d = 0` and `g > 0`, DKT Lemma 3.2 gives
/// `floor(g * n * (n - 1) / (2 * max(1, A - 1)))`.
///
/// Requires `A^2 > n*d`, `A <= n <= 2^32`, `d <= n - 2` and `g < 2^32`. Saturation covers
/// every possible challenge because the extension field has fewer than `2^128` elements.
pub(super) fn bad_challenges(n: u64, d: u64, a: u64, g: u64) -> u128 {
    let [n, d, a, g] = [n, d, a, g].map(u128::from);
    debug_assert!(a <= n && a * a > n * d && d + 2 <= n);
    if g == 0 {
        return 0;
    }
    if d == 0 {
        // If the combined word is constant on A or more nodes but some input varies there,
        // at least max(1, A-1) pairs of those nodes have different input tuples.
        // For each such pair the two values coincide for at most g challenges.
        return g * n * (n - 1) / (2 * (a - 1).max(1));
    }
    let code = Code { n, d, a };
    let mut best = code.fixed_count(g).unwrap_or(u128::MAX);
    // Small interpolation degrees can improve the closed-form Johnson bound.
    // The image term at the smallest allowed z = g*y grows with y and has a
    // multiplier of at least one in (38). Once it reaches the best bound so far,
    // no larger y can improve that bound.
    for y in 1..=64 {
        if code.image(g, y, g * y).is_none_or(|lower| lower >= best) {
            break;
        }
        // Reducing m > y to y preserves d*y < m*A and adds (m-y)(n-A) >= 0 to the
        // surplus in every layer. At fixed y the transfer is nondecreasing in z.
        let Some(z) = (1..=y).filter_map(|m| code.min_degree(g, m, y)).min() else {
            continue;
        };
        if let Some((count, _)) = code.transfer(g, y, z, None) {
            // The cardinality is integral, so the floor of (38) suffices.
            best = best.min(count);
        }
    }
    best
}

struct Code {
    n: u128,
    d: u128,
    a: u128,
}

impl Code {
    /// Closed-form Johnson bound with witness threshold d+1.
    fn fixed_count(&self, g: u128) -> Option<u128> {
        let Self { n, d, a } = *self;
        let gap = a * a - n * d;
        // DKT Theorem 5.12. Rationalize sqrt(nd) / (2 * (a - sqrt(nd))) before rounding up.
        // Goldilocks gives n <= 2^32 and 0 < d < n, so 0 < a^2 * n*d < 2^128.
        let nd = n * d;
        let root = (a * a * nd - 1).isqrt() + 1;
        let m = (nd + root).div_ceil(2 * gap).max(3);

        // DKT (66). For t = m + 1/2, keep Y exponents j < t*sqrt(n/d).
        // Give layer j exactly g*(joint-j) powers of Z. At each node the coefficient
        // of U^i V^b in Q(x+U, Z, w(Z)+V) then has Z degree below g*(joint-b).
        // Both unknowns and constraints scale by g, preserving the strict dimension inequality.
        // If weighted >= 2^128 then d < 2^32 gives y >= 2^47-1 and z >= 2^92-1,
        // so the first term (2*y-1)*z alone exceeds u128.
        let weighted = (2 * m + 1).checked_pow(2)?.checked_mul(n)?;
        let y = ((weighted - 1) / (4 * d)).isqrt();
        let joint = weighted.div_ceil(12 * d);
        let z = g.checked_mul(joint)? - 1;

        let (count, remainder) = self.transfer(g, y, z, Some(d + 1))?;
        count.checked_add(u128::from(remainder != 0))
    }

    /// Smallest z that allows all layers through y and leaves more coefficients
    /// than multiplicity conditions at the n nodes. This guarantees a nonzero solution.
    ///
    /// The monomials X^i Z^h Y^j satisfy j <= y, i+d*j < m*A and h+g*j <= z.
    /// Weighting layer j by z+1-g*j gives (z+1)S > gM, where S and M are the sum
    /// and first moment of the differences in layer widths.
    fn min_degree(&self, g: u128, m: u128, y: u128) -> Option<u128> {
        if self.d * y >= m * self.a {
            return None;
        }
        // Differences m*(A-n)+j*(n-d) for j<m increase, then only positive
        // columns remain. Hence S must be positive and then M is nonnegative.
        // For m <= y <= 64 each first moment is below 2^51, so gM < 2^83.
        let linear = y * (y + 1) / 2;
        let squares = linear * (2 * y + 1) / 3;
        let columns = (y + 1) * m * self.a - self.d * linear;
        let rows = self.n * m * (m + 1) / 2;
        if columns <= rows {
            return None;
        }
        let moment = m * self.a * linear - self.d * squares - self.n * m * (m - 1) * (m + 1) / 6;
        Some((g * moment / (columns - rows)).max(g * y))
    }

    /// Joint image degree in DKT (38). The closed-form bound has y < 2^63 and
    /// the search uses y <= 64, so Psi fits in u128 for d < 2^32.
    fn image(&self, g: u128, y: u128, z: u128) -> Option<u128> {
        let d = self.d;
        let psi = 1 + (2 * d - 1) * (2 * y - 1) + 2 * y.saturating_sub(2 * d + 1);
        z.checked_mul(psi)?.checked_add(g * y)
    }

    /// The minimum occurs at the first L with E(L+1) >= E(L), or at A if E keeps decreasing.
    fn best_threshold(&self, gy: u128, image: u128) -> u128 {
        // With t = A-L the sign is that of (n-A)*image - g*y*t*(t+1). The subtracted
        // term is below 2^102, so saturation on the left preserves every comparison.
        let left = (self.n - self.a).saturating_mul(image);
        let mut lo = self.d + 1;
        let mut hi = self.a;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let t = self.a - mid;
            if left >= gy * t * (t + 1) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    }

    /// Integer part and division remainder of DKT (38). Minimize over L unless the
    /// caller fixes the threshold as part of the closed-form Johnson bound.
    fn transfer(&self, g: u128, y: u128, z: u128, threshold: Option<u128>) -> Option<(u128, u128)> {
        let image = self.image(g, y, z)?;
        let l = threshold.unwrap_or_else(|| self.best_threshold(g * y, image));
        let numer = self.n - l + 1;
        let denom = self.a - l + 1;
        // Divide first so a wide intermediate numerator cannot lose a representable count.
        let whole = (image / denom).checked_mul(numer)?;
        let rem = (image % denom) * numer;
        let count = (2 * y - 1)
            .checked_mul(z)?
            .checked_add(whole)?
            .checked_add(rem / denom)?
            .checked_add(g * (self.n - l) * y)?;
        Some((count, rem % denom))
    }
}

#[cfg(test)]
mod tests {
    use super::bad_challenges;

    #[test]
    fn constant_and_trivial_batches() {
        // (0,1) + gamma * (1,0) is constant exactly when gamma = 1.
        assert_eq!(bad_challenges(2, 0, 2, 1), 1);
        assert_eq!(bad_challenges(2, 0, 2, 0), 0);
    }

    #[test]
    fn searched_and_fixed_counts() {
        // For y = z = 1, E(6) = 7.5 while E(5) = E(7) = 8.
        assert_eq!(bad_challenges(8, 1, 7, 1), 7);
        // Minimum over all multiplicities and Y degrees through 64.
        assert_eq!(bad_challenges(16, 3, 8, 7), 18129);
        // Full agreement puts the minimum at L=A. Fixing L=d+1 gives 140.
        assert_eq!(bad_challenges(16, 3, 16, 7), 56);
        // Here the fixed recipe needs Y degree 162405, outside that search.
        assert_eq!(bad_challenges(524288, 65535, 185364, 1), 1_432_931_969_731_815_013_570);
    }
}
