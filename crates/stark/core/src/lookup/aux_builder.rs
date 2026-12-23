//! Build the auxiliary trace for an AIR's LogUp interactions.
//!
//! Let `t(r)` be the sum of all signed lookup fractions on row `r` of an `n`-row trace.
//! Column zero holds the accumulator. Each group except the implicit one has a column
//! for its own fraction. Both layouts include the contributions of all `n` rows.
//!
//! ## Centered accumulator
//!
//! The prover reports the mean `m = sum_r t(r) / n`. Starting at `A(0) = 0`, it sets
//! `A(r + 1) = A(r) + t(r) - m`. The last step returns to zero because the centered
//! contributions sum to zero. The verifier recovers the trace total as `n * m`.
//!
//! This cyclic recurrence uses the additive coboundary construction in
//! [Darlin, Section 3](https://eprint.iacr.org/2021/930).
//!
//! ## Suffix accumulator
//!
//! Starting at `B(n - 1) = t(n - 1)`, the prover sets `B(r) = t(r) + B(r + 1)`
//! on earlier rows. The first cell holds the trace total. The statement checks the
//! joint balance of these first cells in the quotient, so the prover reports no mean.

use alloc::{vec, vec::Vec};

use miden_crypto::field::{ExtensionField, Field};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use super::{
    Challenges, LookupAccumulator, LookupAir, ProverLookupBuilder,
    prover::build_lookup_fraction_chunk,
};
use crate::air::LiftedAir;

/// Rows per chunk for fraction accumulation and the accumulator scan.
pub(crate) const ACCUMULATE_ROWS_PER_CHUNK: usize = 512;

// TOP-LEVEL DRIVER
// ================================================================================================

/// Build the LogUp columns and public reports for [`LookupAir::accumulator`].
///
/// The matrix has `main.height()` rows and `air.column_shape().len()` columns. Pass
/// `alpha` and `beta` as the first two challenges. The report vector contains the
/// mean row contribution for a centered accumulator and is empty for a suffix accumulator.
pub fn build_logup_aux_trace<A, F, EF>(
    air: &A,
    main: &RowMajorMatrix<F>,
    challenges: &[EF],
) -> (RowMajorMatrix<EF>, Vec<EF>)
where
    F: Field,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    for<'a> A: LookupAir<ProverLookupBuilder<'a, F, EF>>,
{
    let preprocessed = air.preprocessed_trace();
    build_logup_aux_trace_with_preprocessed(air, main, preprocessed.as_ref(), challenges)
}

/// Build a LogUp auxiliary trace from a setup trace already held by the prover.
///
/// Returns the auxiliary trace and reports described by [`build_logup_aux_trace`], using
/// the same challenge ordering.
/// `preprocessed` must be the trace declared by `air`, or `None` when the AIR
/// has no preprocessed columns.
pub fn build_logup_aux_trace_with_preprocessed<A, F, EF>(
    air: &A,
    main: &RowMajorMatrix<F>,
    preprocessed: Option<&RowMajorMatrix<F>>,
    challenges: &[EF],
) -> (RowMajorMatrix<EF>, Vec<EF>)
where
    F: Field,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    for<'a> A: LookupAir<ProverLookupBuilder<'a, F, EF>>,
{
    let aux_width = air.column_shape().len();
    build_logup_aux_trace_with_width(air, main, preprocessed, challenges, aux_width)
}

/// Build a LogUp auxiliary trace with the requested final width.
///
/// As in [`build_logup_aux_trace_with_preprocessed`], with zero-filled columns appended
/// to reach `aux_width`. The caller fills these registers and the AIR constrains them
/// separately from the LogUp recurrence.
///
/// # Panics
///
/// Panics if `aux_width` is smaller than `air.column_shape().len()`.
pub fn build_logup_aux_trace_with_width<A, F, EF>(
    air: &A,
    main: &RowMajorMatrix<F>,
    preprocessed: Option<&RowMajorMatrix<F>>,
    challenges: &[EF],
    aux_width: usize,
) -> (RowMajorMatrix<EF>, Vec<EF>)
where
    F: Field,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    for<'a> A: LookupAir<ProverLookupBuilder<'a, F, EF>>,
{
    let _span = tracing::trace_span!(target: "miden::vm::prove", "build_aux_trace_logup").entered();

    debug_assert!(
        challenges.len() >= 2,
        "build_logup_aux_trace expects at least 2 challenges (alpha, beta), got {}",
        challenges.len(),
    );
    let num_rows = main.height();
    assert!(num_rows > 0, "LogUp requires a non-empty trace");
    let preprocessed_width = air.preprocessed_width();
    assert_eq!(
        preprocessed.is_some(),
        preprocessed_width > 0,
        "LogUp preprocessed presence does not match the AIR declaration",
    );
    if let Some(trace) = preprocessed {
        assert_eq!(trace.width(), preprocessed_width, "LogUp preprocessed width mismatch");
        assert_eq!(trace.height(), num_rows, "LogUp preprocessed height mismatch");
    }
    let num_cols = air.column_shape().len();
    assert!(num_cols > 0, "LogUp requires at least one accumulator column");
    assert!(
        aux_width >= num_cols,
        "auxiliary trace width must accommodate all LogUp columns",
    );

    let accumulator = air.accumulator();
    assert!(accumulator.implicit_group() < num_cols, "implicit LogUp group out of range");
    let alpha = challenges[0];
    let beta = challenges[1];
    let lookup_challenges =
        Challenges::<EF>::new(alpha, beta, air.max_message_width(), air.num_bus_ids());
    let periodic = air.periodic_columns();

    let mut output = EF::zero_vec(num_rows * aux_width);
    let mut row_totals = EF::zero_vec(num_rows);
    let chunk_rows = ACCUMULATE_ROWS_PER_CHUNK;

    use miden_crypto::parallel::*;
    let chunks = output
        .par_chunks_mut(chunk_rows * aux_width)
        .zip(row_totals.par_chunks_mut(chunk_rows));

    chunks.enumerate().for_each(|(chunk_idx, (out, totals))| {
        let row_lo = chunk_idx * chunk_rows;
        let chunk = build_lookup_fraction_chunk(
            air,
            main,
            preprocessed,
            &periodic,
            &lookup_challenges,
            row_lo..row_lo + totals.len(),
        );
        accumulate_fraction_chunk(
            chunk.fractions(),
            chunk.counts(),
            accumulator,
            num_cols,
            aux_width,
            out,
            totals,
        );
    });

    let reports = match accumulator {
        LookupAccumulator::Centered => {
            vec![write_centered_accumulator(&row_totals, &mut output, aux_width)]
        },
        LookupAccumulator::Suffix { .. } => {
            write_suffix_accumulator(&row_totals, &mut output, aux_width);
            Vec::new()
        },
    };
    (RowMajorMatrix::new(output, aux_width), reports)
}

// LOOKUP FRACTIONS
// ================================================================================================

/// Single flat fraction + counts buffer shared between the prover collection phase and
/// the downstream accumulator.
///
/// ## Layout
///
/// ```text
///   fractions (flat, row-major by write order):
///     | r0,c0 | r0,c1 | ... | r0,C-1 || r1,c0 | ... |
///
///   counts (flat, row-major, length = num_rows * num_cols):
///     | r0,c0 | r0,c1 | ... | r0,C-1 | r1,c0 | r1,c1 | ... | r1,C-1 | ... |
/// ```
///
/// Row `r`'s contribution to column `c` is the slice
/// `fractions[prefix .. prefix + counts[r * num_cols + c]]`, where `prefix` is the running
/// sum of earlier `counts` entries. Each accumulation chunk walks its rows with a single cursor.
///
/// No padding, no fixed stride: a row that contributes zero fractions to a column writes
/// zero entries and records `counts.push(0)`.
pub struct LookupFractions<F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    /// Flat fraction buffer in builder write order.
    pub(super) fractions: Vec<(F, EF)>,
    /// Per-row, per-column fraction counts in row-major order.
    pub(super) counts: Vec<usize>,
    /// Per-column upper bound on fractions emitted by one row.
    pub(super) shape: Vec<usize>,
    /// Number of main-trace rows.
    num_rows: usize,
    /// Number of lookup columns.
    num_cols: usize,
}

impl<F, EF> LookupFractions<F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    /// Allocate a fresh buffer sized to hold every fraction an AIR can emit across
    /// `num_rows` rows. The flat fraction capacity is `num_rows * Σ shape`, so the row loop
    /// does not re-allocate as long as each row stays within its declared bound. The flat
    /// count capacity is `num_rows * shape.len()`.
    pub(crate) fn from_shape(shape: Vec<usize>, num_rows: usize) -> Self {
        let num_cols = shape.len();
        let total_fraction_capacity: usize = num_rows * shape.iter().sum::<usize>();
        let fractions = Vec::with_capacity(total_fraction_capacity);
        let counts = Vec::with_capacity(num_rows * num_cols);
        Self {
            fractions,
            counts,
            shape,
            num_rows,
            num_cols,
        }
    }

    #[cfg(feature = "concurrent")]
    /// Build a `LookupFractions` from already-populated `fractions` and `counts` buffers.
    pub(super) fn from_parts(
        shape: Vec<usize>,
        num_rows: usize,
        fractions: Vec<(F, EF)>,
        counts: Vec<usize>,
    ) -> Self {
        let num_cols = shape.len();
        debug_assert_eq!(counts.len(), num_rows * num_cols);

        Self {
            fractions,
            counts,
            shape,
            num_rows,
            num_cols,
        }
    }

    /// Number of permutation columns.
    pub fn num_columns(&self) -> usize {
        self.num_cols
    }

    /// Total rows this buffer was sized for.
    pub fn num_rows(&self) -> usize {
        self.num_rows
    }

    /// Per-column upper bound on fractions per row.
    pub fn shape(&self) -> &[usize] {
        &self.shape
    }

    /// Full flat fraction buffer, packed in builder write order. Length equals
    /// `Σ counts()` — i.e. the total number of fractions actually pushed.
    pub fn fractions(&self) -> &[(F, EF)] {
        &self.fractions
    }

    /// Full flat count buffer, row-major. Length equals `num_rows * num_cols` after a
    /// complete collection pass. Chunk with `counts().chunks(num_cols)` to get per-row
    /// slices, or index directly as `counts()[r * num_cols + c]`.
    pub fn counts(&self) -> &[usize] {
        &self.counts
    }
}

// SLOW ACCUMULATOR (REFERENCE ORACLE)
// ================================================================================================

/// Reference implementation of [`accumulate`] with one inversion per fraction.
///
/// Returns the centered trace in column-major order and the mean row contribution.
pub fn accumulate_slow<F, EF>(fractions: &LookupFractions<F, EF>) -> (Vec<Vec<EF>>, EF)
where
    F: Field,
    EF: ExtensionField<F>,
{
    let num_cols = fractions.num_columns();
    let num_rows = fractions.num_rows();
    assert!(num_rows > 0, "LogUp normalization requires a non-empty trace");
    assert!(num_cols > 0, "LogUp requires at least one accumulator column");
    let mut aux: Vec<Vec<EF>> = (0..num_cols).map(|_| EF::zero_vec(num_rows)).collect();

    let flat_fractions = fractions.fractions();
    let flat_counts = fractions.counts();
    debug_assert_eq!(
        flat_counts.len(),
        num_rows * num_cols,
        "counts length {} != num_rows * num_cols {}",
        flat_counts.len(),
        num_rows * num_cols,
    );

    let mut per_row_value = vec![EF::ZERO; num_cols];
    let mut row_totals = EF::zero_vec(num_rows);

    let mut cursor = 0usize;
    for (row, row_counts) in flat_counts.chunks(num_cols).enumerate() {
        for (col, &count) in row_counts.iter().enumerate() {
            let mut sum = EF::ZERO;
            for &(m, d) in &flat_fractions[cursor..cursor + count] {
                let d_inv = d
                    .try_inverse()
                    .expect("LogUp denominator must be non-zero for the sampled challenges");
                sum += d_inv * m;
            }
            per_row_value[col] = sum;
            cursor += count;
        }

        // Fraction columns: store per-row value at aux[col][row] (aux_curr convention).
        for col in 1..num_cols {
            aux[col][row] = per_row_value[col];
        }

        row_totals[row] = per_row_value.iter().copied().sum();
    }
    debug_assert_eq!(
        cursor,
        flat_fractions.len(),
        "cursor {cursor} != total fractions {}",
        flat_fractions.len(),
    );

    let sigma: EF = row_totals.iter().copied().sum();
    let n_inv = EF::from_usize(num_rows)
        .try_inverse()
        .expect("LogUp trace length must be non-zero in the field");
    let sigma_prime = sigma * n_inv;

    let mut acc = EF::ZERO;
    for (row, &row_total) in row_totals.iter().enumerate() {
        aux[0][row] = acc;
        acc += row_total - sigma_prime;
    }
    debug_assert_eq!(acc, EF::ZERO, "normalized LogUp accumulator must close cyclically");

    (aux, sigma_prime)
}

// FUSED ACCUMULATOR (FAST PATH)
// ================================================================================================

/// Build the centered auxiliary trace and its public mean from collected fractions.
///
/// Use [`build_logup_aux_trace`] to follow the accumulator declared by an AIR.
pub fn accumulate<F, EF>(fractions: &LookupFractions<F, EF>) -> (RowMajorMatrix<EF>, EF)
where
    F: Field,
    EF: ExtensionField<F>,
{
    let num_cols = fractions.num_columns();
    let num_rows = fractions.num_rows();
    assert!(num_rows > 0, "LogUp normalization requires a non-empty trace");
    assert!(num_cols > 0, "LogUp requires at least one accumulator column");

    let mut output_data = EF::zero_vec(num_rows * num_cols);

    let flat_fractions = fractions.fractions();
    let flat_counts = fractions.counts();
    debug_assert_eq!(
        flat_counts.len(),
        num_rows * num_cols,
        "counts length {} != num_rows * num_cols {}",
        flat_counts.len(),
        num_rows * num_cols,
    );

    // Counts determine the variable-length fraction slice for each chunk.
    let chunk_rows = ACCUMULATE_ROWS_PER_CHUNK;
    let mut chunks = Vec::with_capacity(num_rows.div_ceil(chunk_rows));
    let mut remaining = flat_fractions;
    for counts in flat_counts.chunks(chunk_rows * num_cols) {
        let (chunk, rest) = remaining.split_at(counts.iter().sum());
        chunks.push((chunk, counts));
        remaining = rest;
    }
    debug_assert!(remaining.is_empty());

    let mut row_totals = EF::zero_vec(num_rows);
    use miden_crypto::parallel::*;
    output_data
        .par_chunks_mut(chunk_rows * num_cols)
        .zip(row_totals.par_chunks_mut(chunk_rows))
        .zip(chunks)
        .for_each(|((out, totals), (chunk, counts))| {
            accumulate_fraction_chunk(
                chunk,
                counts,
                LookupAccumulator::Centered,
                num_cols,
                num_cols,
                out,
                totals,
            );
        });

    let sigma_prime = write_centered_accumulator(&row_totals, &mut output_data, num_cols);
    (RowMajorMatrix::new(output_data, num_cols), sigma_prime)
}

/// Sum every group into the row total and write only the explicit fractions.
/// An empty chunk leaves the zero-initialized output and totals untouched.
fn accumulate_fraction_chunk<F: Field, EF: ExtensionField<F>>(
    fractions: &[(F, EF)],
    counts: &[usize],
    accumulator: LookupAccumulator,
    num_cols: usize,
    row_width: usize,
    output: &mut [EF],
    totals: &mut [EF],
) {
    debug_assert_eq!(counts.len(), totals.len() * num_cols);
    debug_assert_eq!(output.len(), totals.len() * row_width);
    debug_assert!(row_width >= num_cols);
    if fractions.is_empty() {
        return;
    }

    let mut scratch = vec![EF::ZERO; fractions.len()];
    invert_and_scale(fractions, &mut scratch);
    let mut cursor = 0;
    for ((row_counts, out), total) in counts
        .chunks_exact(num_cols)
        .zip(output.chunks_exact_mut(row_width))
        .zip(totals)
    {
        let mut row_total = EF::ZERO;
        for (group, &count) in row_counts.iter().enumerate() {
            let end = cursor + count;
            let value = scratch[cursor..end].iter().copied().sum::<EF>();
            if let Some(column) = accumulator.fraction_column(group) {
                out[column] = value;
            }
            row_total += value;
            cursor = end;
        }
        *total = row_total;
    }
    debug_assert_eq!(cursor, fractions.len());
}

/// Write inclusive suffix sums in column zero. Each chunk starts with the sum of
/// all later chunks, so its rows can be scanned independently in reverse order.
fn write_suffix_accumulator<EF: Field>(row_totals: &[EF], output: &mut [EF], width: usize) {
    use miden_crypto::parallel::*;

    let scan = |out: &mut [EF], totals: &[EF], mut suffix: EF| {
        for (row, &total) in out.chunks_exact_mut(width).zip(totals).rev() {
            suffix += total;
            row[0] = suffix;
        }
    };
    let chunk_rows = ACCUMULATE_ROWS_PER_CHUNK;
    if !cfg!(feature = "concurrent") || row_totals.len() <= chunk_rows {
        scan(output, row_totals, EF::ZERO);
        return;
    }
    let mut carries: Vec<EF> = row_totals
        .par_chunks(chunk_rows)
        .map(|chunk| chunk.iter().copied().sum())
        .collect();
    let mut suffix = EF::ZERO;
    for carry in carries.iter_mut().rev() {
        let total = *carry;
        *carry = suffix;
        suffix += total;
    }
    output
        .par_chunks_mut(chunk_rows * width)
        .zip(row_totals.par_chunks(chunk_rows))
        .zip(carries)
        .for_each(|((out, totals), carry)| scan(out, totals, carry));
}

/// Write centered prefix sums to column 0 and return the mean row total.
fn write_centered_accumulator<EF: Field>(
    row_totals: &[EF],
    output: &mut [EF],
    num_cols: usize,
) -> EF {
    use miden_crypto::parallel::*;

    let num_rows = row_totals.len();
    debug_assert_eq!(output.len(), num_rows * num_cols);
    let n_inv = EF::from_usize(num_rows)
        .try_inverse()
        .expect("LogUp trace length must be non-zero in the field");
    let scan_rows = |totals: &[EF], out: &mut [EF], mut acc: EF, mean: EF| {
        for (row, &total) in out.chunks_mut(num_cols).zip(totals) {
            row[0] = acc;
            acc += total - mean;
        }
    };

    let chunk_rows = ACCUMULATE_ROWS_PER_CHUNK;
    let sigma_prime = if cfg!(feature = "concurrent") && num_rows > chunk_rows {
        let mut chunk_prefixes: Vec<EF> = row_totals
            .par_chunks(chunk_rows)
            .map(|chunk| chunk.iter().copied().sum())
            .collect();

        // Each entry becomes the sum of all preceding chunks.
        let mut sigma = EF::ZERO;
        for total in &mut chunk_prefixes {
            let next = sigma + *total;
            *total = sigma;
            sigma = next;
        }
        let sigma_prime = sigma * n_inv;

        output
            .par_chunks_mut(chunk_rows * num_cols)
            .zip(row_totals.par_chunks(chunk_rows))
            .zip(chunk_prefixes)
            .enumerate()
            .for_each(|(chunk_idx, ((out, totals), prefix))| {
                let row_lo = chunk_idx * chunk_rows;
                let start = prefix - EF::from_usize(row_lo) * sigma_prime;
                scan_rows(totals, out, start, sigma_prime);
            });
        sigma_prime
    } else {
        let sigma_prime = row_totals.par_iter().copied().sum::<EF>() * n_inv;
        scan_rows(row_totals, output, EF::ZERO, sigma_prime);
        sigma_prime
    };
    debug_assert_eq!(
        output[(num_rows - 1) * num_cols] + row_totals[num_rows - 1] - sigma_prime,
        EF::ZERO,
        "normalized LogUp accumulator must close cyclically"
    );
    sigma_prime
}

/// Montgomery batch inversion fused with multiplicity scaling: writes `scratch[j] = mⱼ · dⱼ⁻¹`
/// using one field inversion + O(N) multiplications.
///
/// The backward sweep multiplies each inverse by `mⱼ` (an `EF × F` mul, cheaper than
/// `EF × EF`) so the caller gets ready-to-sum fraction values without a second pass.
///
/// # Panics
///
/// Panics if any denominator is zero for the sampled challenges.
fn invert_and_scale<F, EF>(chunk_fracs: &[(F, EF)], scratch: &mut [EF])
where
    F: Field,
    EF: ExtensionField<F>,
{
    debug_assert_eq!(scratch.len(), chunk_fracs.len());
    debug_assert!(!chunk_fracs.is_empty());

    // Interleave four independent product chains within each row chunk.
    // Each scratch cell holds the product of preceding denominators in its lane.
    const LANES: usize = 4;
    let (groups, tail) = chunk_fracs.as_chunks::<LANES>();
    let (prefixes, tail_prefixes) = scratch.as_chunks_mut::<LANES>();
    let mut products = [EF::ONE; LANES];
    for (group, prefix) in groups.iter().zip(prefixes.iter_mut()) {
        *prefix = products;
        for lane in 0..LANES {
            products[lane] *= group[lane].1;
        }
    }
    for (lane, &(_, denominator)) in tail.iter().enumerate() {
        tail_prefixes[lane] = products[lane];
        products[lane] *= denominator;
    }

    // Include the tail in the same inversion. Unused lanes of a short chunk need no inverse.
    let active_lanes = chunk_fracs.len().min(LANES);
    let mut inverses = [EF::ONE; LANES];
    p3_field::batch_multiplicative_inverse_general(
        &products[..active_lanes],
        &mut inverses[..active_lanes],
        |product| {
            product
                .try_inverse()
                .expect("LogUp denominator product must be non-zero for the sampled challenges")
        },
    );

    // In each lane, prefix * inverse is the current denominator's inverse. Removing that
    // denominator from the lane product advances the invariant to its preceding element.
    for (lane, &(multiplicity, denominator)) in tail.iter().enumerate() {
        tail_prefixes[lane] *= inverses[lane] * multiplicity;
        inverses[lane] *= denominator;
    }
    for (group, prefix) in groups.iter().zip(prefixes.iter_mut()).rev() {
        for lane in 0..LANES {
            let (multiplicity, denominator) = group[lane];
            prefix[lane] *= inverses[lane] * multiplicity;
            inverses[lane] *= denominator;
        }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    extern crate std;

    use miden_crypto::{
        Felt,
        field::{BinomialExtensionField, PrimeCharacteristicRing},
    };

    use super::*;
    use crate::lookup::{LookupAir, LookupBuilder};

    type QuadFelt = BinomialExtensionField<Felt, 2>;

    // Small deterministic LCG — reproducible stream for random-fixture cross-check tests.
    // We don't need cryptographic quality, just determinism.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0
        }
        fn felt(&mut self) -> Felt {
            // Take the high 32 bits to avoid the near-zero-biasing of low bits.
            Felt::new_unchecked(self.next() >> 32)
        }
        fn quad(&mut self) -> QuadFelt {
            QuadFelt::new([self.felt(), self.felt()])
        }
    }

    /// Build a `LookupFractions` fixture of the given shape and row count, filled with
    /// reproducibly-random non-zero denominators and arbitrary base-field multiplicities.
    /// Shared helper for the cross-check tests.
    fn random_fixture(
        shape: &[usize],
        num_rows: usize,
        seed: u64,
    ) -> LookupFractions<Felt, QuadFelt> {
        let mut rng = Lcg(seed);
        let mut fx: LookupFractions<Felt, QuadFelt> = LookupFractions {
            fractions: Vec::with_capacity(num_rows * shape.iter().sum::<usize>()),
            counts: Vec::with_capacity(num_rows * shape.len()),
            shape: shape.to_vec(),
            num_rows,
            num_cols: shape.len(),
        };
        for _row in 0..num_rows {
            for &max_count in shape {
                let count = (rng.next() as usize) % (max_count + 1);
                for _ in 0..count {
                    let m = rng.felt();
                    // Rejection sample until we get a non-zero denominator. With a 64-bit
                    // Goldilocks field and random draws, this basically never loops.
                    let d = loop {
                        let candidate = rng.quad();
                        if candidate != QuadFelt::ZERO {
                            break candidate;
                        }
                    };
                    fx.fractions.push((m, d));
                }
                fx.counts.push(count);
            }
        }
        fx
    }

    /// Assert that `accumulate`'s row-major matrix output matches `accumulate_slow`'s per-column
    /// `Vec<Vec<EF>>` output element-by-element. Shared check used by the single-chunk and
    /// multi-chunk regression tests.
    fn assert_matrix_matches_slow(
        slow: &[Vec<QuadFelt>],
        slow_sigma_prime: QuadFelt,
        fast: &RowMajorMatrix<QuadFelt>,
        fast_sigma_prime: QuadFelt,
        num_cols: usize,
        num_rows: usize,
    ) {
        assert_eq!(fast.width(), num_cols, "fast.width() mismatch");
        assert_eq!(fast.height(), num_rows, "fast.height() mismatch");
        assert_eq!(slow_sigma_prime, fast_sigma_prime, "sigma_prime mismatch");
        assert_eq!(slow.len(), num_cols, "slow column count mismatch");
        for (col, slow_col) in slow.iter().enumerate() {
            assert_eq!(slow_col.len(), num_rows, "slow col {col} row count mismatch");
            for (row, &s) in slow_col.iter().enumerate() {
                let f = fast.get(row, col).expect("Accessed element is in bounds");
                assert_eq!(s, f, "row {row} col {col} differs: slow={s:?} fast={f:?}",);
            }
        }
    }

    /// Minimal `LookupAir` used to drive `LookupFractions::from_shape` without pulling in the
    /// real Miden AIR. Only `column_shape()` is relevant; the other methods return sentinel values
    /// and `eval` is a no-op.
    struct FakeAir {
        shape: [usize; 2],
    }

    impl<LB: LookupBuilder> LookupAir<LB> for FakeAir {
        fn column_shape(&self) -> &[usize] {
            &self.shape
        }
        fn max_message_width(&self) -> usize {
            0
        }
        fn num_bus_ids(&self) -> usize {
            0
        }
        fn eval(&self, _builder: &mut LB) {}
    }

    fn fixture(shape: [usize; 2], num_rows: usize) -> LookupFractions<Felt, QuadFelt> {
        LookupFractions::from_shape(shape.to_vec(), num_rows)
    }

    /// `accumulate_slow` returns `num_rows` entries per column plus the normalized global sum.
    /// Column 0 is the centered cyclic accumulator; column 1 stores per-row values directly.
    ///
    /// Layout fed in:
    ///
    /// ```text
    ///   row 0: col 0 pushes 2, col 1 pushes 0
    ///   row 1: col 0 pushes 1, col 1 pushes 1
    ///
    ///   fractions = [(1, d1), (2, d2), (1, d1), (2, d2)]
    ///   counts    = [2, 0, 1, 1]
    /// ```
    #[test]
    fn accumulate_slow_hand_crafted() {
        let one = Felt::new_unchecked(1);
        let two = Felt::new_unchecked(2);
        let d1 = QuadFelt::new([Felt::new_unchecked(3), Felt::new_unchecked(0)]);
        let d2 = QuadFelt::new([Felt::new_unchecked(5), Felt::new_unchecked(0)]);

        let mut fx = fixture([2, 1], 2);
        // Row 0
        fx.fractions.push((one, d1));
        fx.fractions.push((two, d2));
        fx.counts.push(2); // col 0
        fx.counts.push(0); // col 1
        // Row 1
        fx.fractions.push((one, d1));
        fx.counts.push(1); // col 0
        fx.fractions.push((two, d2));
        fx.counts.push(1); // col 1

        let (aux, sigma_prime) = accumulate_slow(&fx);
        assert_eq!(aux.len(), 2);
        assert_eq!(aux[0].len(), 2);
        assert_eq!(aux[1].len(), 2);

        let d1_inv = d1.try_inverse().unwrap();
        let d2_inv = d2.try_inverse().unwrap();

        // Row 0: col 0 own = 1/d1 + 2/d2, col 1 own = 0
        // Row 1: col 0 own = 1/d1,         col 1 own = 2/d2
        let row0_col0 = d1_inv + d2_inv.double();
        let row1_col0 = d1_inv;
        let row1_col1 = d2_inv.double();

        let row0_total = row0_col0;
        let row1_total = row1_col0 + row1_col1;
        assert_eq!(sigma_prime.double(), row0_total + row1_total);

        // Column 0 stores a(0), a(1); the second row closes cyclically back to a(0).
        assert_eq!(aux[0][0], QuadFelt::ZERO);
        assert_eq!(aux[0][1], row0_total - sigma_prime);
        assert_eq!(aux[0][0], aux[0][1] + row1_total - sigma_prime);

        assert_eq!(aux[1][0], QuadFelt::ZERO);
        assert_eq!(aux[1][1], row1_col1);
    }

    struct WrappedCenteredFixture {
        fractions: LookupFractions<Felt, QuadFelt>,
        row0_col0: QuadFelt,
        row0_col1: QuadFelt,
        row1_col0: QuadFelt,
        row2_col1: QuadFelt,
    }

    fn wrapped_centered_fixture() -> WrappedCenteredFixture {
        let one = Felt::new_unchecked(1);
        let two = Felt::new_unchecked(2);
        let three = Felt::new_unchecked(3);
        let four = Felt::new_unchecked(4);
        let d1 = QuadFelt::new([Felt::new_unchecked(5), Felt::ZERO]);
        let d2 = QuadFelt::new([Felt::new_unchecked(7), Felt::ZERO]);
        let d3 = QuadFelt::new([Felt::new_unchecked(11), Felt::ZERO]);
        let d4 = QuadFelt::new([Felt::new_unchecked(13), Felt::ZERO]);

        let mut fractions = fixture([1, 1], 3);
        // Row 0: both columns contribute.
        fractions.fractions.push((one, d1));
        fractions.counts.push(1);
        fractions.fractions.push((two, d2));
        fractions.counts.push(1);
        // Row 1: only the accumulator column contributes.
        fractions.fractions.push((three, d3));
        fractions.counts.push(1);
        fractions.counts.push(0);
        // Row 2: only the fraction column contributes, exercising the wrap edge.
        fractions.counts.push(0);
        fractions.fractions.push((four, d4));
        fractions.counts.push(1);

        WrappedCenteredFixture {
            fractions,
            row0_col0: d1.try_inverse().unwrap(),
            row0_col1: d2.try_inverse().unwrap() * two,
            row1_col0: d3.try_inverse().unwrap() * three,
            row2_col1: d4.try_inverse().unwrap() * four,
        }
    }

    #[test]
    fn wrapped_centered_accumulator_closes_cyclically() {
        let fx = wrapped_centered_fixture();

        let (slow, slow_sigma) = accumulate_slow(&fx.fractions);
        let (fast, fast_sigma) = accumulate(&fx.fractions);
        assert_matrix_matches_slow(&slow, slow_sigma, &fast, fast_sigma, 2, 3);

        let total = fx.row0_col0 + fx.row0_col1 + fx.row1_col0 + fx.row2_col1;
        let center = total / QuadFelt::from_u64(3);

        assert_eq!(fast_sigma, center);
        assert_eq!(fast.get(0, 0), Some(QuadFelt::ZERO));
        assert_eq!(fast.get(1, 0), Some(fx.row0_col0 + fx.row0_col1 - center));
        assert_eq!(
            fast.get(2, 0),
            Some(fx.row0_col0 + fx.row0_col1 + fx.row1_col0 - center.double())
        );
        assert_eq!(fast.get(0, 1), Some(fx.row0_col1));
        assert_eq!(fast.get(1, 1), Some(QuadFelt::ZERO));
        assert_eq!(fast.get(2, 1), Some(fx.row2_col1));
    }

    #[test]
    fn wrapped_centered_accumulator_rejects_wrong_center() {
        let fx = wrapped_centered_fixture();
        let (fast, _sigma) = accumulate(&fx.fractions);

        let true_center =
            (fx.row0_col0 + fx.row0_col1 + fx.row1_col0 + fx.row2_col1) / QuadFelt::from_u64(3);
        let wrong_center = true_center + QuadFelt::ONE;

        let last_acc = fast.get(2, 0).expect("row 2 accumulator");
        let first_acc = fast.get(0, 0).expect("row 0 accumulator");
        assert_eq!(first_acc, QuadFelt::ZERO);

        // Row 2 has no col0 contribution. A wrong center leaves a nonzero wrap-edge residual.
        let honest_residual = first_acc - (last_acc + fx.row2_col1) + true_center;
        let wrong_residual = first_acc - (last_acc + fx.row2_col1) + wrong_center;

        assert_eq!(honest_residual, QuadFelt::ZERO);
        assert_ne!(wrong_residual, QuadFelt::ZERO);
    }

    /// `LookupFractions::from_shape` sizes the flat `fractions` Vec with `num_rows * Σ shape`
    /// capacity and the flat `counts` Vec with `num_rows * num_cols` capacity (so neither
    /// reallocates in the hot loop). Both start empty.
    #[test]
    fn new_reserves_capacity() {
        let air = FakeAir { shape: [3, 5] };
        let fx: LookupFractions<Felt, QuadFelt> =
            LookupFractions::from_shape(air.shape.to_vec(), 10);

        assert_eq!(fx.num_columns(), 2);
        assert_eq!(fx.num_rows(), 10);
        assert_eq!(fx.shape(), &[3, 5]);
        assert!(fx.fractions.capacity() >= 10 * (3 + 5));
        assert!(fx.counts.capacity() >= 10 * 2);
        assert!(fx.fractions.is_empty());
        assert!(fx.counts.is_empty());
    }

    /// A full single chunk matches the per-fraction reference.
    #[test]
    fn accumulate_matches_accumulate_slow_random() {
        const SHAPE: [usize; 3] = [2, 1, 3];
        const NUM_ROWS: usize = ACCUMULATE_ROWS_PER_CHUNK;

        let fx = random_fixture(&SHAPE, NUM_ROWS, 0x00c0_ffee_beef_c0de);
        let (slow, slow_sigma_prime) = accumulate_slow(&fx);
        let (fast, fast_sigma_prime) = accumulate(&fx);
        assert_matrix_matches_slow(
            &slow,
            slow_sigma_prime,
            &fast,
            fast_sigma_prime,
            SHAPE.len(),
            NUM_ROWS,
        );
    }

    /// Compare accumulation across full chunks and a partial final chunk.
    #[test]
    fn accumulate_multi_chunk_matches_accumulate_slow() {
        let cases: &[(&[usize], usize)] = &[
            (&[1], ACCUMULATE_ROWS_PER_CHUNK * 2),
            (&[1, 2, 3, 1], ACCUMULATE_ROWS_PER_CHUNK * 3 + 7),
        ];
        for &(shape, num_rows) in cases {
            let fx = random_fixture(shape, num_rows, 0xdead_beef_cafe_babe);
            let (slow, slow_sigma_prime) = accumulate_slow(&fx);
            let (fast, fast_sigma_prime) = accumulate(&fx);
            assert_matrix_matches_slow(
                &slow,
                slow_sigma_prime,
                &fast,
                fast_sigma_prime,
                shape.len(),
                num_rows,
            );
        }
    }

    #[test]
    fn suffix_layout_preserves_group_zero_across_a_partial_chunk() {
        let n = 2 * ACCUMULATE_ROWS_PER_CHUNK + 1;
        // Group 2 is implicit. Its final contribution changes the carry into both full chunks.
        let mut fractions = [3, 5, 11].map(|m| (Felt::from_u32(m), Felt::ONE)).repeat(n);
        fractions.last_mut().unwrap().0 = Felt::from_u32(17);
        let mut rows = vec![[0, 0, 0, 13].map(Felt::from_u32); n];
        let mut totals = Felt::zero_vec(n);
        accumulate_fraction_chunk(
            &fractions,
            &vec![1; 3 * n],
            LookupAccumulator::Suffix { implicit: 2, zero_last: false },
            3,
            4,
            rows.as_flattened_mut(),
            &mut totals,
        );
        write_suffix_accumulator(&totals, rows.as_flattened_mut(), 4);
        for (i, row) in rows.into_iter().enumerate() {
            let suffix = 19 * (n - i - 1) + 25;
            assert_eq!(row, [suffix, 5, 3, 13].map(Felt::from_usize));
        }
    }

    /// Normalization is undefined for an empty trace.
    #[test]
    #[should_panic(expected = "LogUp normalization requires a non-empty trace")]
    fn accumulate_rejects_empty_trace() {
        let shape = vec![2usize, 3, 1];
        let num_cols = shape.len();
        let fx: LookupFractions<Felt, QuadFelt> = LookupFractions {
            fractions: Vec::new(),
            counts: Vec::new(),
            shape,
            num_rows: 0,
            num_cols,
        };
        let _ = num_cols;
        let _ = accumulate(&fx);
    }

    #[test]
    fn accumulate_no_interactions_is_zero() {
        const NUM_ROWS: usize = 4;
        let mut fx = fixture([1, 1], NUM_ROWS);
        fx.counts.resize(NUM_ROWS * 2, 0);

        let (aux, sigma_prime) = accumulate(&fx);
        assert_eq!(aux.height(), NUM_ROWS);
        assert_eq!(sigma_prime, QuadFelt::ZERO);
        assert!(aux.values.iter().all(|&value| value == QuadFelt::ZERO));
    }

    #[test]
    fn accumulate_last_row_only_closes_cyclically() {
        const NUM_ROWS: usize = 4;
        let denominator = QuadFelt::from_u32(7);
        let contribution = denominator.try_inverse().unwrap();
        let mut fx = fixture([1, 1], NUM_ROWS);
        for row in 0..NUM_ROWS {
            if row == NUM_ROWS - 1 {
                fx.fractions.push((Felt::ONE, denominator));
                fx.counts.extend([1, 0]);
            } else {
                fx.counts.extend([0, 0]);
            }
        }

        let (aux, sigma_prime) = accumulate(&fx);
        assert_eq!(QuadFelt::from_usize(NUM_ROWS) * sigma_prime, contribution);
        let last_acc = aux.get(NUM_ROWS - 1, 0).unwrap();
        assert_eq!(QuadFelt::ZERO, last_acc + contribution - sigma_prime);
    }

    #[test]
    fn accumulate_single_row_commits_its_row_total() {
        let denominator = QuadFelt::from_u32(11);
        let contribution = denominator.try_inverse().unwrap().double();
        let mut fx = LookupFractions::from_shape(vec![1], 1);
        fx.fractions.push((Felt::from_u32(2), denominator));
        fx.counts.push(1);

        let (aux, sigma_prime) = accumulate(&fx);
        assert_eq!(aux.height(), 1);
        assert_eq!(aux.get(0, 0).unwrap(), QuadFelt::ZERO);
        assert_eq!(sigma_prime, contribution);
    }

    #[test]
    fn accumulate_rejects_zero_denominator() {
        for zero_index in 0..9 {
            let mut fractions = fixture([1, 1], 9);
            for row in 0..9 {
                let denominator = if row == zero_index {
                    QuadFelt::ZERO
                } else {
                    QuadFelt::ONE
                };
                fractions.fractions.push((Felt::ONE, denominator));
                fractions.counts.extend([1, 0]);
            }
            assert!(
                std::panic::catch_unwind(|| accumulate(&fractions)).is_err(),
                "zero denominator at position {zero_index} was accepted",
            );
        }
    }

    #[test]
    fn scaled_inverses_match_individual_inversion_across_group_boundaries() {
        let mut rng = Lcg(0x3141_5926_5358_9793);
        for len in (1..=17).chain([511, 512, 513]) {
            let fractions: Vec<_> = (0..len)
                .map(|i| {
                    let multiplicity = if i % 3 == 0 { Felt::ZERO } else { rng.felt() };
                    let denominator = rng.quad();
                    assert_ne!(denominator, QuadFelt::ZERO);
                    (multiplicity, denominator)
                })
                .collect();
            let mut actual = vec![QuadFelt::ZERO; len];
            invert_and_scale(&fractions, &mut actual);
            for (i, (&value, &(multiplicity, denominator))) in
                actual.iter().zip(&fractions).enumerate()
            {
                assert_eq!(value, denominator.inverse() * multiplicity, "length {len}, index {i}");
            }
        }
    }
}
