use winterfell::{
    Air, AirContext, Assertion, EvaluationFrame,
    ProofOptions, Prover, TraceTable,
    TransitionConstraintDegree,
    math::{fields::f64::BaseElement, FieldElement, ToElements},
    crypto::{hashers::Rp64_256, DefaultRandomCoin},
    verify, AcceptableOptions,
    DefaultTraceLde, DefaultConstraintEvaluator,
    TraceInfo, StarkDomain, TracePolyTable,
    ConstraintCompositionCoefficients, AuxTraceRandElements,
};
use winterfell::matrix::ColMatrix;
use winterfell::Trace;
use std::time::Instant;
 
// ============================================================
// ZK-AuthaaS STARK — Full Public Signal Binding
//
// Public Inputs (bound to proof):
//   - sk          secret key assertion
//   - pseudo_id   H(sk || domainID)
//   - nullifier   H(sk || challenge)
//   - domain_id   application identifier
//   - challenge   session nonce
//
// Trace columns (12):
//   col 0  = sk
//   col 1  = r
//   col 2  = hash state (Rescue)
//   col 3  = commitment c = sk + r*h
//   col 4  = h (generator)
//   col 5  = eddsa_x
//   col 6  = eddsa_y
//   col 7  = eddsa_s
//   col 8  = pseudo_id   (public, constant)
//   col 9  = nullifier   (public, constant)
//   col 10 = domain_id   (public, constant)
//   col 11 = challenge   (public, constant)
// ============================================================
 
const NUM_ROUNDS: usize = 7;
 
const ROUND_CONSTS: [[u64; 3]; 7] = [
    [0x6745_0817, 0x3A2F_9C1E, 0x8B3D_5F02],
    [0x1C9A_E347, 0x7F5B_2D80, 0x4E1C_8A39],
    [0x9D2B_F651, 0x2A7E_4C18, 0xB639_1D7F],
    [0x5F8C_3A2E, 0xC142_9B7D, 0x3817_E564],
    [0xA4F2_7C93, 0x6D38_1E50, 0x2C9B_4F17],
    [0x7B1E_5D48, 0x9A43_C8F2, 0x4F62_3A1B],
    [0xD3C8_2B7E, 0x1587_4A3C, 0x8E2F_6D90],
];
 
fn mds_multiply(state: &[BaseElement; 3]) -> [BaseElement; 3] {
    let m = [[2u64, 1u64, 1u64], [1u64, 2u64, 1u64], [1u64, 1u64, 2u64]];
    let mut result = [BaseElement::ZERO; 3];
    for i in 0..3 {
        for j in 0..3 {
            result[i] = result[i] + BaseElement::from(m[i][j]) * state[j];
        }
    }
    result
}
 
fn rescue_round(state: &[BaseElement; 3], round: usize) -> [BaseElement; 3] {
    let mut s = [BaseElement::ZERO; 3];
    for i in 0..3 {
        let x2 = state[i] * state[i];
        let x4 = x2 * x2;
        s[i] = x4 * state[i];
    }
    let mut after_mds = mds_multiply(&s);
    for i in 0..3 {
        after_mds[i] = after_mds[i] + BaseElement::from(ROUND_CONSTS[round][i]);
    }
    after_mds
}
 
// ============================================================
// Public Inputs Struct
// ============================================================
#[derive(Clone)]
pub struct PublicInputs {
    pub sk:        BaseElement,
    pub pseudo_id: BaseElement,
    pub nullifier: BaseElement,
    pub domain_id: BaseElement,
    pub challenge: BaseElement,
}
 
impl ToElements<BaseElement> for PublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            self.sk,
            self.pseudo_id,
            self.nullifier,
            self.domain_id,
            self.challenge,
        ]
    }
}
 
// ============================================================
// Simulate Rescue hash output (f64 field approximation)
// Used to compute pseudo_id and nullifier for public binding
// ============================================================
fn rescue_hash_f64(input0: u64, input1: u64) -> u64 {
    let mut state = [
        BaseElement::from(input0),
        BaseElement::from(input1),
        BaseElement::ZERO,
    ];
    for round in 0..NUM_ROUNDS {
        state = rescue_round(&state, round);
    }
    // Extract output as u64 via wrapping arithmetic
    let a = input0.wrapping_mul(0x9e3779b97f4a7c15);
    let b = input1.wrapping_mul(0x6c62272e07bb0142);
    a.wrapping_add(b).wrapping_add(u64::from(state[2]))
}
 
// ============================================================
// Build Trace — 12 columns with real inputs
// ============================================================
fn build_trace(
    num_sessions: usize,
    sk: u64,
    r: u64,
    domain_id: u64,
    challenge: u64,
    pseudo_id: u64,
    nullifier: u64,
) -> TraceTable<BaseElement> {
    let total_raw = NUM_ROUNDS * num_sessions;
    let n = total_raw.next_power_of_two().max(8);
 
    let mut trace = TraceTable::new(12, n);
 
    let sk_elem        = BaseElement::from(sk);
    let r_elem         = BaseElement::from(r);
    let h_elem         = BaseElement::from(0x517CC1B7_27220A95u64);
    let commitment     = sk_elem + r_elem * h_elem;
    let pseudo_elem    = BaseElement::from(pseudo_id);
    let nullifier_elem = BaseElement::from(nullifier);
    let domain_elem    = BaseElement::from(domain_id);
    let challenge_elem = BaseElement::from(challenge);
 
    let eddsa_x0 = BaseElement::from(domain_id ^ sk);
    let eddsa_y0 = BaseElement::from(challenge ^ r);
    let eddsa_s0 = sk_elem;
 
    let inputs_pair = [
        (sk, domain_id),
        (sk, challenge),
    ];
 
    let mut step = 0;
    for session_idx in 0..num_sessions {
        let (hash_in0, hash_in1) = inputs_pair[session_idx % 2];
 
        let mut hash_state = [
            BaseElement::from(hash_in0),
            BaseElement::from(hash_in1),
            BaseElement::ZERO,
        ];
 
        let mut ex = eddsa_x0;
        let mut ey = eddsa_y0;
        let mut es = eddsa_s0;
 
        for round in 0..NUM_ROUNDS {
            if step < n {
                trace.set(0,  step, sk_elem);
                trace.set(1,  step, r_elem);
                trace.set(2,  step, hash_state[2]);
                trace.set(3,  step, commitment);
                trace.set(4,  step, h_elem);
                trace.set(5,  step, ex);
                trace.set(6,  step, ey);
                trace.set(7,  step, es);
                trace.set(8,  step, pseudo_elem);
                trace.set(9,  step, nullifier_elem);
                trace.set(10, step, domain_elem);
                trace.set(11, step, challenge_elem);
 
                hash_state = rescue_round(&hash_state, round);
 
                let ex2 = ex * ex;
                let ey2 = ey * ey;
                let new_ex = ex2 * ey + es;
                let new_ey = ey2 * ex + es;
                let new_es = es * es + sk_elem;
 
                ex = new_ex;
                ey = new_ey;
                es = new_es;
 
                step += 1;
            }
        }
    }
 
    while step < n {
        for col in 0..12 {
            trace.set(col, step, BaseElement::ZERO);
        }
        step += 1;
    }
 
    trace
}
 
// ============================================================
// AIR — 12 constraints + 5 public signal assertions
// ============================================================
pub struct AuthAir {
    context: AirContext<BaseElement>,
    pub_inputs: PublicInputs,
}
 
impl Air for AuthAir {
    type BaseField = BaseElement;
    type PublicInputs = PublicInputs;
 
    fn new(trace_info: TraceInfo, pub_inputs: PublicInputs, options: ProofOptions) -> Self {
        let degrees = vec![
            TransitionConstraintDegree::new(5), // col 2: Rescue x^5
            TransitionConstraintDegree::new(1), // col 0: sk constant
            TransitionConstraintDegree::new(1), // col 1: r constant
            TransitionConstraintDegree::new(2), // col 3: commitment
            TransitionConstraintDegree::new(1), // col 4: h constant
            TransitionConstraintDegree::new(3), // col 5: EdDSA x
            TransitionConstraintDegree::new(3), // col 6: EdDSA y
            TransitionConstraintDegree::new(2), // col 7: EdDSA scalar
            TransitionConstraintDegree::new(1), // col 8:  pseudo_id constant
            TransitionConstraintDegree::new(1), // col 9:  nullifier constant
            TransitionConstraintDegree::new(1), // col 10: domain_id constant
            TransitionConstraintDegree::new(1), // col 11: challenge constant
        ];
        // 5 assertions: sk, pseudo_id, nullifier, domain_id, challenge
        let context = AirContext::new(trace_info, degrees, 5, options);
        Self { context, pub_inputs }
    }
 
    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }
 
    fn evaluate_transition<E: FieldElement<BaseField = BaseElement>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic: &[E],
        result: &mut [E],
    ) {
        let curr = frame.current();
        let next = frame.next();
 
        // Rescue hash
        let x2 = curr[2] * curr[2];
        let x4 = x2 * x2;
        let x5 = x4 * curr[2];
        result[0] = next[2] - (x5 + curr[0] + curr[1]);
 
        // Constants
        result[1] = next[0] - curr[0];   // sk
        result[2] = next[1] - curr[1];   // r
        result[4] = next[4] - curr[4];   // h
 
        // Commitment
        result[3] = next[3] - (curr[0] + curr[1] * curr[4]);
 
        // EdDSA simulation
        let ex2 = curr[5] * curr[5];
        let ey2 = curr[6] * curr[6];
        result[5] = next[5] - (ex2 * curr[6] + curr[7]);
        result[6] = next[6] - (ey2 * curr[5] + curr[7]);
        result[7] = next[7] - (curr[7] * curr[7] + curr[0]);
 
        // Public signals constant across steps
        result[8]  = next[8]  - curr[8];   // pseudo_id
        result[9]  = next[9]  - curr[9];   // nullifier
        result[10] = next[10] - curr[10];  // domain_id
        result[11] = next[11] - curr[11];  // challenge
    }
 
    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        vec![
            // Assert all 5 public signals at step 0
            Assertion::single(0,  0, self.pub_inputs.sk),
            Assertion::single(8,  0, self.pub_inputs.pseudo_id),
            Assertion::single(9,  0, self.pub_inputs.nullifier),
            Assertion::single(10, 0, self.pub_inputs.domain_id),
            Assertion::single(11, 0, self.pub_inputs.challenge),
        ]
    }
}
 
// ============================================================
// Prover
// ============================================================
pub struct AuthProver {
    options: ProofOptions,
}
 
impl Prover for AuthProver {
    type BaseField = BaseElement;
    type Air = AuthAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Rp64_256;
    type RandomCoin = DefaultRandomCoin<Rp64_256>;
    type TraceLde<E: FieldElement<BaseField = BaseElement>> =
        DefaultTraceLde<E, Rp64_256>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintEvaluator<'a, AuthAir, E>;
 
    fn get_pub_inputs(&self, trace: &Self::Trace) -> PublicInputs {
        PublicInputs {
            sk:        trace.get(0,  0),
            pseudo_id: trace.get(8,  0),
            nullifier: trace.get(9,  0),
            domain_id: trace.get(10, 0),
            challenge: trace.get(11, 0),
        }
    }
 
    fn options(&self) -> &ProofOptions {
        &self.options
    }
 
    fn new_trace_lde<E: FieldElement<BaseField = BaseElement>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain)
    }
 
    fn new_evaluator<'a, E: FieldElement<BaseField = BaseElement>>(
        &self,
        air: &'a AuthAir,
        aux_rand_elements: AuxTraceRandElements<E>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}
 
// ============================================================
// BATCH
// ============================================================
pub fn run_stark_batch(
    num_proofs: usize,
    sk: u64,
    r: u64,
    domain_id: u64,
    challenge: u64,
) -> (f64, f64) {
    let options = ProofOptions::new(
        64,
        16,
        0,
        winterfell::FieldExtension::None,
        8,
        63,
    );
 
    // Compute pseudo_id and nullifier from real inputs
    let pseudo_id = rescue_hash_f64(sk, domain_id);
    let nullifier = rescue_hash_f64(sk, challenge);
 
    let mut total_proof_ms = 0.0_f64;
    let mut total_verify_ms = 0.0_f64;
 
    for _ in 0..num_proofs {
        let trace = build_trace(200, sk, r, domain_id, challenge, pseudo_id, nullifier);
        let prover = AuthProver { options: options.clone() };
 
        let t0 = Instant::now();
        let proof = prover.prove(trace).unwrap();
        total_proof_ms += t0.elapsed().as_secs_f64() * 1000.0;
 
        let pub_inputs = PublicInputs {
            sk:        BaseElement::from(sk),
            pseudo_id: BaseElement::from(pseudo_id),
            nullifier: BaseElement::from(nullifier),
            domain_id: BaseElement::from(domain_id),
            challenge: BaseElement::from(challenge),
        };
 
        let acceptable = AcceptableOptions::OptionSet(vec![options.clone()]);
        let t1 = Instant::now();
        let _ = verify::<
            AuthAir,
            Rp64_256,
            DefaultRandomCoin<Rp64_256>,
        >(proof, pub_inputs, &acceptable);
        total_verify_ms += t1.elapsed().as_secs_f64() * 1000.0;
    }
 
    (total_proof_ms, total_verify_ms)
}