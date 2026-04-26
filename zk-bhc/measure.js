const snarkjs = require("snarkjs");
const fs = require("fs");
const { performance } = require("perf_hooks");

async function runBHCInternal() {

    // โหลด input
    const input = JSON.parse(fs.readFileSync("input.json", "utf8"));

    // 🔥 PROOF
    const startProof = performance.now();

    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        input,
        "biometric_js/biometric.wasm",
        "biometric_final.zkey"
    );

    const endProof = performance.now();

    // save เหมือนเดิม (optional แต่ดี)
    fs.writeFileSync("proof.json", JSON.stringify(proof, null, 2));
    fs.writeFileSync("public.json", JSON.stringify(publicSignals, null, 2));

    // 🔥 VERIFY
    const vKey = JSON.parse(fs.readFileSync("verification_key.json", "utf8"));

    const startVerify = performance.now();

    await snarkjs.groth16.verify(vKey, publicSignals, proof);

    const endVerify = performance.now();

    return {
        proof_time: endProof - startProof,
        verify_time: endVerify - startVerify
    };
}

module.exports = runBHCInternal;


// run ตรง ๆ ได้เหมือนเดิม
if (require.main === module) {
    runBHCInternal().then(res => {
        console.log("BHC RESULT:", res);
        process.exit(0);
    });
}