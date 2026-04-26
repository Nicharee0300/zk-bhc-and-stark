const { execSync } = require("child_process");
const path = require("path");
 
// Windows
const EXE = path.join(__dirname, "target", "release", "stark_project_v4.exe");
// Linux/Mac: const EXE = path.join(__dirname, "target", "release", "stark_project_v4");
 
// ============================
// Single run — รัน 1 proof แล้ว return { proof_time, verify_time }
// ตรงกับ interface ของ SNARK, MT-ZK ฯลฯ ใน experiment.js
// ============================
async function runStark() {
    const cmd = `"${EXE}" proof 1`;
    const output = execSync(cmd, { encoding: "utf-8" }).trim();
    const data = JSON.parse(output);
 
    return {
        proof_time: data.proof_time_ms,
        verify_time: data.verify_time_ms
    };
}
 
module.exports = runStark;
 
// ============================
// Standalone benchmark (node run_stark.js)
// ============================
if (require.main === module) {
    const NUM_PROOFS_LIST = [1, 5, 10, 20];
 
    async function main() {
        console.log("=== STARK Benchmark ===\n");
 
        const results = [];
 
        for (const n of NUM_PROOFS_LIST) {
            let totalProof = 0;
            let totalVerify = 0;
 
            process.stdout.write(`  n=${n} proofs... `);
 
            for (let i = 0; i < n; i++) {
                const r = await runStark();
                totalProof += r.proof_time;
                totalVerify += r.verify_time;
            }
 
            results.push({
                num_proofs: n,
                proof_time_ms: totalProof,
                verify_time_ms: totalVerify
            });
 
            console.log(`proof: ${totalProof.toFixed(1)}ms | verify: ${totalVerify.toFixed(1)}ms`);
        }
 
        console.log("\n=== JSON OUTPUT ===");
        console.log(JSON.stringify(results, null, 2));
    }
 
    main().catch(console.error);
}