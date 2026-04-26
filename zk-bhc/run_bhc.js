const runBHCInternal = require("./measure");

async function runBHC() {
    return await runBHCInternal();
}

module.exports = runBHC;

if (require.main === module) {
    runBHC().then(res => {
        console.log("BHC RESULT:", res);
        process.exit(0);
    });
}