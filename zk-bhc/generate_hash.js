const circomlib = require("circomlibjs");

async function main() {
    const poseidon = await circomlib.buildPoseidon();

    const bio = [10,20,30,40,50,60,70,80,90,10,20,30,40,50,60,70];
    const salt = 123;

    // -------- group hash --------
    const h1 = poseidon(bio.slice(0,4));
    const h2 = poseidon(bio.slice(4,8));
    const h3 = poseidon(bio.slice(8,12));
    const h4 = poseidon(bio.slice(12,16));

    // -------- final hash --------
    const final = poseidon([h1, h2, h3, h4, salt]);

    console.log("Stored Hash:", poseidon.F.toString(final));
}

main();