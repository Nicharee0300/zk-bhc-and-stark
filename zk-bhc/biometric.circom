pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";

template BiometricZK() {

    signal input bio[16];
    signal input salt;
    signal input stored_hash;

    signal output match;

    // -------- STEP 1: hash เป็นกลุ่ม --------
    component h1 = Poseidon(4);
    component h2 = Poseidon(4);
    component h3 = Poseidon(4);
    component h4 = Poseidon(4);

    // group 1
    for (var i = 0; i < 4; i++) {
        h1.inputs[i] <== bio[i];
    }

    // group 2
    for (var i = 0; i < 4; i++) {
        h2.inputs[i] <== bio[i+4];
    }

    // group 3
    for (var i = 0; i < 4; i++) {
        h3.inputs[i] <== bio[i+8];
    }

    // group 4
    for (var i = 0; i < 4; i++) {
        h4.inputs[i] <== bio[i+12];
    }

    // -------- STEP 2: รวม hash --------
    component finalHash = Poseidon(5);

    finalHash.inputs[0] <== h1.out;
    finalHash.inputs[1] <== h2.out;
    finalHash.inputs[2] <== h3.out;
    finalHash.inputs[3] <== h4.out;
    finalHash.inputs[4] <== salt;

    // -------- STEP 3: compare --------
    signal diff;
    diff <== finalHash.out - stored_hash;
    diff === 0;

    match <== 1;
}

component main = BiometricZK();