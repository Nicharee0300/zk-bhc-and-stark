# ZK-BHC Project

Zero-Knowledge Biometric Hash Commitment for DeFi authentication

## Setup

### 1. install dependencies
npm install

### 2. Compile circuit (create .zkey and .wasm)
circom biometric.circom --wasm --r1cs --sym

### 3. Setup proving key
snarkjs groth16 setup biometric.r1cs powersOfTau28_hez_final_15.ptau biometric_0000.zkey
snarkjs zkey contribute biometric_0000.zkey biometric_final.zkey --name="contribution"
snarkjs zkey export verificationkey biometric_final.zkey verification_key.json

### 4. Generate hash for input
node generate_hash.js

### 5. run proof
node measure.js