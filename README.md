# FHEPasswordHealth — Encrypted Password Health Checker (Zama FHEVM)

**FHEPasswordHealth** is a minimal dApp that checks the *strength policy* of a password **without ever sending the password on-chain or to any server**. Only two encrypted values are submitted to the smart contract:

* **length** (`euint8`)
* **class mask** (`euint8`), where bits represent which character classes appear in the password

The contract compares those encrypted values with a configurable policy and returns **encrypted results**: `ok`, `missingRequired`, and `adviceMask`. Frontend decrypts them either **privately** (EIP‑712 `userDecrypt`) or **publicly** (`publicDecrypt`).

> Contract (Sepolia): `0x1bDaDD733e4e9E0E00FfB20311C42314fDCD255f`

Built with Zama FHEVM and the official Relayer SDK.

---

## Features

* 🔒 **Privacy‑preserving:** password is never transmitted. Only encrypted length & flags go on‑chain.
* 🧮 **On‑chain policy check:** `minLength` and required/recommended classes are read from the contract.
* 🔐 **Two flows:**

  * **Private** — result readable only by the user (EIP‑712 signature + `userDecrypt`).
  * **Public** — result marked as publicly decryptable (`publicDecrypt`).
* 🧩 **Bitmask classes:**

  * `bit0 = lowercase`, `bit1 = UPPERCASE`, `bit2 = digits`, `bit3 = special`.
  * `adviceMask` uses `bit7` to signal *increase length*.
* 💡 **No storage of secrets:** the contract emits only ciphertext handles.
* 🧰 **Clean frontend:** single `index.html` that uses the official `@zama-fhe/relayer-sdk` from CDN.

---

## Repository Layout

```
.
├─ contracts/
│  └─ FHEPasswordHealth.sol        # Solidity contract (Zama FHEVM)
├─ frontend/
│  └─ public/
│     └─ index.html                # dApp UI (this repo’s frontend entry)
├─ server.js                       # tiny static server for COOP/COEP
├─ package.json                    # scripts and deps for the server (optional)
└─ README.md
```

> **Note:** the frontend expects to be served over HTTP (not `file://`) because the Relayer SDK requires COOP/COEP.

---

## Contract API (ABI-level)

* `version() → string`
* `getPolicy() → (uint8 minLength, uint8 requiredMask, uint8 recommendedMask)`
* `checkPrivate(bytes32 lengthExt, bytes32 classesExt, bytes proof) → (bytes32 okCt, bytes32 missingRequiredCt, bytes32 adviceMaskCt)`
* `checkPublic(bytes32 lengthExt, bytes32 classesExt, bytes proof) → (bytes32 okCt, bytes32 missingRequiredCt, bytes32 adviceMaskCt)`
* `event PasswordEvaluated(address user, bytes32 okHandle, bytes32 missingRequiredHandle, bytes32 adviceMaskHandle)`

**Encrypted semantics** (for reference):

* `okCt`: `1 = OK`, `0 = Improve` (as `euint8`)
* `missingRequiredCt`: mask of missing required classes (bits 0..3)
* `adviceMaskCt`: `bit7 = increase length` OR‑ed with missing bits (0..3)

---

## Getting Started

### Prerequisites

* **Node.js** 18+
* **MetaMask** in your browser
* **Sepolia ETH** for gas

### Install & Run

```bash
# 1) Clone your repo
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

# 2) Install deps for the tiny server (if any)
npm install

# 3) Run the server (serves ./frontend/public)
node server.js
# The server usually listens on http://localhost:3000 (or the PORT you configured)
```

Open `http://localhost:<PORT>/` in your browser. The page will:

1. Ask to connect MetaMask and switch to **Sepolia**.
2. Initialize the **Relayer SDK**.
3. Fetch policy from the contract and render it.

### Where to edit

* Frontend is a single page at `frontend/public/index.html`.
* Contract address is already set to `0x1bDaDD733e4e9E0E00FfB20311C42314fDCD255f` inside the HTML.

---

## How It Works (Quick Flow)

1. **Local analysis:** as you type a password, the UI computes `length` and the bit **class mask** locally (never leaves the browser).
2. **Encryption:** Relayer SDK builds an input buffer and encrypts `length:euint8` and `classes:euint8` → produces `handles` + `proof`.
3. **On‑chain call:**

   * **Private:** `checkPrivate(handles[0], handles[1], proof)` — contract grants rights to the user and to itself; frontend then signs an EIP‑712 message and calls `userDecrypt`.
   * **Public:** `checkPublic(...)` — contract additionally makes results publicly decryptable; frontend uses `publicDecrypt`.
4. **Result rendering:** UI decodes `ok`, `missingRequired`, `adviceMask` into human‑readable tips.

---

## Security & Privacy

* **The password string is never sent** anywhere. Only two ciphertexts (length & class mask) and a ZK attestation proof are sent to the contract.
* The contract never stores plaintext; it emits ciphertext handles for optional later decryption.
* For **private decryption**, the contract sets permissions for the caller *and the dApp contract* (required by the KMS for `userDecrypt`).

---

## Development Notes

### Tech stack

* **Solidity:** `@fhevm/solidity/lib/FHE.sol` (official Zama library)
* **Frontend:** `@zama-fhe/relayer-sdk` via CDN + `ethers@6`
* **Network:** Sepolia (Zama)

### Relayer URLs

The demo uses the official services baked into the page:

* Relayer URL: `https://relayer.testnet.zama.cloud`
* Gateway URL: `https://gateway.sepolia.zama.ai/`
* KMS address (Sepolia): `0x1364cBBf2cDF5032C47d8226a6f6FBD2AFCDacAC`

> You can change these in `frontend/public/index.html` if needed.

---

## Troubleshooting

* **“not authorized to user decrypt handle”**

  * Make sure you are using the **updated contract** (it calls `FHE.allowThis(...)` for results) and the UI points to the same address.
* **Relayer init / COOP-COEP errors**

  * Serve the page via HTTP (e.g., `node server.js`, `npx serve`, or any static server). Opening the file directly from disk will not work.
* **Wrong network**

  * Switch MetaMask to **Sepolia**. The UI will attempt to switch automatically.


## License

MIT — see `LICENSE` (or choose any license you prefer).

---

## Acknowledgements

* [Zama FHEVM](https://docs.zama.ai/) — fully homomorphic smart contracts on EVM
* Official [Relayer SDK Guides](https://docs.zama.ai/protocol/relayer-sdk-guides/)
