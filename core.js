/*
 * core.js — the actual hashing & strength logic for HashLab (web edition).
 *
 * A faithful port of the original project's core.py: same algorithm
 * catalogue, same entropy-based strength scoring, same "salt goes before
 * the password bytes" hashing convention, same idea of comparing digests
 * rather than raw text. Runs entirely client-side via SubtleCrypto for the
 * SHA family, plus a small MD5 implementation (MD5 isn't available in
 * SubtleCrypto because it's broken — which is exactly why this app keeps
 * it around as the "Insecure" example).
 */

const HashLabCore = (() => {

  // --- Algorithm catalogue --------------------------------------------------

  const MERKLE_DAMGARD =
    "Builds the digest with a Merkle–Damgård construction: the message is " +
    "padded out to a multiple of the block size, then run block-by-block " +
    "through a compression function, each block mixing in the running " +
    "state left by the one before it.";

  const SECURE = "secure";
  const LEGACY = "legacy";

  const ALGORITHMS = [
    { name: "MD5", bits: 128, block: 64, status: LEGACY, statusLabel: "Insecure",
      note: MERKLE_DAMGARD + " MD5 is cryptographically broken (collisions are practical)." },
    { name: "SHA-1", bits: 160, block: 64, status: LEGACY, statusLabel: "Insecure",
      note: MERKLE_DAMGARD + " SHA-1 is also broken and deprecated for security use." },
    { name: "SHA-256", bits: 256, block: 64, status: SECURE, statusLabel: "Secure",
      note: MERKLE_DAMGARD },
    { name: "SHA-384", bits: 384, block: 128, status: SECURE, statusLabel: "Secure",
      note: MERKLE_DAMGARD },
    { name: "SHA-512", bits: 512, block: 128, status: SECURE, statusLabel: "Secure",
      note: MERKLE_DAMGARD },
  ];

  function getAlgorithm(name) {
    return ALGORITHMS.find(a => a.name === name);
  }

  function defaultAlgorithm() {
    return getAlgorithm("SHA-256");
  }

  // --- Hashing ---------------------------------------------------------------

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function toHex(buf) {
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const clean = hex.trim();
    if (clean.length === 0) return new Uint8Array(0);
    if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
      // Not valid hex -- fall back to treating it as literal text, same
      // as core.py's except ValueError fallback.
      return utf8Bytes(clean);
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function concatBytes(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  const SUBTLE_NAMES = {
    "SHA-1": "SHA-1",
    "SHA-256": "SHA-256",
    "SHA-384": "SHA-384",
    "SHA-512": "SHA-512",
  };

  // computeHash(algorithm, text, salt) -> Promise<{hexDigest, ...}>
  async function computeHash(algorithm, text, salt = "") {
    const data = utf8Bytes(text);
    const saltBytes = salt ? hexToBytes(salt) : new Uint8Array(0);
    const hashInput = concatBytes(saltBytes, data);

    let hexDigest;
    if (algorithm.name === "MD5") {
      hexDigest = HashLabMD5.md5Hex(hashInput);
    } else {
      const subtleName = SUBTLE_NAMES[algorithm.name];
      const digestBuf = await crypto.subtle.digest(subtleName, hashInput);
      hexDigest = toHex(digestBuf);
    }

    return {
      algorithm,
      inputText: text,
      saltText: salt,
      saltBytes,
      hashInputBytes: hashInput,
      hexDigest,
      digestSizeBytes: algorithm.bits / 8,
      blockSizeBytes: algorithm.block,
    };
  }

  // Constant-time-ish comparison. True constant-time string comparison
  // isn't really achievable in JS at this layer, but this mirrors the
  // *intent* of hmac.compare_digest: compare digests, never raw text.
  function hashesMatch(hexA, hexB) {
    if (hexA.length !== hexB.length) return false;
    let diff = 0;
    for (let i = 0; i < hexA.length; i++) {
      diff |= hexA.charCodeAt(i) ^ hexB.charCodeAt(i);
    }
    return diff === 0;
  }

  function randomSaltHex(bytesLen = 8) {
    const arr = new Uint8Array(bytesLen);
    crypto.getRandomValues(arr);
    return toHex(arr.buffer);
  }

  // --- Strength evaluation ----------------------------------------------------
  // Direct port of core.py's strength_eval: entropy from charset size and
  // unique-character count (repeats count for less), then bucketed 0..5,
  // with a common-password list override.

  const COMMON_PASSWORDS = new Set([
    "password", "123456", "123456789", "12345678", "12345", "1234", "1234567",
    "qwerty", "qwertyuiop", "letmein", "admin", "welcome", "iloveyou", "monkey",
    "dragon", "111111", "abc123", "password1", "sunshine", "princess",
    "football", "baseball", "shadow", "master", "superman", "trustno1",
    "michael", "ninja", "qazwsx", "1q2w3e4r", "passw0rd", "starwars",
  ]);

  function strengthEval(password) {
    const length = password.length;
    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasDigit = /[0-9]/.test(password);
    const hasSymbol = [...password].some(c => !/[a-zA-Z0-9]/.test(c));

    if (length === 0) {
      return { percent: 0, level: 0, label: "Empty", entropyBits: 0, length: 0,
               hasLower: false, hasUpper: false, hasDigit: false, hasSymbol: false, isCommon: false };
    }

    let charset = 0;
    charset += hasLower ? 26 : 0;
    charset += hasUpper ? 26 : 0;
    charset += hasDigit ? 10 : 0;
    charset += hasSymbol ? 33 : 0;
    charset = Math.max(charset, 1);
    const bitsPerChar = Math.log2(charset);

    const uniqueChars = new Set([...password]);
    const uniqueCount = uniqueChars.size;
    const repeats = length - uniqueCount;
    const adjusted = uniqueCount * bitsPerChar + repeats * bitsPerChar * 0.15;

    let percent = Math.max(0, Math.min(100, (adjusted / 70.0) * 100));

    let level, label;
    if (percent < 20) { level = 1; label = "Very Weak"; }
    else if (percent < 40) { level = 2; label = "Weak"; }
    else if (percent < 60) { level = 3; label = "Fair"; }
    else if (percent < 80) { level = 4; label = "Strong"; }
    else { level = 5; label = "Very Strong"; }

    if (uniqueCount <= 2 && length >= 4) {
      level = Math.min(level, 1);
      label = "Very Weak";
      percent = Math.min(percent, 15.0);
    }

    const isCommon = COMMON_PASSWORDS.has(password.toLowerCase());
    if (isCommon) {
      level = 1;
      label = "Very Weak";
      percent = Math.min(percent, 10.0);
    }

    return { percent, level, label, entropyBits: adjusted, length,
             hasLower, hasUpper, hasDigit, hasSymbol, isCommon };
  }

  // --- "See how this works" step-by-step report -------------------------------

  async function buildWorkingReport(algorithm, password, confirm, salt = "") {
    const steps = [];

    steps.push({
      title: "1 · Capture the input",
      lines: [
        password ? `Password field: ${password.length} character(s).` : "Password field is empty.",
        confirm ? `Confirm field: ${confirm.length} character(s).` : "Confirm field is empty.",
      ],
      mono: [],
    });

    const pwHash = password ? await computeHash(algorithm, password, salt) : null;
    const cfHash = confirm ? await computeHash(algorithm, confirm, salt) : null;

    let stepNo = 2;
    if (pwHash) {
      const preview = toHex(pwHash.hashInputBytes.slice(0, 8).buffer ? pwHash.hashInputBytes.slice(0,8) : pwHash.hashInputBytes.slice(0,8));
      steps.push({
        title: "2 · Encode to bytes (UTF-8)",
        lines: [`"${password}"  →  ${utf8Bytes(password).length} byte(s)`],
        mono: [`first bytes: ${toHex(utf8Bytes(password).slice(0, 8))}${utf8Bytes(password).length > 8 ? "…" : ""}`],
      });
      stepNo = 3;
      if (salt) {
        steps.push({
          title: `${stepNo} · Mix in the salt`,
          lines: [`Salt value: ${salt}`, "The salt bytes are placed before the password bytes before hashing."],
          mono: [`salt bytes: ${toHex(pwHash.saltBytes)}`],
        });
        stepNo += 1;
      }
      steps.push({
        title: `${stepNo} · Run ${algorithm.name}`,
        lines: [
          algorithm.note,
          `Internal block size: ${algorithm.block} bytes   ·   Output size: ${pwHash.digestSizeBytes} bytes (${algorithm.bits} bits)`,
        ],
        mono: [],
      });
      stepNo += 1;
      steps.push({
        title: `${stepNo} · Resulting digest (password)`,
        lines: [],
        mono: [pwHash.hexDigest],
      });
    } else {
      stepNo = 2;
    }

    let match = null;
    if (cfHash) {
      steps.push({
        title: `${stepNo + 1} · Hash the confirmation the same way`,
        lines: [],
        mono: [cfHash.hexDigest],
      });
      match = pwHash ? hashesMatch(pwHash.hexDigest, cfHash.hexDigest) : false;
      steps.push({
        title: `${stepNo + 2} · Compare digests — not the raw text`,
        lines: [
          match ? "Digests match → passwords are identical." : "Digests differ → passwords do not match.",
          "The comparison walks every character so timing can't leak where two strings first differ — the same spirit as hmac.compare_digest.",
        ],
        mono: [],
      });
    }

    steps.push({
      title: "Good to know",
      lines: ["This demo can show the raw algorithm output with or without a salt. " +
        "Real password storage should use a unique salt and a slow, purpose-built KDF " +
        "(bcrypt, scrypt or Argon2) — fast general-purpose hashes like these are cheap to brute-force at scale."],
      mono: [],
    });

    return { steps, match, passwordHash: pwHash, confirmHash: cfHash };
  }

  return {
    ALGORITHMS, SECURE, LEGACY,
    getAlgorithm, defaultAlgorithm,
    computeHash, hashesMatch, randomSaltHex, toHex,
    strengthEval, buildWorkingReport,
  };
})();
