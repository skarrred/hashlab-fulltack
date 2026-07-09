/*
 * knowledge.js — curated explanations for the Hash Bot panel. No hashing
 * logic here, just text — mirrors the spirit of the original knowledge.py.
 */
const HashLabKnowledge = (() => {

  const DESCRIPTIONS = {
    "MD5": "MD5 produces a 128-bit digest and was once the default choice everywhere. " +
           "It's fast — too fast, and collisions are now practical to engineer, which is " +
           "exactly what a password hash must never allow. Good for checksums, bad for secrets.",
    "SHA-1": "SHA-1 produces a 160-bit digest. It held up longer than MD5, but researchers " +
             "demonstrated a practical collision in 2017 (\"SHAttered\"). Deprecated for any " +
             "security-relevant use, including password storage.",
    "SHA-256": "SHA-256 is part of the SHA-2 family and produces a 256-bit digest. It's the " +
               "workhorse of modern cryptography — widely trusted, no known practical breaks — " +
               "but it's still a *fast* general-purpose hash, so on its own it's not ideal for " +
               "password storage without a slow KDF wrapped around it.",
    "SHA-384": "SHA-384 is SHA-512 truncated to a 384-bit output, run with different initial " +
               "constants. Same internal machinery as SHA-512, just a shorter final digest.",
    "SHA-512": "SHA-512 produces a 512-bit digest using 64-bit internal words, which makes it " +
               "faster than SHA-256 on 64-bit hardware despite the bigger output. Still a fast " +
               "hash, not a password KDF.",
  };

  function describe(name) {
    return DESCRIPTIONS[name] || "";
  }

  function describeSwitch(oldName, newName) {
    const oldAlgo = HashLabCore.getAlgorithm(oldName);
    const newAlgo = HashLabCore.getAlgorithm(newName);
    let note = `Switched to ${newName}. ${describe(newName)}`;
    if (oldAlgo && newAlgo && oldAlgo.status !== newAlgo.status) {
      note += newAlgo.status === HashLabCore.SECURE
        ? ` That's a step up from ${oldName} — ${oldName} is in the "Insecure" bucket for a reason.`
        : ` Heads up — ${newName} is in the "Insecure" bucket, unlike ${oldName}.`;
    }
    return note;
  }

  const QUESTIONS = [
    {
      chip: "Why salt a password?",
      answer: "A salt is a random value mixed in before hashing so two identical passwords " +
              "produce two different digests. Without it, an attacker can precompute a table " +
              "of hash → common-password lookups once and reuse it against every account " +
              "(a \"rainbow table\"). With a unique salt per user, that precomputation stops working.",
    },
    {
      chip: "Why not just compare passwords?",
      answer: "Storing or comparing raw passwords means anyone who reads the database (or a " +
              "backup, or a log file) gets every password in plain text. Hashing means only a " +
              "one-way digest is ever stored — even the app itself can't recover the original " +
              "password from it.",
    },
    {
      chip: "Why is MD5/SHA-1 \"insecure\"?",
      answer: "Both have practical collision attacks — two different inputs can be engineered " +
              "to produce the same digest. That undermines the core guarantee a hash is supposed " +
              "to provide, so neither should be used anywhere security matters, passwords included.",
    },
    {
      chip: "What should real logins use?",
      answer: "A slow, purpose-built password KDF — bcrypt, scrypt, or Argon2 — combined with a " +
              "unique per-user salt. These are deliberately slow and tunable, which makes brute-" +
              "forcing millions of guesses per second impractical, unlike the fast general-purpose " +
              "hashes in this demo.",
    },
  ];

  return { describe, describeSwitch, QUESTIONS };
})();
