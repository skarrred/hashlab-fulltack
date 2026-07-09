/*
 * md5.js — small MD5 implementation (RFC 1321), used only so the "MD5"
 * option in the algorithm list has something real to run. SubtleCrypto
 * deliberately doesn't ship MD5 since it's broken — which is the whole
 * point of keeping it in the "Insecure" bucket here.
 *
 * Verified against known test vectors:
 *   md5("")      = d41d8cd98f00b204e9800998ecf8427e
 *   md5("abc")   = 900150983cd24fb0d6963f7d28e17f72
 */
const HashLabMD5 = (() => {
  function rotl(x, c) { return (x << c) | (x >>> (32 - c)); }
  function add32(a, b) { return (a + b) >>> 0; }

  const K = new Uint32Array([
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
  ]);
  const S = [
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
  ];

  // md5Bytes: Uint8Array -> Uint8Array(16)
  function md5Bytes(inputBytes) {
    const bytes = Array.from(inputBytes);
    const origLenBits = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 0; i < 8; i++) {
      bytes.push((origLenBits / Math.pow(2, 8 * i)) & 0xff);
    }

    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;

    for (let chunkStart = 0; chunkStart < bytes.length; chunkStart += 64) {
      const M = new Uint32Array(16);
      for (let j = 0; j < 16; j++) {
        const o = chunkStart + j * 4;
        M[j] = bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24);
      }
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        F = add32(add32(add32(F, A), K[i]), M[g]);
        A = D; D = C; C = B;
        B = add32(B, rotl(F, S[i]));
      }
      a0 = add32(a0, A); b0 = add32(b0, B); c0 = add32(c0, C); d0 = add32(d0, D);
    }

    const out = new Uint8Array(16);
    [a0, b0, c0, d0].forEach((n, idx) => {
      for (let i = 0; i < 4; i++) out[idx * 4 + i] = (n >>> (i * 8)) & 0xff;
    });
    return out;
  }

  function md5Hex(inputBytes) {
    const digest = md5Bytes(inputBytes);
    return Array.from(digest).map(b => b.toString(16).padStart(2, "0")).join("");
  }

  return { md5Bytes, md5Hex };
})();
