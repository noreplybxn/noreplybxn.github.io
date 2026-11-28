// ============================================================================
// SLIP39 Core Implementation
// Pure JavaScript implementation of SLIP-0039: Shamir's Secret-Sharing
// for Mnemonic Codes (https://github.com/satoshilabs/slips/blob/master/slip-0039.md)
// Fully compatible with Electrum Wallet, Trezor hardware wallets, and SatoshiLabs reference spec.
// ============================================================================

const SLIP39 = (() => {
  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------
  const RADIX_BITS = 10;
  const RADIX = 1 << RADIX_BITS; // 1024
  const ID_LENGTH_BITS = 15;
  const EXTENDABLE_FLAG_LENGTH_BITS = 1;
  const ITERATION_EXP_LENGTH_BITS = 4;
  const ID_EXP_LENGTH_WORDS = 2;
  const GROUP_PREFIX_LENGTH_WORDS = ID_EXP_LENGTH_WORDS + 1;
  const MAX_SHARE_COUNT = 16;
  const CHECKSUM_LENGTH_WORDS = 3;
  const DIGEST_LENGTH_BYTES = 4;
  const DIGEST_INDEX = 254;
  const SECRET_INDEX = 255;
  const ROUND_COUNT = 4;
  const BASE_ITERATION_COUNT = 10000;
  const MIN_STRENGTH_BITS = 128;

  // ---------------------------------------------------------------------------
  // SHA-256 & HMAC-SHA256 Digest Functions
  // ---------------------------------------------------------------------------
  function sha256(bytes) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

    const len = bytes.length;
    const bitLen = len * 8;
    const paddedLen = Math.floor((len + 9 + 63) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[len] = 0x80;

    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 4, bitLen & 0xffffffff, false);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

    const w = new Uint32Array(64);
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

    for (let i = 0; i < paddedLen; i += 64) {
      for (let j = 0; j < 16; j++) {
        w[j] = view.getUint32(i + j * 4, false);
      }
      for (let j = 16; j < 64; j++) {
        const s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        const s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }

      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;

      for (let j = 0; j < 64; j++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const temp1 = (h + S1 + ch + K[j] + w[j]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;

        h = g; g = f; f = e; e = (d + temp1) | 0;
        d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }

      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }

    const result = new Uint8Array(32);
    const resView = new DataView(result.buffer);
    resView.setUint32(0, h0, false);
    resView.setUint32(4, h1, false);
    resView.setUint32(8, h2, false);
    resView.setUint32(12, h3, false);
    resView.setUint32(16, h4, false);
    resView.setUint32(20, h5, false);
    resView.setUint32(24, h6, false);
    resView.setUint32(28, h7, false);
    return result;
  }

  function hmacSha256(keyBytes, dataBytes) {
    let key = keyBytes;
    if (key.length > 64) {
      key = sha256(key);
    }
    const paddedKey = new Uint8Array(64);
    paddedKey.set(key);

    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      ipad[i] = paddedKey[i] ^ 0x36;
      opad[i] = paddedKey[i] ^ 0x5c;
    }

    const inner = new Uint8Array(64 + dataBytes.length);
    inner.set(ipad, 0);
    inner.set(dataBytes, 64);
    const innerHash = sha256(inner);

    const outer = new Uint8Array(64 + 32);
    outer.set(opad, 0);
    outer.set(innerHash, 64);
    return sha256(outer);
  }

  function pbkdf2HmacSha256(passwordBytes, saltBytes, iterations, dkLen) {
    const blocksNeeded = Math.ceil(dkLen / 32);
    const derivedKey = new Uint8Array(dkLen);

    for (let blockIndex = 1; blockIndex <= blocksNeeded; blockIndex++) {
      const saltBlock = new Uint8Array(saltBytes.length + 4);
      saltBlock.set(saltBytes, 0);
      saltBlock[saltBytes.length] = (blockIndex >>> 24) & 0xff;
      saltBlock[saltBytes.length + 1] = (blockIndex >>> 16) & 0xff;
      saltBlock[saltBytes.length + 2] = (blockIndex >>> 8) & 0xff;
      saltBlock[saltBytes.length + 3] = blockIndex & 0xff;

      let u = hmacSha256(passwordBytes, saltBlock);
      const uSum = new Uint8Array(u);

      for (let i = 1; i < iterations; i++) {
        u = hmacSha256(passwordBytes, u);
        for (let j = 0; j < 32; j++) {
          uSum[j] ^= u[j];
        }
      }

      const offset = (blockIndex - 1) * 32;
      const copyLen = Math.min(32, dkLen - offset);
      derivedKey.set(uSum.subarray(0, copyLen), offset);
    }

    return derivedKey;
  }

  // ---------------------------------------------------------------------------
  // GF(256) Arithmetic with generator 3
  // ---------------------------------------------------------------------------
  const EXP_TABLE = new Uint8Array(512);
  const LOG_TABLE = new Uint8Array(256);

  (() => {
    function gf256MulBitwise(a, b) {
      let p = 0;
      for (let counter = 0; counter < 8; counter++) {
        if (b & 1) p ^= a;
        const hi = a & 0x80;
        a = (a << 1) & 0xFF;
        if (hi) a ^= 0x1B;
        b >>= 1;
      }
      return p;
    }

    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP_TABLE[i] = x;
      EXP_TABLE[i + 255] = x;
      LOG_TABLE[x] = i;
      x = gf256MulBitwise(x, 3);
    }
  })();

  function interpolate(shares, targetX) {
    for (const s of shares) {
      if (s.x === targetX) return new Uint8Array(s.data);
    }

    const byteLen = shares[0].data.length;
    let logProd = 0;
    for (const s of shares) {
      logProd += LOG_TABLE[s.x ^ targetX];
    }

    const result = new Uint8Array(byteLen);
    for (const share of shares) {
      let sumLogOthers = 0;
      for (const other of shares) {
        if (other.x !== share.x) {
          sumLogOthers += LOG_TABLE[share.x ^ other.x];
        }
      }

      let logBasisEval = (logProd - LOG_TABLE[share.x ^ targetX] - sumLogOthers) % 255;
      while (logBasisEval < 0) logBasisEval += 255;

      for (let j = 0; j < byteLen; j++) {
        const shareVal = share.data[j];
        if (shareVal !== 0) {
          result[j] ^= EXP_TABLE[(LOG_TABLE[shareVal] + logBasisEval) % 255];
        }
      }
    }
    return result;
  }

  // ---------------------------------------------------------------------------
  // RS1024 Checksum
  // ---------------------------------------------------------------------------
  const RS1024_GEN = [
    0xE0E040, 0x1C1C080, 0x3838100, 0x7070200, 0xE0E0009,
    0x1C0C2412, 0x38086C24, 0x3090FC48, 0x21B1F890, 0x3F3F120
  ];

  function rs1024Polymod(values) {
    let chk = 1;
    for (const v of values) {
      const b = chk >>> 20;
      chk = ((chk & 0xFFFFF) << 10) ^ v;
      for (let i = 0; i < 10; i++) {
        if ((b >>> i) & 1) chk ^= RS1024_GEN[i];
      }
    }
    return chk;
  }

  function getCustomizationString(extendable) {
    return new TextEncoder().encode(extendable ? 'shamir_extendable' : 'shamir');
  }

  function rs1024CreateChecksum(data, extendable) {
    const cs = getCustomizationString(extendable);
    const values = Array.from(cs);
    values.push(...data);
    values.push(0, 0, 0);
    const polymod = rs1024Polymod(values) ^ 1;
    return [
      (polymod >>> 20) & 1023,
      (polymod >>> 10) & 1023,
      polymod & 1023
    ];
  }

  function rs1024VerifyChecksum(data, extendable) {
    const cs = getCustomizationString(extendable);
    const values = Array.from(cs);
    values.push(...data);
    return rs1024Polymod(values) === 1;
  }

  // ---------------------------------------------------------------------------
  // Feistel Cipher (Master Secret Encryption / Decryption)
  // ---------------------------------------------------------------------------
  function getSalt(identifier, extendable) {
    if (extendable) return new Uint8Array();
    const prefix = new TextEncoder().encode('shamir');
    const salt = new Uint8Array(prefix.length + 2);
    salt.set(prefix, 0);
    salt[prefix.length] = (identifier >> 8) & 0xff;
    salt[prefix.length + 1] = identifier & 0xff;
    return salt;
  }

  function feistelEncrypt(masterSecret, passphrase = new Uint8Array(), iterationExponent = 1, identifier = 0, extendable = true) {
    const halfLen = masterSecret.length / 2;
    let l = masterSecret.slice(0, halfLen);
    let r = masterSecret.slice(halfLen);

    const salt = getSalt(identifier, extendable);
    const iterations = Math.floor((BASE_ITERATION_COUNT << iterationExponent) / ROUND_COUNT);

    for (let i = 0; i < ROUND_COUNT; i++) {
      const roundKey = new Uint8Array(1 + passphrase.length);
      roundKey[0] = i;
      roundKey.set(passphrase, 1);

      const roundSalt = new Uint8Array(salt.length + r.length);
      roundSalt.set(salt, 0);
      roundSalt.set(r, salt.length);

      const f = pbkdf2HmacSha256(roundKey, roundSalt, iterations, halfLen);

      const lNew = new Uint8Array(r);
      const rNew = new Uint8Array(halfLen);
      for (let j = 0; j < halfLen; j++) {
        rNew[j] = l[j] ^ f[j];
      }
      l = lNew;
      r = rNew;
    }

    const result = new Uint8Array(masterSecret.length);
    result.set(r, 0);
    result.set(l, halfLen);
    return result;
  }

  function feistelDecrypt(ems, passphrase = new Uint8Array(), iterationExponent = 1, identifier = 0, extendable = true) {
    const halfLen = ems.length / 2;
    let l = ems.slice(0, halfLen);
    let r = ems.slice(halfLen);

    const salt = getSalt(identifier, extendable);
    const iterations = Math.floor((BASE_ITERATION_COUNT << iterationExponent) / ROUND_COUNT);

    for (let i = ROUND_COUNT - 1; i >= 0; i--) {
      const roundKey = new Uint8Array(1 + passphrase.length);
      roundKey[0] = i;
      roundKey.set(passphrase, 1);

      const roundSalt = new Uint8Array(salt.length + r.length);
      roundSalt.set(salt, 0);
      roundSalt.set(r, salt.length);

      const f = pbkdf2HmacSha256(roundKey, roundSalt, iterations, halfLen);

      const lNew = new Uint8Array(r);
      const rNew = new Uint8Array(halfLen);
      for (let j = 0; j < halfLen; j++) {
        rNew[j] = l[j] ^ f[j];
      }
      l = lNew;
      r = rNew;
    }

    const result = new Uint8Array(ems.length);
    result.set(r, 0);
    result.set(l, halfLen);
    return result;
  }

  function createDigest(randomPart, sharedSecret) {
    const hmac = hmacSha256(randomPart, sharedSecret);
    return new Uint8Array(hmac).slice(0, DIGEST_LENGTH_BYTES);
  }

  function splitSecret(threshold, shareCount, sharedSecret) {
    if (threshold === 1) {
      const shares = [];
      for (let i = 0; i < shareCount; i++) {
        shares.push({ x: i, data: new Uint8Array(sharedSecret) });
      }
      return shares;
    }

    const randomShareCount = threshold - 2;
    const shares = [];
    for (let i = 0; i < randomShareCount; i++) {
      const rand = new Uint8Array(sharedSecret.length);
      crypto.getRandomValues(rand);
      shares.push({ x: i, data: rand });
    }

    const randomPart = new Uint8Array(sharedSecret.length - DIGEST_LENGTH_BYTES);
    crypto.getRandomValues(randomPart);

    const digest = createDigest(randomPart, sharedSecret);
    const digestShareData = new Uint8Array(sharedSecret.length);
    digestShareData.set(digest, 0);
    digestShareData.set(randomPart, DIGEST_LENGTH_BYTES);

    const baseShares = [
      ...shares,
      { x: DIGEST_INDEX, data: digestShareData },
      { x: SECRET_INDEX, data: new Uint8Array(sharedSecret) }
    ];

    for (let i = randomShareCount; i < shareCount; i++) {
      shares.push({ x: i, data: interpolate(baseShares, i) });
    }

    return shares;
  }

  function recoverSecretFromShares(threshold, shares) {
    if (threshold === 1) {
      return new Uint8Array(shares[0].data);
    }

    const sharedSecret = interpolate(shares, SECRET_INDEX);
    const digestShare = interpolate(shares, DIGEST_INDEX);

    const digest = digestShare.slice(0, DIGEST_LENGTH_BYTES);
    const randomPart = digestShare.slice(DIGEST_LENGTH_BYTES);

    const expectedDigest = createDigest(randomPart, sharedSecret);
    const isValid = digest.every((b, i) => b === expectedDigest[i]);

    if (!isValid) {
      throw new Error("Invalid digest of the shared secret.");
    }

    return sharedSecret;
  }

  // ---------------------------------------------------------------------------
  // SLIP39 Encoding / Decoding
  // ---------------------------------------------------------------------------
  function encodeShare(id, extendable, iterationExponent, groupIndex, groupThreshold, groupCount, memberIndex, memberThreshold, value) {
    let idExpInt = id << (ITERATION_EXP_LENGTH_BITS + EXTENDABLE_FLAG_LENGTH_BITS);
    idExpInt += (extendable ? 1 : 0) << ITERATION_EXP_LENGTH_BITS;
    idExpInt += iterationExponent;

    const w0 = (idExpInt >>> 10) & 1023;
    const w1 = idExpInt & 1023;

    let val = groupIndex;
    val = (val << 4) + (groupThreshold - 1);
    val = (val << 4) + (groupCount - 1);
    val = (val << 4) + memberIndex;
    val = (val << 4) + (memberThreshold - 1);

    const w2 = (val >>> 10) & 1023;
    const w3 = val & 1023;

    const bitLen = value.length * 8;
    const wordCount = Math.ceil(bitLen / 10);

    let bits = '';
    for (const b of value) bits += b.toString(2).padStart(8, '0');
    const paddingBits = wordCount * 10 - bitLen;
    bits = '0'.repeat(paddingBits) + bits;

    const valueWords = [];
    for (let i = 0; i < bits.length; i += 10) {
      valueWords.push(parseInt(bits.substring(i, i + 10), 2));
    }

    const dataWords = [w0, w1, w2, w3, ...valueWords];
    const checksum = rs1024CreateChecksum(dataWords, extendable);

    return [...dataWords, ...checksum];
  }

  function decodeShare(wordIndices) {
    if (wordIndices.length < 7) {
      throw new Error("Mnemonic too short");
    }

    let extendable = true;
    if (!rs1024VerifyChecksum(wordIndices, true)) {
      if (rs1024VerifyChecksum(wordIndices, false)) {
        extendable = false;
      } else {
        throw new Error("Invalid checksum");
      }
    }

    const data = wordIndices.slice(0, -CHECKSUM_LENGTH_WORDS);

    const idExpInt = (data[0] << 10) | data[1];
    const identifier = idExpInt >>> (EXTENDABLE_FLAG_LENGTH_BITS + ITERATION_EXP_LENGTH_BITS);
    const extendableFlag = Boolean((idExpInt >>> ITERATION_EXP_LENGTH_BITS) & 1);
    const iterationExponent = idExpInt & 0xF;

    const groupWord = data[2];
    const memberWord = data[3];

    const groupIndex = (groupWord >>> 6) & 0xF;
    const groupThreshold = ((groupWord >>> 2) & 0xF) + 1;
    const groupCountHigh = groupWord & 0x3;
    const groupCountLow = (memberWord >>> 8) & 0x3;
    const groupCount = (groupCountHigh << 2 | groupCountLow) + 1;
    const memberIndex = (memberWord >>> 4) & 0xF;
    const memberThreshold = (memberWord & 0xF) + 1;

    const shareDataWords = data.slice(4);
    const totalBits = shareDataWords.length * 10;
    let secretLen;
    for (const tryLen of [36, 32, 24, 20, 16]) {
      const pad = totalBits - tryLen * 8;
      if (pad >= 0 && pad < 10) {
        secretLen = tryLen;
        break;
      }
    }
    if (!secretLen) secretLen = Math.floor(totalBits / 8);
    const paddingBits = totalBits - secretLen * 8;

    let bits = '';
    for (const w of shareDataWords) bits += w.toString(2).padStart(10, '0');
    const payloadBits = bits.substring(paddingBits);

    const shareValue = new Uint8Array(secretLen);
    for (let i = 0; i < secretLen; i++) {
      shareValue[i] = parseInt(payloadBits.substring(i * 8, (i + 1) * 8), 2);
    }

    return {
      identifier,
      extendable: extendableFlag,
      iterationExponent,
      groupIndex,
      groupThreshold,
      groupCount,
      memberIndex,
      memberThreshold,
      shareValue
    };
  }

  function indicesToMnemonic(indices) {
    return indices.map(i => SLIP39_WORDLIST[i]).join(' ');
  }

  function mnemonicToIndices(mnemonic) {
    const words = mnemonic.trim().toLowerCase().split(/\s+/);
    return words.map(word => {
      const idx = SLIP39_WORDLIST.indexOf(word);
      if (idx === -1) throw new Error(`Unknown SLIP39 word: "${word}"`);
      return idx;
    });
  }

  // ---------------------------------------------------------------------------
  // High-Level API
  // ---------------------------------------------------------------------------
  function generateShares(masterSecret, groupThreshold, groups, iterationExponent = 1, passphrase = new Uint8Array(), extendable = true) {
    if (masterSecret.length !== 16 && masterSecret.length !== 32) {
      throw new Error("Master secret must be 16 or 32 bytes");
    }

    const idBytes = new Uint8Array(2);
    crypto.getRandomValues(idBytes);
    const identifier = ((idBytes[0] << 8) | idBytes[1]) & 0x7FFF;

    const ems = feistelEncrypt(masterSecret, passphrase, iterationExponent, identifier, extendable);

    const groupShares = splitSecret(groupThreshold, groups.length, ems);

    const result = [];
    for (let gi = 0; gi < groups.length; gi++) {
      const [memberThreshold, memberCount] = groups[gi];
      const groupSecret = groupShares[gi].data;

      const memberShares = splitSecret(memberThreshold, memberCount, groupSecret);
      const groupMnemonics = [];

      for (let mi = 0; mi < memberCount; mi++) {
        const wordIndices = encodeShare(
          identifier, extendable, iterationExponent,
          gi, groupThreshold, groups.length,
          mi, memberThreshold,
          memberShares[mi].data
        );
        groupMnemonics.push(indicesToMnemonic(wordIndices));
      }
      result.push(groupMnemonics);
    }

    return result;
  }

  function recoverSecret(mnemonics, passphrase = new Uint8Array()) {
    if (mnemonics.length === 0) throw new Error("No mnemonics provided");

    const decodedShares = mnemonics.map(m => {
      const indices = mnemonicToIndices(m);
      return decodeShare(indices);
    });

    const first = decodedShares[0];
    for (const share of decodedShares) {
      if (share.identifier !== first.identifier) throw new Error("Share identifier mismatch");
      if (share.iterationExponent !== first.iterationExponent) throw new Error("Iteration exponent mismatch");
      if (share.groupThreshold !== first.groupThreshold) throw new Error("Group threshold mismatch");
      if (share.groupCount !== first.groupCount) throw new Error("Group count mismatch");
    }

    const groupedShares = {};
    for (const share of decodedShares) {
      if (!groupedShares[share.groupIndex]) {
        groupedShares[share.groupIndex] = [];
      }
      groupedShares[share.groupIndex].push(share);
    }

    const groupShareValues = [];
    for (const [groupIdx, members] of Object.entries(groupedShares)) {
      const memberThreshold = members[0].memberThreshold;
      if (members.length < memberThreshold) {
        throw new Error(`Not enough shares for group ${parseInt(groupIdx) + 1}: need ${memberThreshold}, have ${members.length}`);
      }
      const selectedMembers = members.slice(0, memberThreshold);
      const rawShares = selectedMembers.map(m => ({ x: m.memberIndex, data: m.shareValue }));
      const groupSecret = recoverSecretFromShares(memberThreshold, rawShares);
      groupShareValues.push({ x: parseInt(groupIdx), data: groupSecret });
    }

    if (groupShareValues.length < first.groupThreshold) {
      throw new Error(`Not enough groups: need ${first.groupThreshold}, have ${groupShareValues.length}`);
    }

    const selectedGroups = groupShareValues.slice(0, first.groupThreshold);
    const ems = recoverSecretFromShares(first.groupThreshold, selectedGroups);

    return feistelDecrypt(ems, passphrase, first.iterationExponent, first.identifier, first.extendable);
  }

  function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes;
  }

  return {
    generateShares,
    recoverSecret,
    bytesToHex,
    hexToBytes,
    encodeShare,
    decodeShare,
    indicesToMnemonic,
    mnemonicToIndices,
    MAX_SHARE_COUNT
  };
})();
