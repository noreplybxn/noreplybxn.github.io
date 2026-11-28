// ============================================================================
// BIP39 Module
// Handles BIP39 mnemonic validation and entropy extraction
// Reference: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
// ============================================================================

const BIP39 = (() => {
  /**
   * Validate a BIP39 mnemonic and extract entropy bytes.
   *
   * BIP39 encodes entropy as follows:
   * - Entropy: 128, 160, 192, 224, or 256 bits
   * - Checksum: entropy_bits / 32 bits (4, 5, 6, 7, or 8 bits)
   * - Total bits: entropy + checksum = 132, 165, 198, 231, or 264 bits
   * - Words: total / 11 = 12, 15, 18, 21, or 24 words
   *
   * Each word encodes 11 bits from the 2048-word list.
   *
   * @param {string} mnemonic - Space-separated BIP39 mnemonic words
   * @returns {{ valid: boolean, entropy: Uint8Array|null, error: string|null, wordCount: number }}
   */
  async function validateAndExtract(mnemonic) {
    const words = mnemonic.trim().toLowerCase().split(/\s+/).filter(w => w.length > 0);
    const wordCount = words.length;

    // Check word count
    const validWordCounts = [12, 15, 18, 21, 24];
    if (!validWordCounts.includes(wordCount)) {
      return {
        valid: false,
        entropy: null,
        error: `Invalid word count: ${wordCount}. Must be 12, 15, 18, 21, or 24.`,
        wordCount
      };
    }

    // Look up each word in the wordlist
    const indices = [];
    for (let i = 0; i < words.length; i++) {
      const idx = BIP39_WORDLIST.indexOf(words[i]);
      if (idx === -1) {
        return {
          valid: false,
          entropy: null,
          error: `Unknown word at position ${i + 1}: "${words[i]}"`,
          wordCount
        };
      }
      indices.push(idx);
    }

    // Convert indices to a bit string (each index = 11 bits)
    let bits = '';
    for (const idx of indices) {
      bits += idx.toString(2).padStart(11, '0');
    }

    // Split into entropy and checksum
    const entropyBits = (wordCount * 11 * 32) / 33; // entropy = total * 32/33
    const checksumBits = wordCount * 11 - entropyBits;

    const entropyBitStr = bits.substring(0, entropyBits);
    const checksumBitStr = bits.substring(entropyBits);

    // Convert entropy bits to bytes
    const entropyBytes = new Uint8Array(entropyBits / 8);
    for (let i = 0; i < entropyBits; i += 8) {
      entropyBytes[i / 8] = parseInt(entropyBitStr.substring(i, i + 8), 2);
    }

    // Verify checksum: SHA-256 of entropy, take first checksumBits bits
    try {
      const hashBuffer = await crypto.subtle.digest('SHA-256', entropyBytes);
      const hashBytes = new Uint8Array(hashBuffer);
      let hashBits = '';
      for (const b of hashBytes) {
        hashBits += b.toString(2).padStart(8, '0');
      }
      const expectedChecksum = hashBits.substring(0, checksumBits);

      if (checksumBitStr !== expectedChecksum) {
        return {
          valid: false,
          entropy: entropyBytes,
          error: 'Invalid checksum. The mnemonic phrase may contain errors.',
          wordCount
        };
      }
    } catch (e) {
      // If SubtleCrypto is not available, skip checksum validation
      console.warn('Could not verify BIP39 checksum:', e);
    }

    return {
      valid: true,
      entropy: entropyBytes,
      error: null,
      wordCount
    };
  }

  /**
   * Generate a BIP39 mnemonic from entropy bytes.
   * @param {Uint8Array} entropy - 16, 20, 24, 28, or 32 bytes
   * @returns {Promise<string>} The mnemonic phrase
   */
  async function entropyToMnemonic(entropy) {
    const entropyBits = entropy.length * 8;
    const checksumBits = entropyBits / 32;

    // SHA-256 hash
    const hashBuffer = await crypto.subtle.digest('SHA-256', entropy);
    const hashBytes = new Uint8Array(hashBuffer);

    // Create bit string: entropy + checksum
    let bits = '';
    for (const b of entropy) {
      bits += b.toString(2).padStart(8, '0');
    }
    let hashBitStr = '';
    for (const b of hashBytes) {
      hashBitStr += b.toString(2).padStart(8, '0');
    }
    bits += hashBitStr.substring(0, checksumBits);

    // Convert to word indices (11 bits each)
    const words = [];
    for (let i = 0; i < bits.length; i += 11) {
      const idx = parseInt(bits.substring(i, i + 11), 2);
      words.push(BIP39_WORDLIST[idx]);
    }

    return words.join(' ');
  }

  /**
   * Get word suggestions for partial input.
   */
  function getSuggestions(partial) {
    if (!partial || partial.length < 1) return [];
    const lower = partial.toLowerCase();
    return BIP39_WORDLIST.filter(w => w.startsWith(lower)).slice(0, 8);
  }

  /**
   * Convert bytes to hex string.
   */
  function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  return {
    validateAndExtract,
    entropyToMnemonic,
    getSuggestions,
    bytesToHex
  };
})();
