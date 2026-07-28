/**
 * ONE-TIME key generation script for ES256 (ECDSA P-256) key pair.
 *
 * Usage:  node src/keygen.mjs
 *
 * SECURITY: This script prints both keys to stdout.
 * - The PRIVATE KEY MUST be stored ONLY via `wrangler secret put LICENSE_PRIVATE_KEY`.
 * - NEVER write the private key into any source file, .env, or git-committed file.
 * - The public key (SPKI PEM) should be copied into the frontend's
 *   src/core/license/publicKey.ts file (in the zephyr-translate repo).
 * - After capturing the outputs, you may delete this script or keep it as documentation.
 */

import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
  namedCurve: 'P-256', // corresponds to ES256 (ECDSA with SHA-256)
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem',
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem',
  },
});

console.log('=== PUBLIC KEY (SPKI) — Copy this into frontend publicKey.ts ===');
console.log(publicKey);
console.log('=== PRIVATE KEY (PKCS#8) — Copy this manually, NEVER save to file ===');
console.log(privateKey);
console.log('=== DONE ===');
console.log('');
console.log('Next steps:');
console.log('  1. Copy the PUBLIC KEY above into zephyr-translate/src/core/license/publicKey.ts');
console.log('  2. Run:  wrangler secret put LICENSE_PRIVATE_KEY');
console.log('     (Paste the PRIVATE KEY when prompted)');
console.log('  3. Run:  wrangler secret put RESEND_API_KEY');
console.log('     (Paste your Resend API key when prompted)');
console.log('  4. Set the KV namespace ID in wrangler.toml');
console.log('  5. Run:  wrangler deploy');