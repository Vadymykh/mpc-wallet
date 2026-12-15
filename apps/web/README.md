# MPC Wallet web demo

Use Node.js 24 and npm. From the repository root, run

```sh
cd apps/web
npm ci
npm run dev
```

Skip `npm ci` when dependencies are already installed and unchanged. Open the localhost URL printed by Vite. Run `npm run build` to type-check and build.

## Encryption and security

Use test passwords only. Keys and imports are simulated.

- `localStorage` holds visible aliases and encrypted identity records. The app never saves passwords.
- Each identity uses PBKDF2-SHA-256 (600,000 iterations, random 16-byte salt) to derive its key from its password. AES-256-GCM encrypts the record with a random 12-byte nonce and authenticates the alias.
- Scripts running on the same origin can read stored records and capture passwords during entry. Clearing site data deletes the records. Forgotten passwords cannot be recovered.
