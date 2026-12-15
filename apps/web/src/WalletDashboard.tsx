import type { PublicKeys } from './scripts/keys'

/** Show the wallet list for an unlocked demo identity. */
export function WalletDashboard({ alias, publicKeys }: { alias: string; publicKeys: PublicKeys }) {
  return (
    <main className="mx-auto max-w-6xl px-5 py-12">
      <p className="break-words text-sm text-accent">{alias}</p>
      <details className="mt-2 mb-6 rounded-2xl border border-line bg-panel p-5">
        <summary className="cursor-pointer font-semibold marker:text-accent">Public keys</summary>
        {!publicKeys ? (
          <p className="mt-2 text-sm text-muted">
            This older demo identity has no cryptographic keys. Lock it and generate a new identity
            with a different alias.
          </p>
        ) : (
          <dl className="mt-5 grid gap-5">
            {(['signing', 'encryption'] as const).map((kind) => (
              <div key={kind}>
                <dt className="mb-1 font-medium">
                  {kind === 'signing' ? 'Ed25519 signing key' : 'X25519 key agreement'}
                </dt>
                <dd className="select-all break-all font-mono text-sm text-accent">
                  {publicKeys[kind]}
                </dd>
              </div>
            ))}
          </dl>
        )}
      </details>
      <h1 className="text-2xl font-semibold">Wallets</h1>
      <p className="mt-6 rounded-2xl border border-dashed border-line p-12 text-center text-muted">
        No wallets for this demo identity.
      </p>
    </main>
  )
}
