/** Show the wallet list for an unlocked demo identity. */
export function WalletDashboard({ alias }: { alias: string }) {
  return (
    <main className="mx-auto max-w-6xl px-5 py-12">
      <p className="break-words text-sm text-accent">{alias}</p>
      <h1 className="mt-2 text-3xl font-semibold">Wallets</h1>
      <p className="mt-6 rounded-2xl border border-dashed border-line p-12 text-center text-muted">
        No wallets for this demo identity.
      </p>
    </main>
  )
}
