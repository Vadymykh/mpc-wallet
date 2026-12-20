import type { ReactNode } from 'react'
import { CopyButton } from '../CopyButton'
import type { Wallet } from '../wallet/protocol'

/** Show membership and recovery options for wallets absent from local storage. */
export function RemoteWalletCard({
  wallet,
  name,
  open,
  signer,
  busy,
  rejoin,
  children,
}: {
  wallet: Wallet
  name: string
  open: boolean
  signer: string
  busy: boolean
  rejoin: () => void
  children: ReactNode
}) {
  return (
    <details open={open} className="mb-4 rounded-2xl border border-line bg-panel p-5">
      <summary className="cursor-pointer marker:text-accent break-all text-lg font-semibold">
        {name || 'Wallet'}
        <span className="ml-3 text-sm text-accent">
          {wallet.status} · {wallet.id.slice(0, 8)}…
        </span>
      </summary>
      <p className="text-sm text-muted">
        {wallet.threshold} of {wallet.members.length} signatures required · {wallet.joined.length}{' '}
        joined
      </p>
      <div className="my-4 flex flex-wrap items-center gap-2 text-sm">
        Wallet ID <code className="select-all break-all">{wallet.id}</code>
        <CopyButton label="Copy ID" value={wallet.id} />
      </div>
      {wallet.members.map((m, i) => (
        <div key={m.signing} className="flex flex-wrap gap-2 border-t border-line py-3 text-sm">
          <span>{m.signing === signer ? 'You' : 'Participant ' + (i + 1)}</span>
          <code className="mr-auto text-muted">
            {m.signing.slice(0, 8)}…{m.signing.slice(-8)}
          </code>
          <span>{wallet.joined.includes(i) ? 'Joined' : 'Waiting'}</span>
        </div>
      ))}
      {wallet.status === 'Pending' && !busy && (
        <button className="text-accent" onClick={rejoin}>
          Review and rejoin
        </button>
      )}
      {wallet.status === 'Created' && !busy && (
        <p className="text-amber-300">No confirmed local share. Restore your latest backup.</p>
      )}
      {wallet.status === 'Failed' && (
        <p className="text-sm text-muted">Creation failed. Create a new wallet to retry.</p>
      )}
      {!busy && wallet.status === 'Pending' && wallet.joined.length === wallet.members.length && (
        <p className="text-sm text-muted">
          Everyone has joined. Waiting for all signers to be ready on their current connections.
        </p>
      )}
      {children}
    </details>
  )
}
