import type { ReactNode } from 'react'
import { CopyButton } from '../CopyButton'
import type { SavedWallet } from '../storage/vault'

/** Show the address only after local confirmation. */
export function WalletCard({
  wallet,
  name,
  open,
  children,
}: {
  wallet: SavedWallet
  name: string
  open: boolean
  children: ReactNode
}) {
  const { config, address, confirmed } = wallet
  return (
    <details open={open} className="mb-4 rounded-2xl border border-line bg-panel p-5">
      <summary className="cursor-pointer marker:text-accent break-all text-lg font-semibold">
        {name || 'Wallet'}
        <span className="ml-3 text-sm font-normal text-muted">
          {confirmed ? address.slice(0, 8) + '…' + address.slice(-6) : 'Unconfirmed · Do not fund'}
        </span>
      </summary>
      <p className="text-sm text-muted">
        {confirmed ? 'Encrypted share saved' : 'Unconfirmed share · Do not fund this wallet'} ·{' '}
        {config.threshold} of {config.members.length} signatures required
      </p>
      {confirmed && (
        <div className="my-3 flex flex-wrap items-center gap-2">
          <code className="break-all text-accent">{address}</code>
          <CopyButton value={address} label="Copy address" />
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2 text-sm">
        Wallet ID <code className="break-all">{config.id}</code>
        <CopyButton value={config.id} label="Copy ID" />
      </div>
      {children}
    </details>
  )
}
