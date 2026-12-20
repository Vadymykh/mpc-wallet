import type { SavedWallet } from '../storage/vault'
import type { Wallet } from '../wallet/protocol'
import type { Coordinator } from '../wallet/coordinator'
import type { Transaction } from '../transactions/protocol'
import { Transactions } from '../transactions/Transactions'

/** Gate transaction actions on a confirmed share and matching synchronized public key. */
export function WalletHistory({
  client,
  saved,
  remote,
  signer,
  items,
}: {
  client?: Coordinator
  saved?: SavedWallet
  remote?: Wallet
  signer: string
  items?: Transaction[]
}) {
  const synced = client && remote?.status === 'Created' ? remote : undefined
  const local = saved?.confirmed ? saved : undefined
  if (!local && !synced) return null
  if (local && synced && synced.publicKey !== local.publicKey)
    return (
      <p role="alert" className="mt-4 text-red-300">
        Transactions unavailable. The coordinator key differs from the saved wallet key.
      </p>
    )
  const enabled = client && local && synced
  return (
    <Transactions
      wallet={synced || local?.config}
      signer={signer}
      submit={enabled ? (form) => client.submit(local.config, form) : undefined}
      approve={enabled ? (tx) => client.approve(local.config, tx) : undefined}
      items={synced ? (items ?? []) : undefined}
    />
  )
}
