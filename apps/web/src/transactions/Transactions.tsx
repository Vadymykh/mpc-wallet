import { useState } from 'react'
import type { Configuration } from '../wallet/protocol'
import type { Transaction } from './protocol'
import { TransactionForm } from './TransactionForm'
import { TransactionReview } from './TransactionReview'

/** Keep drafts mounted while switching between history and creation. */
export function Transactions({
  items,
  wallet,
  signer,
  approve,
  submit,
}: {
  items?: Transaction[]
  wallet?: Configuration
  signer: string
  approve?: (tx: Transaction) => Promise<void>
  submit?: (form: FormData) => Promise<void>
}) {
  const [creating, setCreating] = useState(false)
  return (
    <section className="mt-5 border-t border-line pt-4">
      <h3 className="font-semibold">Transactions</h3>
      <div className="my-4 flex flex-wrap gap-2">
        {['History', 'Create transaction'].map((label, index) => (
          <button
            key={label}
            aria-pressed={creating === (index === 1)}
            className="px-3 py-2 aria-pressed:border-accent aria-pressed:text-accent"
            onClick={() => setCreating(index === 1)}
          >
            {label}
          </button>
        ))}
      </div>
      <div hidden={creating} className="text-sm">
        {!items || !wallet ? (
          <p className="text-muted">Waiting for wallet synchronization…</p>
        ) : !items.length ? (
          <p className="text-muted">No transactions yet.</p>
        ) : (
          items.map((tx) => (
            <TransactionReview
              key={tx.id}
              tx={tx}
              wallet={wallet}
              signer={signer}
              approve={approve}
            />
          ))
        )}
      </div>
      <TransactionForm hidden={!creating} submit={submit} onSubmitted={() => setCreating(false)} />
    </section>
  )
}
