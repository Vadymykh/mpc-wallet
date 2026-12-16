import { useState } from 'react'
import type { Configuration } from './protocol'
import type { Transaction } from './transactions'

/** Keep numeric inputs as decimal text to preserve EVM integer precision. */
const fields = [
  ['chainId', 'Chain ID', '97'],
  ['nonce', 'Nonce', '0'],
  ['maxPriorityFeePerGas', 'Max priority fee per gas (wei)', '1000000000'],
  ['maxFeePerGas', 'Max fee per gas (wei)', '2000000000'],
  ['gas', 'Gas limit', '21000'],
  ['value', 'Value (wei)', '1'],
] as const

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
  const [submission, setSubmission] = useState<'idle' | 'sending' | Error>('idle')
  const sending = submission === 'sending'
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
            <Review key={tx.id} tx={tx} wallet={wallet} signer={signer} approve={approve} />
          ))
        )}
      </div>
      <form
        hidden={!creating}
        onSubmit={async (event) => {
          event.preventDefault()
          if (!submit || sending) return
          const form = event.currentTarget
          setSubmission('sending')
          try {
            await submit(new FormData(form))
            form.reset()
            setCreating(false)
            setSubmission('idle')
          } catch (error) {
            setSubmission(error instanceof Error ? error : new Error('Submission failed.'))
          }
        }}
        autoComplete="off"
      >
        <p className="mb-4 text-sm text-muted">
          Submitting approves this EIP-1559 transaction and authorizes MPC signing when a quorum is
          ready. Keep this tab open. No on-chain broadcast.
        </p>
        <fieldset disabled={sending} className="grid gap-4 sm:grid-cols-2">
          <label className="sm:col-span-2">
            To address
            <input
              name="to"
              required
              pattern="0x[0-9a-fA-F]{40}"
              defaultValue={'0x' + '11'.repeat(20)}
            />
          </label>
          {fields.map(([name, label, value]) => (
            <label key={label}>
              {label}
              <input
                name={name}
                required
                inputMode="numeric"
                pattern="[0-9]+"
                defaultValue={value}
              />
            </label>
          ))}
          <label className="sm:col-span-2">
            Input data (hex)
            <input name="data" required pattern="0x([0-9a-fA-F]{2})*" defaultValue="0x" />
          </label>
        </fieldset>
        {!submit && (
          <p className="mt-4 text-amber-300">
            Connect with a matching confirmed wallet share to submit.
          </p>
        )}
        {submission instanceof Error && (
          <p role="alert" className="mt-4 text-red-300">
            {submission.message}
          </p>
        )}
        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="submit"
            className="primary w-auto disabled:opacity-50"
            disabled={!submit || sending}
          >
            {sending ? 'Submitting…' : 'Submit and approve'}
          </button>
          <button type="reset" disabled={sending} onClick={() => setSubmission('idle')}>
            Reset defaults
          </button>
        </div>
      </form>
    </section>
  )
}

/** Show durable approvals separately from connection-scoped readiness. */
function Review({
  tx,
  wallet,
  signer,
  approve,
}: {
  tx: Transaction
  wallet: Configuration
  signer: string
  approve?: (tx: Transaction) => Promise<void>
}) {
  const [action, setAction] = useState<'idle' | 'sending' | Error>('idle')
  const { members, threshold } = wallet
  const local = members.findIndex((m) => m.signing === signer)
  const approved = tx.approvers.includes(local)
  const ready = tx.ready.includes(local)
  const missing = Math.max(0, threshold - tx.approvers.length)
  const remaining = threshold - tx.ready.length
  const status =
    tx.status === 'Signed'
      ? 'Signed · Signature verified'
      : tx.status === 'Signing'
        ? 'MPC signing in progress'
        : missing
          ? `Pending · ${missing} more approval${missing === 1 ? '' : 's'} needed`
          : remaining > 0
            ? `Approved · Waiting for ${remaining} more ready signer${remaining === 1 ? '' : 's'}`
            : 'Approved · Queued for signing'
  return (
    <details className="mb-3 rounded-xl bg-canvas p-4">
      <summary className="cursor-pointer marker:text-accent">
        <span className="font-medium text-accent">{status}</span>
        <span className="ml-2 text-muted">
          {tx.approvers.length} {tx.approvers.length === 1 ? 'approval' : 'approvals'} · {threshold}{' '}
          required
          {tx.status === 'Pending' && ` · ${tx.ready.length} ready`}
        </span>
        <span className="mt-1 block break-all text-muted">
          {tx.review
            ? `${tx.review.value} wei → ${tx.review.to} · Chain ${tx.review.chainId}`
            : 'Unverified request'}{' '}
          · {tx.id.slice(0, 10)}…
        </span>
      </summary>
      <div className="mt-4 border-t border-line pt-3">
        <h4 className="font-semibold">Participants</h4>
        {members.map((m, i) => {
          const selected = tx.status === 'Signing' && tx.context.wallet_indices.includes(i)
          const state = selected
            ? 'Signing'
            : tx.approvers.includes(i)
              ? tx.status === 'Pending' && tx.ready.includes(i)
                ? 'Approved · Ready'
                : 'Approved'
              : 'No approval'
          return (
            <div key={m.signing} className="mt-2 flex flex-wrap justify-between gap-2">
              <span>
                {i === local ? 'You' : 'Participant ' + (i + 1)}{' '}
                <code className="text-muted">{m.signing.slice(0, 8)}…</code>
              </span>
              <span>{state}</span>
            </div>
          )
        })}
      </div>
      {tx.review ? (
        <>
          <h4 className="mt-5 font-semibold">EIP-1559 · Digest matched</h4>
          <dl className="my-3 grid gap-3 sm:grid-cols-2">
            {([['to', 'To address'], ...fields, ['data', 'Input data (hex)']] as const).map(
              ([name, label]) => (
                <div key={name} className={name === 'to' || name === 'data' ? 'sm:col-span-2' : ''}>
                  <dt className="text-muted">{label}</dt>
                  <dd className="break-all font-mono">{tx.review?.[name]}</dd>
                </div>
              ),
            )}
          </dl>
          {tx.review.data !== '0x' && (
            <p className="mb-3 text-amber-300">
              Contract data included. Verify its effects before approving.
            </p>
          )}
        </>
      ) : (
        <p className="my-4 text-amber-300">
          Unsupported transaction or digest mismatch. Approval is disabled.
        </p>
      )}
      <p className="break-all">
        Request ID <code>{tx.id}</code>
      </p>
      <p className="break-all">
        Digest <code>0x{tx.digest}</code>
      </p>
      {tx.status === 'Signed' && (
        <p className="mt-3 break-all">
          Signature (r, s, parity) <code>0x{tx.signature}</code>
        </p>
      )}
      <details className="mt-3 text-muted">
        <summary className="cursor-pointer">Original request JSON</summary>
        <pre className="whitespace-pre-wrap break-all">{tx.request.json}</pre>
      </details>
      {tx.status === 'Pending' && tx.review && (
        <div className="mt-4 border-t border-line pt-4">
          {!approve ? (
            <p className="text-amber-300">A matching confirmed local share is required to sign.</p>
          ) : ready ? (
            <p className="text-accent">You’re ready to sign. Keep this tab open.</p>
          ) : (
            <>
              <p className="mb-3">
                Authorize MPC signing of this digest when enough participants are ready. Keep this
                tab open.
              </p>
              <button
                className="primary w-auto disabled:opacity-50"
                disabled={action === 'sending'}
                onClick={async () => {
                  setAction('sending')
                  try {
                    await approve(tx)
                    setAction('idle')
                  } catch (error) {
                    setAction(error instanceof Error ? error : new Error('Approval failed.'))
                  }
                }}
              >
                {action === 'sending'
                  ? 'Confirming…'
                  : approved
                    ? 'Rejoin signing'
                    : 'Approve and sign'}
              </button>
              {action instanceof Error && (
                <p role="alert" className="mt-2 text-red-300">
                  {action.message}
                </p>
              )}
            </>
          )}
        </div>
      )}
    </details>
  )
}
