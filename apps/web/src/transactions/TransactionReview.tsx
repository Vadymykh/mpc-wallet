import type { Configuration } from '../wallet/protocol'
import { fields } from './fields'
import type { Transaction } from './protocol'
import { ApprovalActions } from './ApprovalActions'
/** Show durable approvals separately from connection-scoped readiness. */
export function TransactionReview({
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
  const { members, threshold } = wallet
  const local = members.findIndex((m) => m.signing === signer)
  return (
    <details className="mb-3 rounded-xl bg-canvas p-4">
      <summary className="cursor-pointer marker:text-accent">
        <span className="font-medium text-accent">{transactionStatus(tx, threshold)}</span>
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
        <ApprovalActions tx={tx} local={local} approve={approve} />
      )}
    </details>
  )
}

/** Distinguish durable approval quorum from live signer readiness. */
function transactionStatus(tx: Transaction, threshold: number) {
  if (tx.status === 'Signed') return 'Signed · Signature verified'
  if (tx.status === 'Signing') return 'MPC signing in progress'
  const missing = threshold - tx.approvers.length
  if (missing > 0) return `Pending · ${missing} more approval${missing === 1 ? '' : 's'} needed`
  const remaining = threshold - tx.ready.length
  if (remaining > 0)
    return `Approved · Waiting for ${remaining} more ready signer${remaining === 1 ? '' : 's'}`
  return 'Approved · Queued for signing'
}
