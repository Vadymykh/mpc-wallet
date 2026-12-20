import { useState } from 'react'
import type { Transaction } from './protocol'

/** Approve a reviewed request or renew readiness after reconnecting. */
export function ApprovalActions({
  tx,
  local,
  approve,
}: {
  tx: Transaction
  local: number
  approve?: (tx: Transaction) => Promise<void>
}) {
  const [action, setAction] = useState<'idle' | 'sending' | Error>('idle')
  const approved = tx.approvers.includes(local)
  const ready = tx.ready.includes(local)
  return (
    <div className="mt-4 border-t border-line pt-4">
      {!approve ? (
        <p className="text-amber-300">A matching confirmed local share is required to sign.</p>
      ) : ready ? (
        <p className="text-accent">You’re ready to sign. Keep this tab open.</p>
      ) : (
        <>
          <p className="mb-3">
            Authorize MPC signing of this digest when enough participants are ready. Keep this tab
            open.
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
  )
}
