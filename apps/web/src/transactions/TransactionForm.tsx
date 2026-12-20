import { useState } from 'react'
import { fields } from './fields'

/** Keep the draft intact on failure and reset it after successful submission. */
export function TransactionForm({
  hidden,
  submit,
  onSubmitted,
}: {
  hidden: boolean
  submit?: (form: FormData) => Promise<void>
  onSubmitted: () => void
}) {
  const [submission, setSubmission] = useState<'idle' | 'sending' | Error>('idle')
  const sending = submission === 'sending'
  return (
    <form
      hidden={hidden}
      onSubmit={async (event) => {
        event.preventDefault()
        if (!submit || sending) return
        const form = event.currentTarget
        setSubmission('sending')
        try {
          await submit(new FormData(form))
          form.reset()
          onSubmitted()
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
            <input name={name} required inputMode="numeric" pattern="[0-9]+" defaultValue={value} />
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
  )
}
