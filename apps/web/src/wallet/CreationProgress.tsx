import { useEffect, useState } from 'react'
import type { Stage } from '../mpc/attempt'

const phases = {
  primes: 'Generating safe primes',
  ready: 'Joining the wallet',
  waiting: 'Waiting for all signers',
  connecting: 'Authenticating the MPC session',
  auxiliary: 'Generating auxiliary material',
  barrier: 'Waiting for auxiliary confirmations',
  keygen: 'Generating the shared public key',
  saving: 'Encrypting and saving your share',
  receipts: 'Verifying storage confirmations',
  finalizing: 'Confirming your wallet',
}

/** Show completed units where measurable and elapsed time for variable-cost phases. */
export function CreationProgress({
  stage,
  name,
  count,
  cancel,
}: {
  stage: Stage
  name: string
  count: number
  cancel: () => void
}) {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    const start = Date.now()
    const timer = setInterval(() => setSeconds(Math.floor((Date.now() - start) / 1000)), 1000)
    return () => clearInterval(timer)
  }, [])
  const units = stage.kind === 'primes' ? 4 : stage.kind === 'receipts' ? count : undefined
  const current = 'count' in stage ? stage.count : undefined
  return (
    <section className="mb-5 rounded-2xl border border-accent/40 bg-panel p-5">
      <header className="flex items-center gap-3">
        <span className="size-5 shrink-0 animate-spin rounded-full border-2 border-accent border-r-transparent motion-reduce:animate-none" />
        <h2 className="mr-auto break-all font-semibold">{name}</h2>
        <span className="font-mono text-sm text-muted">
          {Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, '0')}
        </span>
      </header>
      <p role="status" className="mt-4 text-sm text-accent">
        {phases[stage.kind]}
        {units && ' · ' + current + ' of ' + units}
      </p>
      <progress
        aria-label={phases[stage.kind]}
        className="my-2 h-2 w-full accent-accent"
        max={units}
        value={current}
      />
      <p className="text-sm text-muted">
        {stage.kind === 'primes'
          ? 'Each prime can take several minutes. You’ll join automatically when all four are ready.'
          : stage.kind === 'waiting'
            ? 'Share the wallet ID below. All participants must be ready at the same time.'
            : 'Keep this tab open and your identity unlocked until everyone confirms.'}
      </p>
      {stage.kind === 'primes' && (
        <button className="mt-4 py-2" onClick={cancel}>
          Cancel preparation
        </button>
      )}
    </section>
  )
}
