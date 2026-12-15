import { IdentityActions } from './identity/IdentityActions'
import type { Identity } from './scripts/storage'
import type { Navigation } from './App'

/** Switch or lock the current identity. */
export function Header({ aliases, active, navigate }: Navigation & { active?: Identity }) {
  return (
    <header className="border-b border-line">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 px-5 py-5">
        <svg aria-hidden="true" viewBox="0 0 32 32" className="size-8 fill-accent">
          <path d="M16 1 29 8.5 16 16 3 8.5Z" />
          <path opacity=".7" d="M2 12 14 19V31L2 24Z" />
          <path opacity=".4" d="M30 12 18 19V31L30 24Z" />
        </svg>
        <span className="mr-auto text-lg font-semibold tracking-tight">MPC Wallet</span>
        <span className="rounded-full bg-accent/10 px-3 py-1 text-xs font-medium text-accent">
          Demo
        </span>
        {active && (
          <div className="flex max-w-full flex-wrap gap-2">
            <select
              aria-label="Select identity"
              className="min-w-0 max-w-44"
              value={active.alias}
              onChange={(event) => navigate({ page: 'unlock', alias: event.target.value })}
            >
              {aliases.map((alias) => (
                <option key={alias}>{alias}</option>
              ))}
            </select>
            <IdentityActions identity={active} onDelete={() => navigate({ page: 'choose' })} />
            <button onClick={() => navigate({ page: 'choose' })}>Lock</button>
          </div>
        )}
      </div>
    </header>
  )
}
