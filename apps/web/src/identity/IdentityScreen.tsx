import type { IdentityView, Navigation } from '../App'
import { IdentityForm } from './IdentityForm'

/** Select an alias or enter credentials for the current action. */
export function IdentityScreen({ aliases, view, navigate }: Navigation & { view: IdentityView }) {
  const copy = {
    choose: aliases.length
      ? ['Choose an identity', 'Select an alias to unlock it.']
      : ['Get started', 'Generate an identity or import a sample to explore your wallet.'],
    generate: ['Generate new identity', 'Choose a name for your demo identity.'],
    import: ['Import identity', 'Simulated import creates fresh keys for a sample alias.'],
    unlock: ['Unlock identity', view.page === 'unlock' && view.alias],
  } as const
  const [title, hint] = copy[view.page]
  return (
    <main className="mx-auto max-w-md px-5 py-16 sm:py-28">
      <section className="rounded-3xl border border-line bg-panel p-6 shadow-xl sm:p-8">
        <p className="mb-3 font-mono text-xs tracking-widest text-accent">IDENTITY</p>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-2 mb-7 break-words text-sm leading-6 text-muted">{hint}</p>
        {view.page === 'choose' ? (
          <div className="grid gap-3">
            {aliases.map((alias) => (
              <button
                className="flex min-w-0 items-center justify-between gap-2 text-left"
                key={alias}
                onClick={() => navigate({ page: 'unlock', alias })}
              >
                <span className="truncate">{alias}</span>
                <span aria-hidden="true" className="text-accent">
                  →
                </span>
              </button>
            ))}
            <button className="primary" onClick={() => navigate({ page: 'generate' })}>
              {copy.generate[0]}
            </button>
            <button onClick={() => navigate({ page: 'import' })}>{copy.import[0]}</button>
          </div>
        ) : (
          <IdentityForm view={view} aliases={aliases} navigate={navigate} title={title} />
        )}
      </section>
      <p className="mt-5 text-center text-xs leading-5 text-muted">
        Demo only. Use a unique password. No key recovery.
        <br />
        Aliases are visible. Encrypted demo data stays in this browser.
      </p>
    </main>
  )
}
