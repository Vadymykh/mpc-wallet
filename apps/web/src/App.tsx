import { useEffect, useState } from 'react'
import { Header } from './Header'
import { WalletDashboard } from './dashboard/WalletDashboard'
import { IdentityScreen } from './identity/IdentityScreen'
import { listAliases, type Identity } from './storage/vault'

/** Only unlock and dashboard views require a selected alias. */
export type IdentityView =
  { page: 'choose' } | { page: 'generate' | 'import' } | { page: 'unlock'; alias: string }
type View = IdentityView | { page: 'wallets'; identity: Identity }

/** Shared navigation and public identity list. */
export type Navigation = { aliases: string[]; navigate: (view: View) => void }

/** Read aliases on navigation and start locked on every page load. */
export default function App() {
  const [view, navigate] = useState<View>({ page: 'choose' })
  const [aliases, setAliases] = useState<string[] | null>()
  useEffect(() => {
    let active = true
    listAliases().then(
      (names) => {
        if (active) setAliases(names)
      },
      () => {
        if (active) setAliases(null)
      },
    )
    return () => {
      active = false
    }
  }, [view])
  if (aliases === undefined) return <p className="p-8">Opening identities…</p>
  if (!aliases)
    return (
      <p role="alert" className="p-8">
        Browser storage is unavailable. Enable site storage and reload.
      </p>
    )

  const navigation = { aliases, navigate }

  return (
    <>
      <Header {...navigation} active={view.page === 'wallets' ? view.identity : undefined} />
      {view.page === 'wallets' ? (
        <WalletDashboard key={view.identity.generation} identity={view.identity} />
      ) : (
        <IdentityScreen {...navigation} view={view} />
      )}
    </>
  )
}
