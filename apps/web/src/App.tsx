import { useState } from 'react'
import { Header } from './Header'
import { WalletDashboard } from './WalletDashboard'
import { IdentityScreen } from './identity/IdentityScreen'
import type { PublicKeys } from './scripts/keys'
import { listAliases } from './scripts/storage'

/** Only unlock and dashboard views require a selected alias. */
export type IdentityView =
  | { page: 'choose' }
  | { page: 'generate' | 'import' }
  | { page: 'unlock'; alias: string }
type View = IdentityView | { page: 'wallets'; alias: string; publicKeys: PublicKeys }

/** Shared navigation and public identity list. */
export type Navigation = { aliases: string[]; navigate: (view: View) => void }

/** Read aliases on navigation and start locked on every page load. */
export default function App() {
  const [view, navigate] = useState<View>({ page: 'choose' })
  const aliases = listAliases()
  if (!aliases)
    return (
      <p role="alert" className="p-8">
        Browser storage is unavailable. Enable site storage and reload.
      </p>
    )

  const navigation = { aliases, navigate }

  return (
    <>
      <Header {...navigation} active={view.page === 'wallets' ? view.alias : undefined} />
      {view.page === 'wallets' ? (
        <WalletDashboard alias={view.alias} publicKeys={view.publicKeys} />
      ) : (
        <IdentityScreen {...navigation} view={view} />
      )}
    </>
  )
}
