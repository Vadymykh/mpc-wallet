import { useRef, useState } from 'react'
import { deleteIdentity, exportIdentity, type Identity } from '../scripts/storage'

/** Download a sealed backup or confirm removal of the current local copy. */
export function IdentityActions({
  identity,
  onDelete,
}: {
  identity: Identity
  onDelete: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [error, setError] = useState('')

  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState('')

  /** Keep the download local and release its temporary URL. */
  async function download() {
    setExporting(true)
    setExportError('')
    try {
      const link = document.createElement('a')
      link.href = URL.createObjectURL(await exportIdentity(identity))
      link.download = 'mpc-wallet-' + identity.alias.replace(/[^a-zA-Z0-9_-]/g, '_') + '.mpc'
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 30000)
    } catch {
      setExportError('Could not export the encrypted backup.')
    } finally {
      setExporting(false)
    }
  }

  /** Leave the dashboard only after the selected record is removed. */
  async function remove() {
    try {
      await deleteIdentity(identity)
      onDelete()
    } catch {
      setError('Could not delete this copy. Reload to check the current identity.')
    }
  }

  return (
    <>
      {exportError && (
        <p role="alert" className="text-red-300">
          {exportError}
        </p>
      )}
      <button
        disabled={exporting}
        onClick={download}
        title="Keep the encrypted backup and its password safe."
      >
        {exporting ? 'Exporting…' : 'Export backup'}
      </button>
      <button className="text-red-300" onClick={() => dialog.current?.showModal()}>
        Delete
      </button>
      <dialog
        ref={dialog}
        aria-labelledby="delete-title"
        className="m-auto w-full max-w-sm rounded-2xl border border-line bg-panel p-6 text-white backdrop:bg-black/70"
      >
        <h2 id="delete-title" className="break-words text-lg font-semibold">
          Delete {identity.alias}?
        </h2>
        <p className="my-4 text-sm text-muted">
          This permanently deletes the identity, wallet shares and creation history from this
          browser. Only a backup and its password can restore it. This cannot be undone.
        </p>
        {error && (
          <p role="alert" className="mb-4 text-red-300">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button autoFocus onClick={() => dialog.current?.close()}>
            Cancel
          </button>
          <button className="bg-red-400 text-canvas" onClick={remove}>
            Delete identity
          </button>
        </div>
      </dialog>
    </>
  )
}
