import { useState } from 'react'
/** Offer a selectable fallback when clipboard access is unavailable. */
export function CopyButton({ value, label }: { value: string; label: string }) {
  const [status, setStatus] = useState('')
  return (
    <div>
      <button
        className="px-3 py-2 text-xs"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value)
            setStatus('Copied')
          } catch {
            setStatus('Select to copy')
          }
        }}
      >
        {status || label}
      </button>
      {status === 'Select to copy' && <code className="block select-all break-all">{value}</code>}
    </div>
  )
}
