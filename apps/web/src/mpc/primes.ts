/** Run up to four independent searches inside the disposable creation worker. */
export async function preparePrimes<T>(
  assemble: (values: Uint8Array[]) => T,
  progress: (count: number) => void,
) {
  const workers = new Set<Worker>()
  const values: Uint8Array[] = []
  let remaining = 4
  let stopped = false

  /** Start another search whenever a CPU becomes available. */
  async function search() {
    while (!stopped && remaining > 0) {
      remaining--
      const worker = new Worker(new URL('./prime.worker.ts', import.meta.url), { type: 'module' })
      workers.add(worker)
      await new Promise<void>((resolve, reject) => {
        const fail = () => reject(new Error('Safe prime generation failed.'))
        worker.onerror = worker.onmessageerror = fail
        worker.onmessage = ({ data }) => {
          if (!(data instanceof Uint8Array)) return fail()
          values.push(data)
          resolve()
        }
      })
      worker.terminate()
      workers.delete(worker)
      progress(values.length)
    }
  }

  try {
    const concurrency = Math.min(4, navigator.hardwareConcurrency || 2)
    await Promise.all(Array.from({ length: concurrency }, search))
    return assemble(values)
  } finally {
    stopped = true
    for (const worker of workers) worker.terminate()
    for (const value of values) value.fill(0)
  }
}
