/** Match the unsigned Alloy transfer in crates/e2e/tests/tx_signing.rs. */
export function transfer() {
  const form = new FormData()
  for (const [name, value] of Object.entries({
    chainId: '97',
    nonce: '0',
    gas: '21000',
    value: '1',
    maxPriorityFeePerGas: '1000000000',
    maxFeePerGas: '2000000000',
    to: '0x' + '11'.repeat(20),
    data: '0x',
  }))
    form.set(name, value)
  return form
}
