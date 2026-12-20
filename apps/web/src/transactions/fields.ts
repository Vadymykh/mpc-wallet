/** Keep numeric inputs as decimal text to preserve EVM integer precision. */
export const fields = [
  ['chainId', 'Chain ID', '97'],
  ['nonce', 'Nonce', '0'],
  ['maxPriorityFeePerGas', 'Max priority fee per gas (wei)', '1000000000'],
  ['maxFeePerGas', 'Max fee per gas (wei)', '2000000000'],
  ['gas', 'Gas limit', '21000'],
  ['value', 'Value (wei)', '1'],
] as const
