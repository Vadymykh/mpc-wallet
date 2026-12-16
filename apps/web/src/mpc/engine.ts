import { Action, Creation, type Primes } from '../../wasm/signer_wasm.js'
import type { Creation as Session } from './creation.ts'
import { SessionEnvelopes } from './envelope.ts'

/** One signer drives the same authenticated round exchange in the benchmark and real sessions. */
export class Engine {
  /** Private CGGMP24 phase state, confined to the worker. */
  readonly machine: Creation
  /** All phases share the same sequence counters. */
  readonly relay: SessionEnvelopes
  /** Current domain for signed messages. */
  private phase: 'Auxiliary' | 'Keygen' = 'Auxiliary'

  /** Consume a fresh set of primes after the creation event is verified. */
  constructor(
    primes: Primes,
    session: Session,
    keys: { signing: CryptoKey; encryption: CryptoKey },
  ) {
    this.machine = new Creation(
      primes,
      session.commitment,
      session.index,
      session.members.length,
      session.manifest.threshold,
    )
    this.relay = new SessionEnvelopes(session, keys)
  }

  /** Only the coordinator's key generation barrier authorizes this transition. */
  startKeygen() {
    this.machine.start_keygen()
    this.phase = 'Keygen'
  }

  /** Route signed peer receipts separately from protocol inputs. */
  async receive(envelope: unknown) {
    const message = await this.relay.receive(this.phase, envelope)
    if (message.kind === 'signed') throw new Error('Unexpected signing receipt.')
    if (message.kind === 'stored') return message
    try {
      this.machine.receive(
        message.id,
        message.sender,
        message.delivery === 'private',
        message.bytes,
      )
    } finally {
      message.bytes.fill(0)
    }
  }

  /** Encrypt and sign all outgoing rounds until the machine requests input or finishes. */
  async advance(send: (envelope: Awaited<ReturnType<SessionEnvelopes['round']>>) => void) {
    for (;;) {
      const step = this.machine.proceed()
      const { action, recipient } = step
      const data = step.take_data()
      switch (action) {
        case Action.Receive:
          return { kind: 'wait' } as const
        case Action.AuxiliaryComplete:
          return { kind: 'auxiliary' } as const
        case Action.Complete:
          return { kind: 'complete', publicKey: data } as const
        case Action.Private:
        case Action.Broadcast:
          if (action === Action.Private && recipient === undefined)
            throw new Error('Missing private recipient.')
          try {
            send(
              await this.relay.round(
                this.phase,
                action === Action.Broadcast ? 'Broadcast' : recipient!,
                data,
              ),
            )
          } finally {
            data.fill(0)
          }
      }
    }
  }
}
