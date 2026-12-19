//! Single-signer CGGMP24 wallet creation and signing. The browser owns transport and authentication.
#![cfg(target_arch = "wasm32")]

use cggmp24::{
    ExecutionId, KeyShare, PregeneratedPrimes,
    backend::Integer,
    key_share::{AnyKeyShare, AuxInfo},
    round_based::{
        Incoming, MessageDestination, MessageType,
        state_machine::{ProceedResult, StateMachine, wrap_protocol},
    },
    suite::{Secp256k1, SecurityLevel, SecurityLevel128},
};
use rand::rngs::OsRng;
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::*;

/// A single-use set of safe primes held in WASM memory.
#[wasm_bindgen]
pub struct Primes(PregeneratedPrimes<SecurityLevel128>);

/// Generate one fresh safe prime with the suite's parameters.
fn safe_prime() -> Result<Integer, JsError> {
    Integer::generate_safe_prime(&mut OsRng, SecurityLevel128::RSA_PRIME_BITLEN)
        .map_err(|_| JsError::new("Safe prime generation failed"))
}

/// Return an owned buffer for direct transfer to the parent creation worker.
#[wasm_bindgen]
pub fn generate_prime() -> Result<js_sys::Uint8Array, JsError> {
    let bytes = zeroize::Zeroizing::new(safe_prime()?.to_bytes_msf());
    Ok(js_sys::Uint8Array::from(bytes.as_slice()))
}

/// Assemble only trusted local worker outputs. Never accept network or stored inputs.
#[wasm_bindgen]
pub fn assemble_primes(values: Vec<js_sys::Uint8Array>) -> Result<Primes, JsError> {
    if values.len() != 4 {
        return Err(JsError::new("Expected four primes"));
    }
    let mut primes = Vec::with_capacity(4);
    for value in values {
        let bytes = zeroize::Zeroizing::new(value.to_vec());
        let prime = Integer::from_bytes_msf(&bytes);
        if prime.significant_bits() != u64::from(SecurityLevel128::RSA_PRIME_BITLEN)
            || primes.contains(&prime)
        {
            return Err(JsError::new("Invalid prime set"));
        }
        primes.push(prime);
    }
    prime_set(primes)
}

/// Sequential baseline for the standalone benchmark.
#[wasm_bindgen]
pub fn generate_primes() -> Result<Primes, JsError> {
    prime_set((0..4).map(|_| safe_prime()).collect::<Result<_, _>>()?)
}

/// Check the suite requirements before handing primes to auxiliary generation.
fn prime_set(values: Vec<Integer>) -> Result<Primes, JsError> {
    let primes: [Integer; 4] = values
        .try_into()
        .map_err(|_| JsError::new("Missing primes"))?;
    Ok(Primes(
        PregeneratedPrimes::try_from(primes).map_err(|_| JsError::new("Invalid prime set"))?,
    ))
}

/// One participant's state, isolated from the other workers.
#[wasm_bindgen]
pub struct Creation {
    /// Fixed public inputs for both phases.
    config: Config,
    /// Owns all private auxiliary and key material.
    state: State,
}

/// The action requested by the current phase.
#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum Action {
    /// Provide one authenticated message.
    Receive,
    /// Relay the serialized round to all other signers.
    Broadcast,
    /// Encrypt for the indicated signer before relay.
    Private,
    /// Wait for every peer to finish auxiliary generation.
    AuxiliaryComplete,
    /// The local share validated. Only the compressed public key is returned.
    Complete,
}

/// One step across the WASM boundary.
#[wasm_bindgen]
pub struct Step {
    /// How the browser should handle the output.
    pub action: Action,
    /// Destination index for private rounds only.
    pub recipient: Option<u16>,
    /// Serialized round or final public key.
    data: Vec<u8>,
}

#[wasm_bindgen]
impl Step {
    /// Consume the result without retaining the round in WASM.
    pub fn take_data(self) -> Vec<u8> {
        self.data
    }
}

#[wasm_bindgen]
impl Creation {
    /// Consume fresh primes and initialize auxiliary generation for the reviewed roster.
    #[wasm_bindgen(constructor)]
    pub fn new(
        primes: Primes,
        commitment: &[u8],
        index: u16,
        count: u16,
        threshold: u16,
    ) -> Result<Creation, JsError> {
        if !(2..=16).contains(&count) || !(2..=count).contains(&threshold) || index >= count {
            return Err(JsError::new("Invalid creation roster"));
        }
        let config = Config {
            commitment: commitment
                .try_into()
                .map_err(|_| JsError::new("Invalid commitment"))?,
            index,
            count,
            threshold,
        };
        let machine = wrap_protocol(move |party| async move {
            let id = config.execution_id(b"auxiliary");
            cggmp24::aux_info_gen(ExecutionId::new(&id), index, count, primes.0)
                .start(&mut OsRng, party)
                .await
                .map(State::Ready)
                .map_err(|_| JsError::new("Auxiliary generation failed"))
        });
        Ok(Self {
            config,
            state: State::Running(Box::new(machine)),
        })
    }

    /// Enter threshold key generation after the auxiliary barrier.
    pub fn start_keygen(&mut self) -> Result<(), JsError> {
        let State::Ready(aux) = std::mem::replace(&mut self.state, State::Done) else {
            return Err(JsError::new("Auxiliary generation incomplete"));
        };
        let config = self.config;
        let machine = wrap_protocol(move |party| async move {
            let id = config.execution_id(b"keygen");
            let core =
                cggmp24::keygen::<Secp256k1>(ExecutionId::new(&id), config.index, config.count)
                    .set_threshold(config.threshold)
                    .start(&mut OsRng, party)
                    .await
                    .map_err(|_| JsError::new("Key generation failed"))?;
            let share = KeyShare::<Secp256k1>::from_parts((core, aux))
                .map_err(|_| JsError::new("Share validation failed"))?;
            Ok(State::Validated(Box::new(share)))
        });
        self.state = State::Running(Box::new(machine));
        Ok(())
    }

    /// Advance to the next send, receive, or phase boundary.
    pub fn proceed(&mut self) -> Result<Step, JsError> {
        let State::Running(machine) = &mut self.state else {
            return Err(JsError::new("No active phase"));
        };
        match machine.advance()? {
            Progress::Exchange(step) => Ok(step),
            Progress::Finished(State::Validated(share)) => {
                let data = share
                    .core
                    .shared_public_key
                    .to_bytes(true)
                    .as_ref()
                    .to_vec();
                self.state = State::Validated(share);
                Ok(Step {
                    action: Action::Complete,
                    recipient: None,
                    data,
                })
            }
            Progress::Finished(state @ State::Ready(_)) => {
                self.state = state;
                Ok(Step {
                    action: Action::AuxiliaryComplete,
                    recipient: None,
                    data: vec![],
                })
            }
            _ => Err(JsError::new("Unexpected phase output")),
        }
    }

    /// Expose the full public point for Ethereum address derivation in TypeScript.
    pub fn uncompressed_public_key(&self) -> Result<Vec<u8>, JsError> {
        let State::Validated(share) = &self.state else {
            return Err(JsError::new("No validated share"));
        };
        Ok(share
            .core
            .shared_public_key
            .to_bytes(false)
            .as_ref()
            .to_vec())
    }

    /// Consume this signer and copy its share once for immediate worker-local encryption.
    pub fn take_share(self) -> Result<js_sys::Uint8Array, JsError> {
        let State::Validated(share) = self.state else {
            return Err(JsError::new("No validated share"));
        };
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&share).map_err(|_| JsError::new("Share serialization failed"))?,
        );
        Ok(js_sys::Uint8Array::from(bytes.as_slice()))
    }

    /// Supply one authenticated and, for a private round, decrypted message.
    pub fn receive(
        &mut self,
        id: u64,
        sender: u16,
        private: bool,
        data: &[u8],
    ) -> Result<(), JsError> {
        if sender >= self.config.count || sender == self.config.index {
            return Err(JsError::new("Invalid round sender"));
        }
        let State::Running(machine) = &mut self.state else {
            return Err(JsError::new("No active phase"));
        };
        machine.deliver(id, sender, private, data)
    }
}

/// Immutable public inputs shared between the phase futures.
#[derive(Clone, Copy)]
struct Config {
    /// Keccak commitment to the reviewed manifest.
    commitment: [u8; 32],
    /// Local position in the canonical roster.
    index: u16,
    /// Number of participants.
    count: u16,
    /// Signing threshold.
    threshold: u16,
}

impl Config {
    /// Match the native signer's domain separation.
    fn execution_id(&self, phase: &[u8]) -> Vec<u8> {
        [b"mpc-wallet/v1/".as_slice(), phase, &self.commitment].concat()
    }
}

/// Private phase lifecycle.
enum State {
    /// Verified compact threshold signature.
    Signed(Vec<u8>),
    /// Active auxiliary or key generation machine.
    Running(Box<dyn Driver>),
    /// Private auxiliary material awaiting key generation.
    Ready(AuxInfo<SecurityLevel128>),
    /// Validated share awaiting encrypted storage.
    Validated(Box<KeyShare<Secp256k1>>),
    /// The auxiliary state has been taken for key generation.
    Done,
}

/// A typed machine can request delivery or finish with a new state.
enum Progress {
    /// Exchange round data with the host.
    Exchange(Step),
    /// Replace the exhausted phase.
    Finished(State),
}

/// Erase the phase-specific message type only after applying the CLI's JSON codec.
trait Driver {
    /// Run until the next interaction.
    fn advance(&mut self) -> Result<Progress, JsError>;
    /// Deserialize a peer message into this phase's type.
    fn deliver(&mut self, id: u64, sender: u16, private: bool, data: &[u8]) -> Result<(), JsError>;
}

impl<T> Driver for T
where
    T: StateMachine<Output = Result<State, JsError>>,
    T::Msg: Serialize + DeserializeOwned,
{
    fn advance(&mut self) -> Result<Progress, JsError> {
        loop {
            match self.proceed() {
                ProceedResult::SendMsg(out) => {
                    let (action, recipient) = match out.recipient {
                        MessageDestination::AllParties => (Action::Broadcast, None),
                        MessageDestination::OneParty(i) => (Action::Private, Some(i)),
                    };
                    let data = serde_json::to_vec(&out.msg)
                        .map_err(|_| JsError::new("Round encoding failed"))?;
                    return Ok(Progress::Exchange(Step {
                        action,
                        recipient,
                        data,
                    }));
                }
                ProceedResult::NeedsOneMoreMessage => {
                    return Ok(Progress::Exchange(Step {
                        action: Action::Receive,
                        recipient: None,
                        data: vec![],
                    }));
                }
                ProceedResult::Yielded => continue,
                ProceedResult::Output(result) => return result.map(Progress::Finished),
                ProceedResult::Error(_) => return Err(JsError::new("Protocol execution failed")),
            }
        }
    }

    fn deliver(&mut self, id: u64, sender: u16, private: bool, data: &[u8]) -> Result<(), JsError> {
        let msg = serde_json::from_slice(data).map_err(|_| JsError::new("Invalid round data"))?;
        let msg_type = if private {
            MessageType::P2P
        } else {
            MessageType::Broadcast
        };
        self.received_msg(Incoming {
            id,
            sender,
            msg_type,
            msg,
        })
        .map_err(|_| JsError::new("Unexpected round"))
    }
}

/// One attempt, with a fresh signing nonce and the approved dense signer order.
#[wasm_bindgen]
pub struct Signing {
    /// Local session position.
    index: u16,
    /// Number of selected signers.
    count: u16,
    /// Holds the share only for this signing operation.
    machine: Box<dyn Driver>,
}

#[wasm_bindgen]
impl Signing {
    /// Decode a worker-local share and bind it to the verified session inputs.
    #[wasm_bindgen(constructor)]
    pub fn new(
        secret: &js_sys::Uint8Array,
        commitment: &[u8],
        index: u16,
        context: &str,
    ) -> Result<Self, JsError> {
        let raw = zeroize::Zeroizing::new(secret.to_vec());
        let share: KeyShare<Secp256k1> =
            serde_json::from_slice(&raw).map_err(|_| JsError::new("Invalid wallet share"))?;
        let signing: protocol::SigningContext =
            serde_json::from_str(context).map_err(|_| JsError::new("Invalid signing context"))?;
        let count = share.min_signers();
        if commitment.len() != 32
            || signing.wallet_indices.len() != usize::from(count)
            || signing.wallet_indices.get(usize::from(index)) != Some(&share.core.i)
            || signing
                .wallet_indices
                .iter()
                .enumerate()
                .any(|(i, n)| *n >= share.n() || signing.wallet_indices[..i].contains(n))
            || share.core.shared_public_key.to_bytes(true).as_ref() != signing.public_key.as_slice()
        {
            return Err(JsError::new("Share does not match signing session"));
        }
        let id = [b"mpc-wallet/v1/signing".as_slice(), commitment].concat();
        let machine = wrap_protocol(move |party| async move {
            let prehash = cggmp24::PrehashedDataToSign::from_scalar(
                cggmp24::generic_ec::Scalar::from_be_bytes_mod_order(signing.digest.0),
            );
            let signature = cggmp24::signing(
                ExecutionId::new(&id),
                index,
                &signing.wallet_indices,
                &share,
            )
            .sign(&mut OsRng, party, &prehash)
            .await
            .map_err(|_| JsError::new("Signing failed"))?;
            let mut compact = vec![0; 64];
            signature.normalize_s().write_to_slice(&mut compact);
            signing
                .verify(&compact)
                .map_err(|_| JsError::new("Invalid signing result"))?;
            Ok(State::Signed(compact))
        });
        Ok(Self {
            index,
            count,
            machine: Box::new(machine),
        })
    }

    /// Return the next exchange or verified compact signature.
    pub fn proceed(&mut self) -> Result<Step, JsError> {
        match self.machine.advance()? {
            Progress::Exchange(step) => Ok(step),
            Progress::Finished(State::Signed(data)) => Ok(Step {
                action: Action::Complete,
                recipient: None,
                data,
            }),
            _ => Err(JsError::new("Unexpected signing result")),
        }
    }

    /// Accept only authenticated messages from other quorum members.
    pub fn receive(
        &mut self,
        id: u64,
        sender: u16,
        private: bool,
        data: &[u8],
    ) -> Result<(), JsError> {
        if sender >= self.count || sender == self.index {
            return Err(JsError::new("Invalid signing sender"));
        }
        self.machine.deliver(id, sender, private, data)
    }
}

/// Verify coordinator history independently, including the recovery byte.
#[wasm_bindgen]
pub fn verify_signature(key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let Ok(hash) = digest.try_into() else {
        return false;
    };
    signature.len() == 65
        && protocol::verify_signature(key, &protocol::Prehash(hash), &signature[..64]).ok()
            == Some(signature[64])
}
