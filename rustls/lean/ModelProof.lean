import rfc9846
import Model

/-!
# Equivalence of the Rust sequencing core and the RFC 9846 model

`Model.lean` is the Aeneas translation of `rustls/src/tls13/model.rs`.
This file proves that the translated `step` functions equal `Tls13.Client.step`
and `Tls13.Server.step` from `rfc9846.lean`.

The proof has two parts:

* The Rust types correspond one-to-one with the model types. `msgEquiv`,
  `clientEquiv`, and `serverEquiv` state that correspondence.
* Under that correspondence, each Rust `step` function returns the same result
  as the model, and never panics.

Every type involved is finite, so each proof splits into cases and then
evaluates both sides.
-/

open Aeneas Aeneas.Std Result

namespace Tls13.Rust


/-- The Rust `Msg` type corresponds one-to-one with the model `Msg` type. -/
def msgEquiv : model.Msg ≃ Tls13.Msg where
  toFun
    | .ClientHello psk early => .clientHello psk early
    | .HelloRetryRequest => .helloRetryRequest
    | .ServerHello psk => .serverHello psk
    | .EncryptedExtensions early => .encryptedExtensions early
    | .CertificateRequest => .certificateRequest
    | .Certificate empty => .certificate empty
    | .CertificateVerify => .certificateVerify
    | .Finished => .finished
    | .EndOfEarlyData => .endOfEarlyData
  invFun
    | .clientHello psk early => .ClientHello psk early
    | .helloRetryRequest => .HelloRetryRequest
    | .serverHello psk => .ServerHello psk
    | .encryptedExtensions early => .EncryptedExtensions early
    | .certificateRequest => .CertificateRequest
    | .certificate empty => .Certificate empty
    | .certificateVerify => .CertificateVerify
    | .finished => .Finished
    | .endOfEarlyData => .EndOfEarlyData
  left_inv m := by cases m <;> rfl
  right_inv m := by cases m <;> rfl

/-- The Rust `Client` type corresponds one-to-one with the model `Client`
type. -/
def clientEquiv : model.Client ≃ Tls13.Client where
  toFun
    | .Start => .start
    | .Retry offeredPsk => .retry offeredPsk
    | .WaitSh retried psk early => .waitSh retried psk early
    | .WaitEe psk early => .waitEe psk early
    | .WaitCertCr => .waitCertCr
    | .WaitCert => .waitCert
    | .WaitCv creq => .waitCv creq
    | .WaitFinished early creq => .waitFinished early creq
    | .SendEoed => .sendEoed
    | .SendCert => .sendCert
    | .SendCv => .sendCv
    | .SendFinished => .sendFinished
    | .Connected => .connected
  invFun
    | .start => .Start
    | .retry offeredPsk => .Retry offeredPsk
    | .waitSh retried psk early => .WaitSh retried psk early
    | .waitEe psk early => .WaitEe psk early
    | .waitCertCr => .WaitCertCr
    | .waitCert => .WaitCert
    | .waitCv creq => .WaitCv creq
    | .waitFinished early creq => .WaitFinished early creq
    | .sendEoed => .SendEoed
    | .sendCert => .SendCert
    | .sendCv => .SendCv
    | .sendFinished => .SendFinished
    | .connected => .Connected
  left_inv s := by cases s <;> rfl
  right_inv s := by cases s <;> rfl

/-- The Rust `Server` type corresponds one-to-one with the model `Server`
type. -/
def serverEquiv : model.Server ≃ Tls13.Server where
  toFun
    | .Start => .start
    | .Retry offeredPsk => .retry offeredPsk
    | .SendSh retried psk early => .sendSh retried psk early
    | .SendEe psk early => .sendEe psk early
    | .SendCertCr => .sendCertCr
    | .SendCert => .sendCert
    | .SendCv creq => .sendCv creq
    | .SendFinished early creq => .sendFinished early creq
    | .WaitEoed => .waitEoed
    | .WaitCert => .waitCert
    | .WaitCv => .waitCv
    | .WaitFinished => .waitFinished
    | .Connected => .connected
  invFun
    | .start => .Start
    | .retry offeredPsk => .Retry offeredPsk
    | .sendSh retried psk early => .SendSh retried psk early
    | .sendEe psk early => .SendEe psk early
    | .sendCertCr => .SendCertCr
    | .sendCert => .SendCert
    | .sendCv creq => .SendCv creq
    | .sendFinished early creq => .SendFinished early creq
    | .waitEoed => .WaitEoed
    | .waitCert => .WaitCert
    | .waitCv => .WaitCv
    | .waitFinished => .WaitFinished
    | .connected => .Connected
  left_inv s := by cases s <;> rfl
  right_inv s := by cases s <;> rfl

/-- Splits every remaining `Bool` in the context, then evaluates both sides by
unfolding the definitions. -/
local macro "eval_all" : tactic =>
  `(tactic| (repeat' (rename_i b; cases b)) <;>
    simp [model.Client.step, model.Server.step,
      Tls13.Client.step, Tls13.Server.step, Tls13.on,
      clientEquiv, serverEquiv, msgEquiv])

/-- The Rust `Client::step` function never panics, and returns the same result
as `Tls13.Client.step`. -/
theorem client_step_eq (s : model.Client) (m : model.Msg) :
    model.Client.step s m =
      ok ((Tls13.Client.step (clientEquiv s) (msgEquiv m)).map clientEquiv.symm) := by
  cases s <;> cases m <;> eval_all

/-- The Rust `Server::step` function never panics, and returns the same result
as `Tls13.Server.step`. -/
theorem server_step_eq (s : model.Server) (m : model.Msg) :
    model.Server.step s m =
      ok ((Tls13.Server.step (serverEquiv s) (msgEquiv m)).map serverEquiv.symm) := by
  cases s <;> cases m <;> eval_all

/-- The Rust client is in `Connected` exactly when the model client is in
`connected`. -/
theorem client_connected (s : model.Client) :
    s = .Connected ↔ clientEquiv s = .connected := by
  cases s <;> simp [clientEquiv]

/-- The Rust server is in `Connected` exactly when the model server is in
`connected`. -/
theorem server_connected (s : model.Server) :
    s = .Connected ↔ serverEquiv s = .connected := by
  cases s <;> simp [serverEquiv]

end Tls13.Rust
