/-!
# TLS 1.3 connection state machine (RFC 9846)

This file describes which messages each side of a TLS 1.3 connection can send
or receive, and in what order. A connection begins with the handshake in
Appendix A. Once the handshake finishes, both sides exchange application data
and KeyUpdate messages (Section 4.7.3).

## Handshake

There is one handshake machine for the client and one for the server. Each is
a function `step : State → Msg → Option State`: given the current state and
the next message, it returns the next state. It returns `none` if the message
isn't allowed in that state. A real implementation would send an
`unexpected_message` alert at that point.

A message doesn't say who sent it. The name of the current state does:

* In a `wait*` state, this side receives the next message.
* In a `send*` state, this side sends the next message.
* In the `start` and `retry` states, the next message is a ClientHello, which
  the client sends and the server receives.

## Differences from the Appendix A diagrams

* The diagrams sometimes put several messages on one edge. Here, every step
  is exactly one message, so there are extra `send*` states in between.
* If a diagram edge carries no message, the edge is omitted. For that reason,
  the server states NEGOTIATED and WAIT_FLIGHT2 don't appear.
* The diagrams don't show how earlier choices limit later messages. Here, the
  states have boolean fields that record those choices: whether a pre-shared
  key (PSK) was offered or selected, whether early data was offered or
  accepted, and whether the server asked for a client certificate.
* A connection can have only one HelloRetryRequest (Section 4.2.4). The
  `retried` field records that one has already happened.
* The `retry` state records whether the first ClientHello offered a PSK. The
  second ClientHello can drop PSKs, but it can't add one (Section 4.2.2).

## Traffic phase

`Traffic` is the state of one side after the handshake. `Traffic.step` takes
a direction (send or receive) and a message. The client and the server follow
the same rules.

The rules only limit what a side sends. A side accepts anything it receives,
because the peer may have sent that message before it saw this side's latest
messages.

`Conn` joins the two phases. It runs a handshake machine until that machine
reaches `connected`, and then it runs `Traffic`.

## Early data

During the handshake, `Conn` also records whether early data is currently
allowed. Early data becomes allowed when a ClientHello offers `early_data`.
While it's allowed, the client can send application data and the server can
receive it. The two sides stop at different points:

* The client stops when it sees that the server rejected early data, or when
  it sends EndOfEarlyData.
* The server stops at the next handshake message that it receives from the
  client. That one rule covers all three cases in Section 4.3.10: the server
  reads early data until EndOfEarlyData, the server ignores early data until
  the client's second flight, or the server ignores early data until the
  second ClientHello.

## Not covered

* Key changes during the handshake
* Alerts
* The `max_early_data_size` limit
* Application data that the server sends before it receives the client's
  Finished message
* `change_cipher_spec` records
* NewSessionTicket messages (Section 4.7.1)
* Post-handshake authentication (Section 4.7.2)
-/

namespace Tls13

/-- A handshake message, reduced to the content that affects message order. -/
inductive Msg where
  /-- If `psk` is true, the client offers the `pre_shared_key` extension. If
  `early` is true, the client offers the `early_data` extension. -/
  | clientHello (psk early : Bool)
  | helloRetryRequest
  /-- If `psk` is true, the server selects one of the offered PSKs. -/
  | serverHello (psk : Bool)
  /-- If `early` is true, the server accepts early data (Section 4.3.10). -/
  | encryptedExtensions (early : Bool)
  | certificateRequest
  /-- If `empty` is true, the `certificate_list` field has length zero. -/
  | certificate (empty : Bool)
  | certificateVerify
  | finished
  | endOfEarlyData
  deriving DecidableEq, Repr

/-- Every value of `Msg`. -/
def Msg.all : List Msg :=
  [ .clientHello false false, .clientHello false true,
    .clientHello true false, .clientHello true true,
    .helloRetryRequest, .serverHello false, .serverHello true,
    .encryptedExtensions false, .encryptedExtensions true,
    .certificateRequest, .certificate false, .certificate true,
    .certificateVerify, .finished, .endOfEarlyData ]

/-- The client states from Appendix A.1. -/
inductive Client where
  | start
  | retry (offeredPsk : Bool)
  | waitSh (retried psk early : Bool)
  /-- If `psk` is true, the server selected a PSK. If `early` is true, the
  server can still accept early data. -/
  | waitEe (psk early : Bool)
  | waitCertCr
  | waitCert
  /-- If `creq` is true, the server sent a CertificateRequest message. -/
  | waitCv (creq : Bool)
  | waitFinished (early creq : Bool)
  | sendEoed
  | sendCert
  | sendCv
  | sendFinished
  | connected
  deriving DecidableEq, Repr

/-- The server states from Appendix A.2. -/
inductive Server where
  | start
  | retry (offeredPsk : Bool)
  | sendSh (retried psk early : Bool)
  | sendEe (psk early : Bool)
  | sendCertCr
  | sendCert
  | sendCv (creq : Bool)
  | sendFinished (early creq : Bool)
  | waitEoed
  | waitCert
  | waitCv
  | waitFinished
  | connected
  deriving DecidableEq, Repr

/-- Returns `s` if `ok` is true, and `none` otherwise. -/
def on {σ : Type} (ok : Bool) (s : σ) : Option σ :=
  if ok then some s else none

/-- The client transitions from Appendix A.1. -/
def Client.step : Client → Msg → Option Client
  | .start, .clientHello psk early =>
      on (!early || psk) (.waitSh false psk early)
  | .waitSh false offeredPsk _, .helloRetryRequest => some (.retry offeredPsk)
  | .retry offeredPsk, .clientHello psk false =>
      on (!psk || offeredPsk) (.waitSh true psk false)
  | .waitSh _ offered early, .serverHello psk =>
      on (!psk || offered) (.waitEe psk (psk && early))
  | .waitEe psk early, .encryptedExtensions accept =>
      on (!accept || early) (if psk then .waitFinished accept false else .waitCertCr)
  | .waitCertCr, .certificateRequest => some .waitCert
  | .waitCertCr, .certificate false => some (.waitCv false)
  | .waitCert, .certificate false => some (.waitCv true)
  | .waitCv creq, .certificateVerify => some (.waitFinished false creq)
  | .waitFinished early creq, .finished =>
      some (if early then .sendEoed else if creq then .sendCert else .sendFinished)
  | .sendEoed, .endOfEarlyData => some .sendFinished
  | .sendCert, .certificate empty => some (if empty then .sendFinished else .sendCv)
  | .sendCv, .certificateVerify => some .sendFinished
  | .sendFinished, .finished => some .connected
  | _, _ => none

/-- The server transitions from Appendix A.2. -/
def Server.step : Server → Msg → Option Server
  | .start, .clientHello psk early =>
      on (!early || psk) (.sendSh false psk early)
  | .sendSh false offeredPsk _, .helloRetryRequest => some (.retry offeredPsk)
  | .retry offeredPsk, .clientHello psk false =>
      on (!psk || offeredPsk) (.sendSh true psk false)
  | .sendSh _ offered early, .serverHello psk =>
      on (!psk || offered) (.sendEe psk (psk && early))
  | .sendEe psk early, .encryptedExtensions accept =>
      on (!accept || early) (if psk then .sendFinished accept false else .sendCertCr)
  | .sendCertCr, .certificateRequest => some .sendCert
  | .sendCertCr, .certificate false => some (.sendCv false)
  | .sendCert, .certificate false => some (.sendCv true)
  | .sendCv creq, .certificateVerify => some (.sendFinished false creq)
  | .sendFinished early creq, .finished =>
      some (if early then .waitEoed else if creq then .waitCert else .waitFinished)
  | .waitEoed, .endOfEarlyData => some .waitFinished
  | .waitCert, .certificate empty => some (if empty then .waitFinished else .waitCv)
  | .waitCv, .certificateVerify => some .waitFinished
  | .waitFinished, .finished => some .connected
  | _, _ => none

/-- Runs the client machine over `ms`, starting from `start`. -/
def Client.run (ms : List Msg) : Option Client := ms.foldlM Client.step .start
/-- Runs the server machine over `ms`, starting from `start`. -/
def Server.run (ms : List Msg) : Option Server := ms.foldlM Server.step .start

/-- Lists every sequence of at most `fuel` messages that takes `s` to a state
that satisfies `done`. -/
def traces {σ : Type} (step : σ → Msg → Option σ) (done : σ → Bool) :
    Nat → σ → List (List Msg)
  | 0, s => if done s then [[]] else []
  | fuel + 1, s =>
      (if done s then [[]] else []) ++
      Msg.all.flatMap fun m =>
        match step s m with
        | some s' => (traces step done fuel s').map (m :: ·)
        | none => []

/-- Lists every complete handshake of at most `fuel` messages that the client
accepts. -/
def Client.handshakes (fuel : Nat) : List (List Msg) :=
  traces Client.step (· == .connected) fuel .start

/-- Lists every complete handshake of at most `fuel` messages that the server
accepts. -/
def Server.handshakes (fuel : Nat) : List (List Msg) :=
  traces Server.step (· == .connected) fuel .start

/-! ## Message flows from Section 2 -/

/-- The full handshake in Figure 1, with client authentication. -/
def fullHandshake : List Msg :=
  [ .clientHello false false, .serverHello false, .encryptedExtensions false,
    .certificateRequest, .certificate false, .certificateVerify, .finished,
    .certificate false, .certificateVerify, .finished ]

/-- The handshake with mismatched parameters in Figure 2. -/
def retriedHandshake : List Msg :=
  [ .clientHello false false, .helloRetryRequest, .clientHello false false,
    .serverHello false, .encryptedExtensions false,
    .certificate false, .certificateVerify, .finished, .finished ]

/-- The subsequent handshake in Figure 3, which resumes with a PSK. -/
def resumption : List Msg :=
  [ .clientHello true false, .serverHello true, .encryptedExtensions false,
    .finished, .finished ]

/-- The 0-RTT handshake in Figure 4. -/
def zeroRtt : List Msg :=
  [ .clientHello true true, .serverHello true, .encryptedExtensions true,
    .finished, .endOfEarlyData, .finished ]

example : Client.run fullHandshake = some .connected := by decide
example : Server.run fullHandshake = some .connected := by decide
example : Client.run retriedHandshake = some .connected := by decide
example : Server.run retriedHandshake = some .connected := by decide
example : Client.run resumption = some .connected := by decide
example : Server.run resumption = some .connected := by decide
example : Client.run zeroRtt = some .connected := by decide
example : Server.run zeroRtt = some .connected := by decide

/-! ## Retry rules and rejected sequences -/

/-- The client rejects a second HelloRetryRequest (Section 4.2.4). -/
example : Client.run [.clientHello false false, .helloRetryRequest,
    .clientHello false false, .helloRetryRequest] = none := by decide

/-- A retry cannot introduce a PSK offer (Section 4.2.2). -/
def addedPskAfterRetry : List Msg :=
  [ .clientHello false false, .helloRetryRequest, .clientHello true false ]

example : Client.run addedPskAfterRetry = none := by decide
example : Server.run addedPskAfterRetry = none := by decide

/-- A retry may drop all incompatible PSKs (Section 4.2.2). -/
def droppedPskAfterRetry : List Msg :=
  [ .clientHello true true, .helloRetryRequest, .clientHello false false ]

example : Client.run droppedPskAfterRetry = some (.waitSh true false false) := by decide
example : Server.run droppedPskAfterRetry = some (.sendSh true false false) := by decide

/-- The client can't offer `early_data` in the ClientHello that follows a
HelloRetryRequest (Section 4.3.10). -/
example : Client.run [.clientHello true true, .helloRetryRequest,
    .clientHello true true] = none := by decide

/-- The server rejects EndOfEarlyData if it didn't accept early data
(Section 4.6). -/
example : Server.run [.clientHello true true, .serverHello true,
    .encryptedExtensions false, .finished, .endOfEarlyData] = none := by decide

/-- The client rejects CertificateRequest in a PSK handshake (Section 4.4.2). -/
example : Client.run [.clientHello true false, .serverHello true,
    .encryptedExtensions false, .certificateRequest] = none := by decide

/-- The client rejects an empty server Certificate (Section 4.5.1). -/
example : Client.run [.clientHello false false, .serverHello false,
    .encryptedExtensions false, .certificate true] = none := by decide

/-- The server rejects CertificateVerify after an empty client Certificate
(Section 4.5.2). -/
example : Server.run [.clientHello false false, .serverHello false,
    .encryptedExtensions false, .certificateRequest, .certificate false,
    .certificateVerify, .finished, .certificate true, .certificateVerify] = none := by
  decide

/-! ## Agreement between the two diagrams

The machines have no cycles, and the longest handshake has 12 messages.
Enumerating to that depth therefore covers every complete handshake.
-/

/-- The client and the server accept the same set of complete handshakes. -/
theorem handshakes_agree : Client.handshakes 12 = Server.handshakes 12 := by
  native_decide

/-- Raising the depth from 12 to 20 finds no further complete handshakes. -/
theorem handshakes_complete : Client.handshakes 12 = Client.handshakes 20 := by
  native_decide

#eval (Client.handshakes 12).length

/-! ## Traffic phase -/

/-- The direction of a message, from the point of view of one endpoint. -/
inductive Dir where
  | send
  | recv
  deriving DecidableEq, Repr

/-- A message that an endpoint can exchange after the handshake completes. -/
inductive TrafficMsg where
  | applicationData
  /-- If `requested` is true, `request_update` is `update_requested`.
  Otherwise, `request_update` is `update_not_requested`. -/
  | keyUpdate (requested : Bool)
  deriving DecidableEq, Repr

/-- The largest number of key updates that a sender can perform
(Section 4.7.3). -/
def maxKeyUpdates : Nat := 2 ^ 48 - 1

/-- The state of one endpoint during the traffic phase. -/
structure Traffic where
  /-- The generation of the sending keys, which is the `N` in
  `application_traffic_secret_N`. -/
  sendGen : Nat := 0
  /-- The generation of the receiving keys. -/
  recvGen : Nat := 0
  /-- If true, the endpoint received `update_requested` and hasn't yet
  responded with `update_not_requested`. -/
  owesUpdate : Bool := false
  /-- If true, the endpoint sent `update_requested` and hasn't received a
  KeyUpdate since. -/
  awaitingUpdate : Bool := false
  deriving DecidableEq, Repr

/-- The traffic phase transitions (Section 4.7.3).

The function enforces the following rules:

* An endpoint that owes a KeyUpdate sends it before it sends more application
  data. If the endpoint has no key updates left, it ignores the request.
* An endpoint doesn't send `update_requested` again until it receives a
  KeyUpdate from the peer.
* An endpoint doesn't send more than `maxKeyUpdates` KeyUpdate messages. An
  endpoint doesn't enforce that limit on the peer. -/
def Traffic.step (t : Traffic) : Dir → TrafficMsg → Option Traffic
  | .send, .applicationData =>
      on (!t.owesUpdate || t.sendGen == maxKeyUpdates) t
  | .send, .keyUpdate requested =>
      on (t.sendGen < maxKeyUpdates && !(requested && t.awaitingUpdate))
        { t with
          sendGen := t.sendGen + 1
          owesUpdate := t.owesUpdate && requested
          awaitingUpdate := t.awaitingUpdate || requested }
  | .recv, .applicationData => some t
  | .recv, .keyUpdate requested =>
      some { t with
        recvGen := t.recvGen + 1
        owesUpdate := t.owesUpdate || requested
        awaitingUpdate := false }

/-! ## Connection -/

/-- Returns true if the server receives its next handshake message, and false
if the server sends it. -/
def Server.receiving : Server → Bool
  | .start | .retry _ | .waitEoed | .waitCert | .waitCv | .waitFinished => true
  | _ => false

/-- The role-specific parts of a connection, where `σ` is the type of the
handshake state. -/
structure Role (σ : Type) where
  step : σ → Msg → Option σ
  start : σ
  connected : σ
  /-- The direction in which this endpoint observes early data. -/
  earlyDir : Dir
  /-- Returns true if the early data window stays open after this endpoint
  observes the message in the state. -/
  keepsEarly : σ → Msg → Bool

/-- The client stops sending early data when the server rejects early data, or
when the client sends EndOfEarlyData (Section 4.6). -/
def Client.role : Role Client where
  step := Client.step
  start := .start
  connected := .connected
  earlyDir := .send
  keepsEarly
    | _, .helloRetryRequest => false
    | _, .serverHello psk => psk
    | _, .encryptedExtensions accept => accept
    | _, .endOfEarlyData => false
    | _, _ => true

/-- The server stops receiving early data at the next handshake message from
the client (Section 4.3.10). -/
def Server.role : Role Server where
  step := Server.step
  start := .start
  connected := .connected
  earlyDir := .recv
  keepsEarly s _ := !s.receiving

/-- Something that one endpoint observes on a connection. -/
inductive Event where
  /-- A handshake message. The handshake state implies the direction. -/
  | handshake (m : Msg)
  | traffic (d : Dir) (m : TrafficMsg)
  deriving DecidableEq, Repr

/-- The state of one endpoint of a connection, where `σ` is the type of the
handshake state. -/
inductive Conn (σ : Type) where
  /-- If `early` is true, the early data window is open. -/
  | handshaking (s : σ) (early : Bool)
  | established (t : Traffic)
  deriving DecidableEq, Repr

/-- The connection transitions for the endpoint that `r` describes. -/
def Conn.step {σ : Type} [BEq σ] (r : Role σ) : Conn σ → Event → Option (Conn σ)
  | .handshaking s early, .handshake m =>
      (r.step s m).map fun s' =>
        if s' == r.connected then .established {}
        else .handshaking s' <|
          match m with
          | .clientHello _ offered => offered
          | _ => early && r.keepsEarly s m
  | .handshaking s early, .traffic d .applicationData =>
      on (early && d == r.earlyDir) (.handshaking s early)
  | .established t, .traffic d m => (t.step d m).map .established
  | _, _ => none

/-- Runs a client connection over `es`, starting from `start`. -/
def Client.connection (es : List Event) : Option (Conn Client) :=
  es.foldlM (Conn.step Client.role) (.handshaking Client.role.start false)

/-- Runs a server connection over `es`, starting from `start`. -/
def Server.connection (es : List Event) : Option (Conn Server) :=
  es.foldlM (Conn.step Server.role) (.handshaking Server.role.start false)

/-- The events of the resumption handshake in Figure 3. -/
def established : List Event := resumption.map .handshake

/-- Both peers exchange application data after the handshake. -/
example : Client.connection (established ++
    [.traffic .send .applicationData, .traffic .recv .applicationData]) =
    some (.established {}) := by decide

/-- The traffic phase doesn't start before the handshake completes. -/
example : Client.connection [.handshake (.clientHello false false),
    .traffic .send .applicationData] = none := by decide

/-- Handshake messages don't appear in the traffic phase. -/
example : Server.connection (established ++ [.handshake .finished]) = none := by
  decide

/-- The client sends early data from the ClientHello until EndOfEarlyData. -/
example : Client.connection
    [.handshake (.clientHello true true), .traffic .send .applicationData,
     .handshake (.serverHello true), .handshake (.encryptedExtensions true),
     .handshake .finished, .traffic .send .applicationData,
     .handshake .endOfEarlyData, .handshake .finished] =
    some (.established {}) := by decide

/-- The client can't send early data after EndOfEarlyData. -/
example : Client.connection
    [.handshake (.clientHello true true), .handshake (.serverHello true),
     .handshake (.encryptedExtensions true), .handshake .finished,
     .handshake .endOfEarlyData, .traffic .send .applicationData] = none := by decide

/-- The client can't send early data unless it offers `early_data`. -/
example : Client.connection [.handshake (.clientHello true false),
    .traffic .send .applicationData] = none := by decide

/-- The client can't send early data after the server rejects early data. -/
example : Client.connection
    [.handshake (.clientHello true true), .handshake (.serverHello true),
     .handshake (.encryptedExtensions false), .traffic .send .applicationData] =
    none := by decide

/-- A server that accepts early data receives it until EndOfEarlyData. -/
example : Server.connection
    [.handshake (.clientHello true true), .handshake (.serverHello true),
     .handshake (.encryptedExtensions true), .handshake .finished,
     .traffic .recv .applicationData, .handshake .endOfEarlyData,
     .handshake .finished] = some (.established {}) := by decide

/-- A server that rejects early data skips it until the client's second
flight. -/
example : Server.connection
    [.handshake (.clientHello true true), .handshake (.serverHello false),
     .handshake (.encryptedExtensions false), .handshake .certificateRequest,
     .handshake (.certificate false), .handshake .certificateVerify,
     .handshake .finished, .traffic .recv .applicationData,
     .handshake (.certificate true), .handshake .finished] =
    some (.established {}) := by decide

/-- A server that rejects early data doesn't receive it after the client's
second flight starts. -/
example : Server.connection
    [.handshake (.clientHello true true), .handshake (.serverHello false),
     .handshake (.encryptedExtensions false), .handshake .certificateRequest,
     .handshake (.certificate false), .handshake .certificateVerify,
     .handshake .finished, .handshake (.certificate true),
     .traffic .recv .applicationData] = none := by decide

/-- A server that sends HelloRetryRequest skips early data until the second
ClientHello. -/
example : Server.connection
    [.handshake (.clientHello true true), .handshake .helloRetryRequest,
     .traffic .recv .applicationData, .handshake (.clientHello true false),
     .traffic .recv .applicationData] = none := by decide

/-- The server doesn't send early data. -/
example : Server.connection [.handshake (.clientHello true true),
    .traffic .send .applicationData] = none := by decide

/-- An endpoint that owes a KeyUpdate can't send application data. -/
example : Server.connection (established ++
    [.traffic .recv (.keyUpdate true), .traffic .send .applicationData]) = none := by
  decide

/-- An endpoint that responds to `update_requested` can send application data
again. -/
example : Server.connection (established ++
    [.traffic .recv (.keyUpdate true), .traffic .send (.keyUpdate false),
     .traffic .send .applicationData]) =
    some (.established { sendGen := 1, recvGen := 1 }) := by decide

/-- An endpoint can't send `update_requested` twice without a KeyUpdate from
the peer in between. -/
example : Client.connection (established ++
    [.traffic .send (.keyUpdate true), .traffic .send (.keyUpdate true)]) = none := by
  decide

/-- If both peers send `update_requested` and the messages cross in flight,
each direction advances by two generations. -/
example : Client.connection (established ++
    [.traffic .send (.keyUpdate true), .traffic .recv (.keyUpdate true),
     .traffic .send (.keyUpdate false), .traffic .recv (.keyUpdate false)]) =
    some (.established { sendGen := 2, recvGen := 2 }) := by decide

/-- An endpoint with no key updates left can't send a KeyUpdate. -/
example : ({ sendGen := maxKeyUpdates } : Traffic).step .send (.keyUpdate false) =
    none := by decide

/-- An endpoint with no key updates left ignores `update_requested`. -/
example : ({ sendGen := maxKeyUpdates, owesUpdate := true } : Traffic).step
    .send .applicationData = some { sendGen := maxKeyUpdates, owesUpdate := true } := by
  decide

end Tls13
