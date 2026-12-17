-------------------------- MODULE MuxListenerBridge --------------------------
(*
 * Formal TLA+ specification of XOps v2's `xops-stream-mux` Framed Remote Listener
 * Bridge (`ServeListenerBridge` <-> `RemoteListener` + `muxAcceptedConn`).
 *
 * Source mapping:
 *   - core/internal/sshnet/mux/muxstream/doc.go
 *       (SyncFrameWriter Write/WriteFinal/Close/Failed error latching & terminal seal)
 *   - core/internal/sshnet/mux/muxstream/session_server.go
 *       (waitPeerHalfClose invoked by listener_server.go during SrvShutdown; session_* flow
 *        control itself is out of scope)
 *   - core/internal/sshnet/mux/muxstream/listener_server.go
 *       (ServeListenerBridge, detachStreamsForClose/closeAll, acceptRemoteListenerIntoMux
 *        with WriteFinal(LstMsgListenerClosed) + waitPeerHalfClose,
 *        bridgedStream bounded outbound queue outChunks/outCloseWrite/outOverflow,
 *        per-stream s2cMu serialization emitS2CData/emitS2CCloseWrite/emitS2CClose,
 *        pumpAcceptedToMuxFrames, pumpClientToPeer decoupled popOutbound vs writeAllToPeer,
 *        handlePeerReadDone/completePeerReadEOF split across s2cMu -> b.mu -> s2cMu,
 *        handleClientHalfClose split across b.mu -> s2cMu,
 *        failStreamAndNotify/abortStreamOnOverflow/removeAndCloseStream,
 *        readClientFrames/dispatchClientFrame)
 *   - core/internal/sshnet/mux/muxstream/listener_client.go
 *       (RemoteListener, Accept re-check on close, closeConnOnly/drainAcceptQueue,
 *        enqueueClose/popPendingClose/closeSenderLoop split across closeQueueMu -> writeMu,
 *        readLoop/handleFrame/handleAcceptFrame, removeStreamByID/closeStreamByID,
 *        muxAcceptedConn pushData/markReadEOF/closeLocalOnly/Read,
 *        writeDataChunk/CloseWrite/emitCloseOnce/Close split across c.mu -> l.mu -> writeMu)
 *
 * Two complementary verified profiles (both checked by specs/tla/check.sh with
 * `-coverage 1` and strict per-config coverage):
 *   - Profile = "concurrency" (MuxListenerBridge.cfg):
 *       Exhaustively exercises all single-stream cross-goroutine races, lock-boundary
 *       unlock windows, fault injections (Write-vs-pushData overflow, SrvPumpEmit-vs-
 *       SrvPumpOutOverflow, SrvPeerReadErr racing SrvPumpOutWriteErr/Overflow on s2cMu,
 *       SrvPumpOutCloseWriteFail for non-HalfWriteCloser & CloseWrite error), and
 *       independent SrvShutdown/CliListenerClose teardown + transport EOF/EPIPE
 *       (MaxS2CChunks = 2, MaxWriteChunks = 2, MaxWireLen = 2).
 *   - Profile = "hol" (MuxListenerBridge_HOLLiveness.cfg):
 *       3-stream adversarial HOL-freedom burst (StreamIDs = {1, 2, 3}, AcceptChCap = 1,
 *       CloseQueueCap = 1, per-stream MaxS2CChunks = 1 & MaxWriteChunks = 1 for s <= 2,
 *       MaxWireLen = 2) under SpecHOLLiveness, which EXCLUDES ALL THREE adversarial stall
 *       sources from fairness: CliAppAccept, SrvPumpOutPop(1)/SrvPumpOutWriteOk(1), AND
 *       CliAppRead(1). Note (pigeonhole bound): with 3 streams and AcceptChCap = 1,
 *       Stream-2 bidirectional I/O (accepted = {1, 2}) and acceptCh overflow (accepted = {1},
 *       Stream 2 in acceptCh, Stream 3 overflowing) occur in disjoint branches (simultaneous
 *       3-role execution requires >= 4 streams), and closeQueue fail-closed overflow only fires
 *       with accepted = {} and senderItem = NoCloseItem. NextHOL omits shutdown/close/error/
 *       overflow actions and adds 3 ordering guards; those fault paths are checked single-stream
 *       in Profile = "concurrency" (7/8 safety invariants are trivial/guard-untested in "hol";
 *       only NoDataAfterCloseWrite exercises its lock guard there, while all 8/8 are non-vacuous
 *       in MuxListenerBridge.cfg).
 *
 * Configurable historical hazard switches (BOTH pre-fix hazards are FIXED in Go;
 * the TRUE switches remain as regression counterexample proofs):
 *   - AcceptBlocksReadLoop:
 *       FALSE -> non-blocking acceptCh handoff + bounded closeQueue/closeSenderLoop +
 *                fail-closed on closeQueue full
 *       TRUE  -> historical pre-fix hazard (full acceptCh blocks readLoop -> HOL deadlock)
 *   - UnlockedWriteAfterClose:
 *       FALSE -> per-stream writeMu serializes writeDataChunk, CloseWrite, and emitCloseOnce
 *                across Close() and overflow closeSenderLoop
 *       TRUE  -> historical pre-fix hazard (Write checks closed without holding writeMu
 *                across fw.Write, allowing LstMsgData after LstMsgClose / LstMsgCloseWrite)
 *
 * Non-vacuous protocol & concurrency guarantees:
 *   - Zero cross-process telepathy: Server and Client inspect ONLY their own local
 *     state plus transport-pipe boundaries (peer-closed socket triggers EOF on Read
 *     after draining buffered wire frames, or EPIPE error on fw.Write).
 *   - Decoupled per-stream S2C/C2S traffic budgets: independent srvS[s].budget and
 *     cliS[s].budget allow Write()-vs-pushData-overflow, SrvPumpEmit-vs-SrvPumpOutOverflow,
 *     and simultaneous Stream 1 stalled + Stream 2 bidirectional I/O.
 *   - Pure monotonic wire-order observers (obs: c2s, s2c, listenerClosed, postClosedBad):
 *     NEVER reset on close and NEVER mutated unless a frame is actually written to the wire.
 *   - Exact Go-GC dead-struct cleanup: once a stream's map entry and all goroutines
 *     referencing its struct have exited, unobservable struct fields are released
 *     without ever touching obs.
 *   - Non-vacuous concurrency invariants only: single-goroutine sequential properties
 *     (S2C Data-after-CloseWrite, S2C duplicate CloseWrite) and single-caller client
 *     CloseWrite uniqueness are structural rather than cross-goroutine races and are
 *     intentionally not claimed as TLC concurrency proofs.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    StreamIDs,                \* Contiguous stream IDs 1..N ({1} in concurrency, {1,2,3} in hol)
    AcceptChCap,              \* Bounded capacity of RemoteListener.acceptCh (e.g., 1)
    MaxBufChunks,             \* Max buffered inbound chunks per stream before overflow (e.g., 1)
    CloseQueueCap,            \* Bounded capacity of RemoteListener.closeQueue (e.g., 1)
    MaxSrvOutBuf,             \* Bounded capacity of bridgedStream.outChunks (e.g., 1)
    MaxS2CChunks,             \* Per-stream S2C data chunks budget for s <= 2 (2 concurrency, 1 hol)
    MaxWriteChunks,           \* Per-stream C2S data chunks budget for s <= 2 (2 concurrency, 1 hol)
    MaxWireLen,               \* Bounded wire channel depth (2 for pipelined multi-frame wires)
    Profile,                  \* "concurrency" (full single-stream races/faults) or "hol" (3-stream HOL)
    AcceptBlocksReadLoop,     \* FALSE = current Go fix; TRUE = historical HOL deadlock
    UnlockedWriteAfterClose   \* FALSE = current Go fix; TRUE = historical write-after-close race

ASSUME StreamIDs /= {}
ASSUME \A s \in StreamIDs : s \in 1..Cardinality(StreamIDs)
ASSUME AcceptChCap \in Nat /\ AcceptChCap >= 1
ASSUME MaxBufChunks \in Nat /\ MaxBufChunks >= 1
ASSUME CloseQueueCap \in Nat /\ CloseQueueCap >= 1
ASSUME MaxSrvOutBuf \in Nat /\ MaxSrvOutBuf >= 1
ASSUME MaxS2CChunks \in Nat /\ MaxS2CChunks >= 1
ASSUME MaxWriteChunks \in Nat /\ MaxWriteChunks >= 1
ASSUME MaxWireLen \in Nat /\ MaxWireLen >= 2
ASSUME Profile \in {"concurrency", "hol"}
ASSUME AcceptBlocksReadLoop \in BOOLEAN
ASSUME UnlockedWriteAfterClose \in BOOLEAN

MaxStreamID         == Cardinality(StreamIDs)
MaxActiveAppStreams == 2      \* Client-local worker concurrency cap (allows 2-stream full-duplex I/O)
S2CKinds            == {"Accept", "Data", "CloseWrite", "Close", "ListenerClosed"}
C2SKinds            == {"Data", "CloseWrite", "Close"}
DataOrCW            == {"Data", "CloseWrite"}
BadWireStates       == {"bad_data_after_close", "bad_data_after_cw",
                        "bad_cw_after_close", "bad_dup_close"}
WireStates          == {"open", "cw_sent", "closed"} \cup BadWireStates
SrvStreamStates     == {"unused", "open", "closed"}
SrvOutFlags         == {"open", "cw", "overflow", "closed"}
SrvS2CSentStates    == {"none", "cw", "closed"}
SrvReadOps          == {"idle", "data", "eof_cw", "eof_complete", "emit_close", "done"}
SrvWriteOps         == {"idle", "writing", "emit_close", "done"}
CliClosePhases      == {"none", "unmap", "emit"}

Frame(kind, sid)        == [kind |-> kind, sid |-> sid]
CloseItem(sid, hasConn) == [sid |-> sid, hasConn |-> hasConn]
CloseItemRecs           == [sid : StreamIDs, hasConn : BOOLEAN]
NoCloseItem             == CloseItem(0, FALSE)

ObsRecs == [c2s : [StreamIDs -> WireStates], s2c : [StreamIDs -> WireStates],
            listenerClosed : BOOLEAN, postClosedBad : BOOLEAN]
SrvRecs == [nextID : 1..(MaxStreamID + 1), closed : BOOLEAN]
SrvStreamRecs == [state : SrvStreamStates, peerEOF : BOOLEAN, cliWC : BOOLEAN,
                  outBuf : 0..MaxSrvOutBuf, outFlag : SrvOutFlags,
                  s2cSent : SrvS2CSentStates, suppress : BOOLEAN,
                  readOp : SrvReadOps, writeOp : SrvWriteOps, budget : 0..MaxS2CChunks]
CliStreamRecs == [open : BOOLEAN, buf : 0..MaxBufChunks, eof : BOOLEAN,
                  closed : BOOLEAN, remoteClosed : BOOLEAN, writeMuHeld : BOOLEAN,
                  wClosed : BOOLEAN, closeSent : BOOLEAN, writeDataActive : BOOLEAN,
                  closeWriteActive : BOOLEAN, budget : 0..MaxWriteChunks,
                  closePhase : CliClosePhases]

\* Deterministic wire-order transition table (matches listener_hardening_ext_test.go C2S/S2C
\* wire recorders on Data/CloseWrite/Close ordering; cw_sent + CloseWrite -> cw_sent is folded
\* here because CloseWrite is single-caller in this model).
WireTransition ==
    [open                 |-> [Data |-> "open",                 CloseWrite |-> "cw_sent",              Close |-> "closed"],
     cw_sent              |-> [Data |-> "bad_data_after_cw",    CloseWrite |-> "cw_sent",              Close |-> "closed"],
     closed               |-> [Data |-> "bad_data_after_close", CloseWrite |-> "bad_cw_after_close",   Close |-> "bad_dup_close"],
     bad_data_after_close |-> [Data |-> "bad_data_after_close", CloseWrite |-> "bad_data_after_close", Close |-> "bad_data_after_close"],
     bad_data_after_cw    |-> [Data |-> "bad_data_after_cw",    CloseWrite |-> "bad_data_after_cw",    Close |-> "bad_data_after_cw"],
     bad_cw_after_close   |-> [Data |-> "bad_cw_after_close",   CloseWrite |-> "bad_cw_after_close",   Close |-> "bad_cw_after_close"],
     bad_dup_close        |-> [Data |-> "bad_dup_close",        CloseWrite |-> "bad_dup_close",        Close |-> "bad_dup_close"]]

NextWireState(st, kind) == WireTransition[st][kind]

VARIABLES
    s2cWire, \* Seq of Frame(S2CKinds, StreamIDs \cup {0}), Len <= MaxWireLen (client kernel RX)
    c2sWire, \* Seq of Frame(C2SKinds, StreamIDs), Len <= MaxWireLen (server kernel RX)
    obs,     \* ObsRecs: pure monotonic write-only wire-order observers (NEVER reset!)
    srv,     \* SrvRecs: listenerBridge nextID & closed (b.closed / b.fw.closed / b.conn)
    srvS,    \* [StreamIDs -> SrvStreamRecs]: per-stream bridgedStream & pump goroutine state
    cli,     \* RemoteListener queues, blockedOn, closed (l.closed/l.conn), accepted set
    cliS     \* [StreamIDs -> CliStreamRecs]: per-stream muxAcceptedConn & writeMu state

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars     == <<s2cWire, c2sWire, obs, srv, srvS, cli, cliS>>
wireVars == <<s2cWire, c2sWire, obs>>
srvVars  == <<srv, srvS>>
cliVars  == <<cli, cliS>>

\* ---------------------------------------------------------------------------
\* Helper Operators & Exact Go-GC Cleanup
\* ---------------------------------------------------------------------------

SrvStreamDead(st) ==
    st.state = "closed" /\ st.readOp = "done" /\ st.writeOp = "done" /\ st.outFlag = "closed"

\* Release dead *bridgedStream fields (NEVER touches obs); also zero budget once closed or peerEOF.
GCSrvStream(st) ==
    IF SrvStreamDead(st) THEN
        [st EXCEPT !.peerEOF = FALSE, !.cliWC = FALSE, !.s2cSent = "none",
                   !.suppress = FALSE, !.budget = 0]
    ELSE IF st.state = "closed" \/ st.peerEOF THEN
        [st EXCEPT !.budget = 0]
    ELSE st

DetachSrvStream(st) ==
    IF st.state = "open" THEN
        [st EXCEPT !.state = "closed", !.outBuf = 0, !.outFlag = "closed",
                   !.writeOp = IF @ = "idle" THEN "done" ELSE @]
    ELSE st

CloseAllSrvStreams(base) ==
    [x \in StreamIDs |->
        GCSrvStream(
            IF base[x].state = "open" THEN
                [base[x] EXCEPT !.state = "closed", !.suppress = TRUE,
                                !.outBuf = 0, !.outFlag = "closed",
                                !.readOp = IF @ = "idle" THEN "done" ELSE @,
                                !.writeOp = IF @ = "idle" THEN "done" ELSE @]
            ELSE [base[x] EXCEPT !.budget = 0])]

\* b.closeAll() / detachStreamsForClose + fw.Close/WriteFinal + b.conn.Close (listener_server.go).
\* Only streams still in b.streams get suppress=TRUE; in-flight pumps stop via srv.closed.
\* Closing b.conn discards server RX buffer c2sWire, leaving s2cWire and obs intact.
ServerCloseAll(nextSrv, base) ==
    /\ srv' = [nextSrv EXCEPT !.closed = TRUE]
    /\ c2sWire' = <<>>
    /\ srvS' = CloseAllSrvStreams(base)

InSeq(seq, sid)      == \E i \in 1..Len(seq) : seq[i] = sid
InCloseQueue(q, sid) == \E i \in 1..Len(q) : q[i].sid = sid

\* Exact Go-GC reachability for *muxAcceptedConn (closed, unmapped, no live holder/goroutine).
CliStructDead(s, c, csMap) ==
    /\ s \notin c.accepted
    /\ csMap[s].closePhase = "none"
    /\ ~csMap[s].writeDataActive
    /\ ~csMap[s].closeWriteActive
    /\ ~InSeq(c.acceptCh, s)
    /\ ~InCloseQueue(c.closeQ, s)
    /\ c.senderItem.sid /= s

MarkCliClosed(cs) ==
    [cs EXCEPT !.open = FALSE, !.eof = FALSE, !.closed = TRUE, !.wClosed = FALSE, !.budget = 0]

ResetCliStream(cs) ==
    [MarkCliClosed(cs) EXCEPT !.buf = 0, !.remoteClosed = FALSE, !.closeSent = FALSE]

\* RemoteListener.closeConnOnly() (listener_client.go).
\* Discards client RX buffer s2cWire, leaving c2sWire, obs, and in-flight goroutine state intact.
ClientCloseAll(nextCli, baseCliS) ==
    /\ cli' = [nextCli EXCEPT !.closed = TRUE, !.acceptCh = <<>>, !.blockedOn = 0,
                              !.closeQ = <<>>, !.accepted = {}]
    /\ s2cWire' = <<>>
    /\ cliS' = [x \in StreamIDs |-> ResetCliStream(baseCliS[x])]

EmitC2S(kind, s) ==
    /\ c2sWire' = Append(c2sWire, Frame(kind, s))
    /\ obs' = [obs EXCEPT !.c2s[s] = NextWireState(@, kind)]

EmitS2C(kind, s) ==
    /\ s2cWire' = Append(s2cWire, Frame(kind, s))
    /\ obs' = [obs EXCEPT !.s2c[s] = NextWireState(@, kind),
                          !.postClosedBad = (@ \/ obs.listenerClosed)]

\* Shared bridgedStream.emitS2CClose under s2cMu -> b.fw.mu (listener_server.go).
\* Genuine IF/ELSE deduplication under s2cMu; SyncFrameWriter.closed (~srv.closed) seals fw.
EmitS2CCloseStep(s, nextSt) ==
    LET canSend == srvS[s].s2cSent /= "closed" /\ ~srvS[s].suppress
        marked  == [nextSt EXCEPT !.s2cSent = "closed"]
    IN
    /\ ((canSend /\ ~srv.closed /\ ~cli.closed) => Len(s2cWire) < MaxWireLen)
    /\ IF canSend /\ ~srv.closed /\ ~cli.closed THEN
           /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream(marked)]
           /\ EmitS2C("Close", s)
           /\ UNCHANGED <<c2sWire, srv>>
       ELSE IF canSend /\ ~srv.closed THEN                                 \* cov:profile-concurrency-only-start
           \* Client closed l.conn: fw.Write hits transport EPIPE -> b.closeAll()
           /\ ServerCloseAll(srv, [srvS EXCEPT ![s] = marked])
           /\ UNCHANGED <<s2cWire, obs>>
       ELSE
           \* Sealed by WriteFinal/Close (srv.closed), deduplicated (s2cCloseSent), or suppressed
           /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream(IF canSend THEN marked ELSE nextSt)]
           /\ UNCHANGED <<wireVars, srv>>                                  \* cov:profile-concurrency-only-end
    /\ UNCHANGED cliVars

\* Shared client C2S SyncFrameWriter send (handles sealed fw.closed & peer-closed EPIPE).
CliEmitC2S(s, kind, nextCli, nextCliS) ==
    /\ IF ~cli.closed /\ ~srv.closed THEN
           /\ EmitC2S(kind, s)
           /\ cli' = nextCli
           /\ cliS' = nextCliS
           /\ UNCHANGED s2cWire
       ELSE IF cli.closed THEN                                             \* cov:profile-concurrency-only-start
           \* l.fw.Close() already sealed fw -> net.ErrClosed, zero frames emitted
           /\ cli' = nextCli
           /\ cliS' = nextCliS
           /\ UNCHANGED wireVars
       ELSE
           \* Server closed b.conn: fw.Write hits EPIPE -> closeConnOnly()
           /\ ClientCloseAll(nextCli, nextCliS)
           /\ UNCHANGED <<c2sWire, obs>>                                   \* cov:profile-concurrency-only-end
    /\ UNCHANGED srvVars

\* Enqueue pendingStreamClose onto bounded closeQueue, or fail-closed closeConnOnly() if full.
\* Explicit UNCHANGED keeps TLC from collapsing THEN-branch conjunct coverage spans on hit sites.
EnqueueCloseOrFailAll(item, nextCliS) ==
    IF Len(cli.closeQ) < CloseQueueCap THEN
        /\ s2cWire' = Tail(s2cWire)
        /\ cli' = [cli EXCEPT !.closeQ = Append(@, item)]
        /\ cliS' = nextCliS
        /\ UNCHANGED c2sWire
    ELSE                                                                   \* cov:profile-hol-only-start
        ClientCloseAll(cli, cliS)                                          \* cov:profile-hol-only-end

InitSrvStream(s) ==
    [state |-> "unused", peerEOF |-> FALSE, cliWC |-> FALSE, outBuf |-> 0,
     outFlag |-> "closed", s2cSent |-> "none", suppress |-> FALSE,
     readOp |-> "done", writeOp |-> "done",
     budget |-> IF s <= 2 THEN MaxS2CChunks ELSE 0]

InitCliStream(s) ==
    [open |-> FALSE, buf |-> 0, eof |-> FALSE, closed |-> FALSE,
     remoteClosed |-> FALSE, writeMuHeld |-> FALSE, wClosed |-> FALSE,
     closeSent |-> FALSE, writeDataActive |-> FALSE, closeWriteActive |-> FALSE,
     budget |-> IF s <= 2 THEN MaxWriteChunks ELSE 0, closePhase |-> "none"]

Init ==
    /\ s2cWire = <<>>
    /\ c2sWire = <<>>
    /\ obs = [c2s |-> [s \in StreamIDs |-> "open"],
              s2c |-> [s \in StreamIDs |-> "open"],
              listenerClosed |-> FALSE, postClosedBad |-> FALSE]
    /\ srv = [nextID |-> 1, closed |-> FALSE]
    /\ srvS = [s \in StreamIDs |-> InitSrvStream(s)]
    /\ cli = [acceptCh |-> <<>>, blockedOn |-> 0, closeQ |-> <<>>,
              senderItem |-> NoCloseItem, closed |-> FALSE, accepted |-> {}]
    /\ cliS = [s \in StreamIDs |-> InitCliStream(s)]

\* ---------------------------------------------------------------------------
\* Server (Master) Actions: ServeListenerBridge (listener_server.go)
\* ---------------------------------------------------------------------------

\* Remote listener accepts next connection with monotonic nextID (purely local until fw.Write).
SrvAcceptConn ==
    /\ ~srv.closed
    /\ srv.nextID \in StreamIDs
    /\ (~cli.closed => Len(s2cWire) < MaxWireLen)
    /\ LET s == srv.nextID
           nextSrv == [srv EXCEPT !.nextID = @ + 1]
       IN
       /\ srvS[s].state = "unused"
       /\ IF ~cli.closed THEN
              /\ srv' = nextSrv
              /\ srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.state = "open", !.outFlag = "open",
                                                       !.readOp = "idle", !.writeOp = "idle"]]
              /\ s2cWire' = Append(s2cWire, Frame("Accept", s))
              /\ obs' = [obs EXCEPT !.postClosedBad = (@ \/ obs.listenerClosed)]
              /\ UNCHANGED c2sWire
          ELSE                                                             \* cov:profile-concurrency-only-start
              \* Client already closed l.conn: fw.Write(LstMsgAccept) fails -> closeAll()
              /\ ServerCloseAll(nextSrv, [srvS EXCEPT ![s].state = "closed"])
              /\ UNCHANGED <<s2cWire, obs>>                                \* cov:profile-concurrency-only-end
    /\ UNCHANGED cliVars

\* Server pumpAcceptedToMuxFrames Phase 1: bs.conn.Read returns data (releases before s2cMu).
\* In Profile = "hol", server accepts the 3-connection HOL burst before streaming S2C data.
SrvPumpDataBegin(s) ==
    /\ s <= 2
    /\ (Profile = "hol" => srv.nextID > MaxStreamID)
    /\ ~srv.closed /\ srvS[s].state = "open" /\ ~srvS[s].peerEOF
    /\ srvS[s].readOp = "idle" /\ srvS[s].budget > 0
    /\ srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.budget = @ - 1, !.readOp = "data"]]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpAcceptedToMuxFrames Phase 2: emitS2CData / emitS2CCloseWrite under s2cMu -> fw.mu.
\* Runs even after srv.closed (models in-flight goroutine already past bs.conn.Read!).
SrvPumpEmit(s, kind) ==
    LET st == srvS[s]
        wantOp == IF kind = "Data" THEN "data" ELSE "eof_cw"
        nextOp == IF kind = "Data" THEN "idle" ELSE "eof_complete"
        nextSent == IF kind = "Data" THEN st.s2cSent ELSE "cw"
    IN
    /\ st.readOp = wantOp
    /\ ((st.s2cSent = "none" /\ ~st.suppress /\ ~srv.closed /\ ~cli.closed) => Len(s2cWire) < MaxWireLen)
    /\ IF st.s2cSent = "none" /\ ~st.suppress /\ ~srv.closed THEN
           IF cli.closed THEN
               \* Transport EPIPE on b.fw.Write -> b.fw.Failed() -> b.closeAll()
               /\ ServerCloseAll(srv, [srvS EXCEPT ![s].readOp = "done"])
               /\ UNCHANGED <<s2cWire, obs>>
           ELSE
               /\ srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.readOp = nextOp, !.s2cSent = nextSent]]
               /\ EmitS2C(kind, s)
               /\ UNCHANGED <<c2sWire, srv>>
       ELSE
           \* emitS2CData/CloseWrite returned net.ErrClosed -> failStreamAndNotify
           /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([DetachSrvStream(st) EXCEPT !.readOp = "done"])]
           /\ UNCHANGED <<wireVars, srv>>
    /\ UNCHANGED cliVars

\* Server pumpAcceptedToMuxFrames EOF Phase 1: bs.conn.Read returns io.EOF (before s2cMu).
SrvPeerEOFBegin(s) ==
    /\ (Profile = "hol" => (srv.nextID > MaxStreamID /\ (s > 2 => (srvS[1].state = "closed" /\ srvS[2].state = "closed"))))
    /\ ~srv.closed /\ srvS[s].state = "open" /\ ~srvS[s].peerEOF /\ srvS[s].readOp = "idle"
    /\ srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.readOp = "eof_cw", !.budget = 0]]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server handlePeerReadDone Lock 2: completePeerReadEOF under b.mu.
\* Sets peerEOF; if cliWC is already TRUE, detaches b.streams[s] and hands off to Lock 3.
SrvPeerEOFComplete(s) ==
    LET st == srvS[s]
        base == IF st.cliWC THEN
                    [DetachSrvStream(st) EXCEPT !.readOp = IF ~st.suppress THEN "emit_close" ELSE "done"]
                ELSE [st EXCEPT !.readOp = "done"]
    IN
    /\ st.readOp = "eof_complete"
    /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([base EXCEPT !.peerEOF = TRUE])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server per-side Lock 3: emitS2CCloseOrCloseAll under s2cMu -> fw.mu after b.mu unlock.
\* Split by side ("read" vs "write") so dual-side emit_close races are never collapsed, and
\* exercises SyncFrameWriter.WriteFinal seal when SrvShutdown ran after b.mu deleted b.streams[s].
SrvHalfCloseEmitClose(s, side) ==
    LET st == srvS[s] IN
    IF side = "read" THEN
        /\ st.readOp = "emit_close"
        /\ EmitS2CCloseStep(s, [st EXCEPT !.readOp = "done"])
    ELSE
        /\ st.writeOp = "emit_close"
        /\ EmitS2CCloseStep(s, [st EXCEPT !.writeOp = "done"])

\* Server pumpAcceptedToMuxFrames non-EOF peer read error -> failStreamAndNotify Lock 1 (b.mu).
\* Detaches b.streams[s] and hands off to SrvHalfCloseEmitClose(s, "read") (Lock 2: s2cMu).
SrvPeerReadErr(s) ==
    /\ (srvS[s].state = "open" => s <= 2)
    /\ srvS[s].readOp = "idle"
    /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([DetachSrvStream(@) EXCEPT !.readOp = "emit_close"])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server readClientFrames reads one C2S frame and dispatches to per-stream outbound queue.
\* Purely server-local: drains c2sWire even after client closed l.conn.
SrvRecvClientFrame ==
    /\ ~srv.closed /\ Len(c2sWire) > 0
    /\ LET f == Head(c2sWire)
           s == f.sid
           st == srvS[s]
       IN
       /\ c2sWire' = Tail(c2sWire)
       /\ IF st.state /= "open" \/ (f.kind \in DataOrCW /\ st.outFlag /= "open") THEN
              UNCHANGED srvS                                               \* cov:profile-concurrency-only
          ELSE IF f.kind = "Data" THEN
              IF st.outBuf < MaxSrvOutBuf THEN
                  srvS' = [srvS EXCEPT ![s].outBuf = @ + 1]
              ELSE                                                         \* cov:profile-concurrency-only-start
                  \* Outbound write buffer overflow -> abortStreamOnOverflow (keeps peerEOF!)
                  srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.outBuf = 0, !.outFlag = "overflow",
                                                        !.state = "closed", !.budget = 0]] \* cov:profile-concurrency-only-end
          ELSE IF f.kind = "CloseWrite" THEN
              srvS' = [srvS EXCEPT ![s].outFlag = "cw"]
          ELSE \* f.kind = "Close" -> removeAndCloseStream(s) (NEVER mutates obs!)
              srvS' = [srvS EXCEPT ![s] = GCSrvStream([DetachSrvStream(st) EXCEPT
                  !.suppress = TRUE, !.readOp = IF @ = "idle" THEN "done" ELSE @])]
    /\ UNCHANGED <<s2cWire, obs, srv, cliVars>>

\* Server readClientFrames sees io.EOF on b.conn after draining c2sWire -> defer b.closeAll().
SrvReadClientEOF ==
    /\ ~srv.closed /\ Len(c2sWire) = 0 /\ cli.closed
    /\ ServerCloseAll(srv, srvS)
    /\ UNCHANGED <<s2cWire, obs, cliVars>>

\* Server pumpClientToPeer Phase 1: popOutbound() under outMu (decoupled from writeAllToPeer).
SrvPumpOutPop(s) ==
    /\ srvS[s].writeOp = "idle" /\ srvS[s].outBuf > 0
    /\ srvS' = [srvS EXCEPT ![s] = [@ EXCEPT !.outBuf = @ - 1, !.writeOp = "writing"]]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpClientToPeer Phase 2a: writeAllToPeer(bs.conn, chunk) succeeds.
SrvPumpOutWriteOk(s) ==
    /\ srvS[s].writeOp = "writing" /\ srvS[s].state = "open"
    /\ srvS' = [srvS EXCEPT ![s].writeOp = "idle"]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpClientToPeer Phase 2b: writeAllToPeer fails -> failStreamAndNotify Lock 1 (b.mu).
\* Hands off to SrvHalfCloseEmitClose(s, "write") (Lock 2: s2cMu).
SrvPumpOutWriteErr(s) ==
    LET st == srvS[s] IN
    /\ st.writeOp = "writing"
    /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([st EXCEPT !.state = IF @ = "open" THEN "closed" ELSE @,
                                                          !.outBuf = 0, !.outFlag = "closed", !.writeOp = "emit_close"])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpClientToPeer observes outbound overflow -> failStreamAndNotify Lock 1 -> Lock 2 (s2cMu).
SrvPumpOutOverflow(s) ==
    /\ srvS[s].writeOp = "idle" /\ srvS[s].outFlag = "overflow"
    /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([@ EXCEPT !.outFlag = "closed", !.writeOp = "emit_close"])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpClientToPeer drains queued CloseWrite -> handleClientHalfClose Lock 1 (b.mu).
\* If peerEOF, detaches b.streams[s] and hands off to SrvHalfCloseEmitClose (Lock 2: s2cMu).
SrvPumpOutCloseWrite(s) ==
    LET st == srvS[s]
        base == IF st.peerEOF THEN
                    [st EXCEPT !.state = IF @ = "open" THEN "closed" ELSE @,
                               !.writeOp = IF ~st.suppress THEN "emit_close" ELSE "done"]
                ELSE [st EXCEPT !.writeOp = "done"]
    IN
    /\ st.writeOp = "idle" /\ st.outBuf = 0 /\ st.outFlag = "cw"
    /\ srvS' = [srvS EXCEPT ![s] = GCSrvStream([base EXCEPT !.outFlag = "closed", !.cliWC = TRUE])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server pumpClientToPeer CloseWrite error (cliWC unchanged FALSE) OR non-HalfWriteCloser full close
\* (cliWC = TRUE): Lock 1 (b.mu) detach -> SrvHalfCloseEmitClose(s, "write") (Lock 2: s2cMu).
\* Note: outMu -> unlocked hc.CloseWrite() -> b.mu remains collapsed here; see manifest.json.
SrvPumpOutCloseWriteFail(s) ==
    LET st == srvS[s] IN
    /\ s <= 2 /\ st.writeOp = "idle" /\ st.outBuf = 0 /\ st.outFlag = "cw"
    /\ \E cliWC \in BOOLEAN :
           srvS' = [srvS EXCEPT ![s] = GCSrvStream([st EXCEPT !.state = IF @ = "open" THEN "closed" ELSE @,
                                                              !.outFlag = "closed", !.cliWC = cliWC, !.writeOp = "emit_close"])]
    /\ UNCHANGED <<wireVars, srv, cliVars>>

\* Server listener close (sendFinal=TRUE: WriteFinal(LstMsgListenerClosed) + waitPeerHalfClose)
\* or context cancel (sendFinal=FALSE: closeAll without LstMsgListenerClosed).
SrvShutdown(sendFinal) ==
    /\ ~srv.closed
    /\ ((sendFinal /\ ~cli.closed) => Len(s2cWire) < MaxWireLen)
    /\ ServerCloseAll(srv, srvS)
    /\ IF sendFinal /\ ~cli.closed THEN
           /\ s2cWire' = Append(s2cWire, Frame("ListenerClosed", 0))
           /\ obs' = [obs EXCEPT !.postClosedBad = (@ \/ obs.listenerClosed),
                                 !.listenerClosed = TRUE]
       ELSE
           UNCHANGED <<s2cWire, obs>>
    /\ UNCHANGED cliVars

\* ---------------------------------------------------------------------------
\* Client (Passenger) ReadLoop & CloseSenderLoop Actions (listener_client.go)
\* ---------------------------------------------------------------------------

\* RemoteListener.readLoop step: unblocks stalled acceptCh (historical) or handles Head(s2cWire).
CliReadLoopStep ==
    /\ ~cli.closed
    /\ IF cli.blockedOn /= 0 THEN                                          \* cov:hazard-only-start
           /\ Len(cli.acceptCh) < AcceptChCap
           /\ cli' = [cli EXCEPT !.acceptCh = Append(@, cli.blockedOn), !.blockedOn = 0]
           /\ UNCHANGED <<s2cWire, cliS>>                                  \* cov:hazard-only-end
       ELSE
           /\ Len(s2cWire) > 0
           /\ LET f == Head(s2cWire)
                  s == f.sid
                  cs == cliS[s]
              IN
              IF f.kind = "ListenerClosed" THEN                            \* cov:profile-concurrency-only-start
                  \* LstMsgListenerClosed -> readLoop returns -> defer closeConnOnly()
                  ClientCloseAll(cli, cliS)                                \* cov:profile-concurrency-only-end
              ELSE IF f.kind = "Accept" THEN
                  IF Len(cli.acceptCh) < AcceptChCap THEN
                      /\ s2cWire' = Tail(s2cWire)
                      /\ cli' = [cli EXCEPT !.acceptCh = Append(@, s)]
                      /\ cliS' = [cliS EXCEPT ![s].open = TRUE]
                  ELSE IF AcceptBlocksReadLoop THEN                        \* cov:hazard-only-start
                      \* HISTORICAL PRE-FIX HAZARD: full acceptCh stalls readLoop!
                      /\ s2cWire' = Tail(s2cWire)
                      /\ cli' = [cli EXCEPT !.blockedOn = s]
                      /\ cliS' = [cliS EXCEPT ![s].open = TRUE]            \* cov:hazard-only-end
                  ELSE                                                     \* cov:profile-hol-only-start
                      \* CURRENT GO FIX: reject excess conn onto bounded closeQueue
                      EnqueueCloseOrFailAll(CloseItem(s, FALSE),
                          [cliS EXCEPT ![s] = [@ EXCEPT !.closed = TRUE, !.budget = 0]]) \* cov:profile-hol-only-end
              ELSE IF f.kind = "Data" THEN
                  IF cs.open /\ ~cs.closed /\ cs.buf < MaxBufChunks THEN
                      /\ s2cWire' = Tail(s2cWire)
                      /\ cliS' = [cliS EXCEPT ![s].buf = @ + 1]
                      /\ UNCHANGED cli
                  ELSE IF cs.open /\ ~cs.closed THEN                       \* cov:profile-concurrency-only-start
                      \* pushData overflow -> close, unmap, enqueue CloseItem(s, TRUE)
                      EnqueueCloseOrFailAll(CloseItem(s, TRUE),
                          [cliS EXCEPT ![s] = MarkCliClosed(cs)])
                  ELSE
                      /\ s2cWire' = Tail(s2cWire)
                      /\ UNCHANGED cliVars                                 \* cov:profile-concurrency-only-end
              ELSE IF f.kind = "CloseWrite" THEN
                  /\ s2cWire' = Tail(s2cWire)
                  /\ IF cs.open /\ ~cs.closed THEN cliS' = [cliS EXCEPT ![s].eof = TRUE]
                     ELSE UNCHANGED cliS
                  /\ UNCHANGED cli
              ELSE \* f.kind = "Close" (closeStreamByID -> closeLocalOnly ONLY if still mapped)
                  /\ s2cWire' = Tail(s2cWire)
                  /\ IF cs.open THEN
                         cliS' = [cliS EXCEPT ![s] = [MarkCliClosed(cs) EXCEPT !.remoteClosed = ~cs.closeSent]]
                     ELSE UNCHANGED cliS                                   \* cov:profile-concurrency-only
                  /\ UNCHANGED cli
    /\ UNCHANGED <<c2sWire, obs, srvVars>>

\* RemoteListener.readLoop sees io.EOF on l.conn after draining s2cWire -> defer closeConnOnly().
CliReadLoopEOF ==
    /\ ~cli.closed /\ cli.blockedOn = 0 /\ Len(s2cWire) = 0 /\ srv.closed
    /\ ClientCloseAll(cli, cliS)
    /\ UNCHANGED <<c2sWire, obs, srvVars>>

\* RemoteListener.closeSenderLoop Lock 1: popPendingClose() under closeQueueMu.
\* Frees the closeQueue slot BEFORE acquiring per-stream writeMu or writing to c2sWire.
CliCloseSenderPop ==
    /\ ~cli.closed /\ cli.senderItem = NoCloseItem /\ Len(cli.closeQ) > 0
    /\ cli' = [cli EXCEPT !.senderItem = Head(cli.closeQ), !.closeQ = Tail(@)]
    /\ UNCHANGED <<wireVars, srvVars, cliS>>

\* RemoteListener.closeSenderLoop Lock 2: emitCloseOnce() (if hasConn) or fw.Write(LstMsgClose).
CliCloseSenderEmit ==
    /\ cli.senderItem /= NoCloseItem
    /\ LET item     == cli.senderItem
           s        == item.sid
           cs       == cliS[s]
           nextCli  == [cli EXCEPT !.senderItem = NoCloseItem]
           needSend == ~cli.closed /\ ~srv.closed /\ (~item.hasConn \/ ~cs.closeSent)
           dead     == item.hasConn /\ CliStructDead(s, nextCli, cliS)
           keepOr0(v) == IF dead THEN FALSE ELSE v
       IN
       /\ (item.hasConn => ~cs.writeMuHeld)
       /\ (needSend => Len(c2sWire) < MaxWireLen)
       /\ IF item.hasConn /\ cs.closeSent THEN                             \* cov:profile-concurrency-only-start
              /\ cli' = nextCli
              /\ cliS' = [cliS EXCEPT ![s] = [cs EXCEPT !.closeSent = keepOr0(@),
                                                        !.buf = IF dead THEN 0 ELSE @]]
              /\ UNCHANGED <<wireVars, srvVars>>                           \* cov:profile-concurrency-only-end
          ELSE
              CliEmitC2S(s, "Close", nextCli,
                  [cliS EXCEPT ![s] = [cs EXCEPT
                      !.closeSent = IF cli.closed THEN keepOr0(@)
                                    ELSE IF item.hasConn THEN ~dead ELSE @,
                      !.buf = IF dead THEN 0 ELSE @]])

\* Application calls RemoteListener.Close() -> closeConnOnly() (purely client-local).
CliListenerClose ==
    /\ ~cli.closed
    /\ ClientCloseAll(cli, cliS)
    /\ UNCHANGED <<c2sWire, obs, srvVars>>

\* ---------------------------------------------------------------------------
\* Client Application Actions: Accept, Read, Multi-Chunk Write, CloseWrite, Close
\* ---------------------------------------------------------------------------

\* App pops next accepted stream from acceptCh (re-checks l.closed before returning c).
CliAppAccept ==
    /\ ~cli.closed /\ Len(cli.acceptCh) > 0
    /\ (Profile = "hol" => (Head(cli.acceptCh) > 2 => \A x \in cli.accepted : cliS[x].closed))
    /\ Cardinality({x \in cli.accepted : ~cliS[x].closed}) < MaxActiveAppStreams
    /\ cli' = [cli EXCEPT !.acceptCh = Tail(@), !.accepted = @ \cup {Head(cli.acceptCh)}]
    /\ UNCHANGED <<wireVars, srvVars, cliS>>

\* App reads buffered inbound chunk from accepted stream s.
CliAppRead(s) ==
    /\ ~cli.closed /\ s \in cli.accepted /\ cliS[s].buf > 0
    /\ cliS' = [cliS EXCEPT ![s].buf = @ - 1]
    /\ UNCHANGED <<wireVars, srvVars, cli>>

\* App Write() chunk Phase 1: acquires writeMu (unless UnlockedWriteAfterClose hazard).
CliWriteBeginChunk(s) ==
    LET cs == cliS[s] IN
    /\ s <= 2 /\ ~cli.closed /\ s \in cli.accepted /\ ~cs.writeDataActive /\ cs.budget > 0
    /\ IF UnlockedWriteAfterClose THEN                                     \* cov:hazard-only-start
           /\ ~cs.closed /\ ~cs.wClosed
           /\ cliS' = [cliS EXCEPT ![s] = [cs EXCEPT !.budget = @ - 1, !.writeDataActive = TRUE]] \* cov:hazard-only-end
       ELSE
           /\ ~cs.writeMuHeld /\ ~cs.closeSent /\ ~cs.wClosed /\ ~cs.closed
           /\ cliS' = [cliS EXCEPT ![s] = [cs EXCEPT !.budget = @ - 1, !.writeMuHeld = TRUE,
                                                     !.writeDataActive = TRUE]]
    /\ UNCHANGED <<wireVars, srvVars, cli>>

\* App CloseWrite() Phase 1: acquires writeMu, checks state, sets wClosed.
CliCloseWriteBegin(s) ==
    LET cs == cliS[s] IN
    /\ ~cli.closed /\ s \in cli.accepted /\ ~cs.closeWriteActive
    /\ ~cs.writeMuHeld /\ ~cs.wClosed /\ ~cs.closeSent /\ ~cs.closed
    /\ cliS' = [cliS EXCEPT ![s] = [cs EXCEPT !.writeMuHeld = TRUE, !.wClosed = TRUE,
                                              !.closeWriteActive = TRUE, !.budget = 0]]
    /\ UNCHANGED <<wireVars, srvVars, cli>>

\* App Write()/CloseWrite() Phase 2: writes Data/CloseWrite (or fails on closed/EPIPE), unlocks writeMu.
CliWriteEmit(s, kind) ==
    LET cs == cliS[s]
        active == IF kind = "Data" THEN cs.writeDataActive ELSE cs.closeWriteActive
        nextMu == IF kind = "Data" /\ UnlockedWriteAfterClose
                  THEN cs.writeMuHeld                                      \* cov:hazard-only
                  ELSE FALSE
        nextSt == [cs EXCEPT !.writeDataActive  = IF kind = "Data" THEN FALSE ELSE @,
                             !.closeWriteActive = IF kind = "CloseWrite" THEN FALSE ELSE @,
                             !.writeMuHeld      = nextMu]
    IN
    /\ active
    /\ ((~cli.closed /\ ~srv.closed) => Len(c2sWire) < MaxWireLen)
    /\ CliEmitC2S(s, kind, cli, [cliS EXCEPT ![s] = nextSt])

\* App Close() Lock 1 (c.mu): marks closed/eof & wakes Read(), leaving stream mapped until Lock 2.
CliAppCloseBegin(s) ==
    /\ ~cli.closed /\ s \in cli.accepted /\ cliS[s].closePhase = "none"
    /\ cli' = [cli EXCEPT !.accepted = @ \ {s}]
    /\ cliS' = [cliS EXCEPT ![s] = [@ EXCEPT !.closed = TRUE, !.eof = FALSE, !.wClosed = FALSE,
                                             !.buf = 0, !.budget = 0, !.closePhase = "unmap"]]
    /\ UNCHANGED <<wireVars, srvVars>>

\* App Close() Lock 2 (l.mu): removeStreamByID(c.id), then hands off to Lock 3 (writeMu).
CliAppCloseUnmap(s) ==
    /\ cliS[s].closePhase = "unmap"
    /\ cliS' = [cliS EXCEPT ![s] = [@ EXCEPT !.open = FALSE, !.closePhase = "emit"]]
    /\ UNCHANGED <<wireVars, srvVars, cli>>

\* App Close() Lock 3 (c.writeMu): emitCloseOnce() (NEVER mutates obs when no frame is emitted).
CliAppEmitClose(s) ==
    LET cs    == cliS[s]
        baseS == [cliS EXCEPT ![s].closePhase = "none"]
        dead  == CliStructDead(s, cli, baseS)
    IN
    /\ cs.closePhase = "emit" /\ ~cs.writeMuHeld
    /\ ((~cs.closeSent /\ ~cs.remoteClosed /\ ~cli.closed /\ ~srv.closed) => Len(c2sWire) < MaxWireLen)
    /\ IF cs.closeSent \/ cs.remoteClosed \/ cli.closed THEN
           LET keep == (cs.closeSent \/ cli.closed) /\ ~dead IN
           /\ cliS' = [cliS EXCEPT ![s] = [cs EXCEPT !.closePhase = "none",
                                                     !.closeSent = IF keep THEN @ ELSE FALSE,
                                                     !.remoteClosed = IF keep THEN @ ELSE FALSE]]
           /\ UNCHANGED <<wireVars, srvVars, cli>>
       ELSE
           CliEmitC2S(s, "Close", cli,
               [cliS EXCEPT ![s] = [cs EXCEPT !.closePhase = "none", !.closeSent = ~dead]])

\* Quiescent terminal stutter when all active work is finished (normal drain or teardown).
Quiescent ==
    /\ \/ (cli.closed /\ srv.closed)
       \/ (\A s \in StreamIDs : srvS[s].state = "unused" \/ (srvS[s].state = "closed" /\ cliS[s].closed))
    /\ Len(c2sWire) = 0 /\ Len(cli.acceptCh) = 0 /\ Len(cli.closeQ) = 0
    /\ (cli.closed \/ Len(s2cWire) = 0)
    /\ cli.senderItem = NoCloseItem /\ cli.blockedOn = 0
    /\ \A s \in StreamIDs :
           /\ srvS[s].outBuf = 0 /\ srvS[s].outFlag = "closed"
           /\ srvS[s].readOp = "done" /\ srvS[s].writeOp = "done"
           /\ ~cliS[s].writeMuHeld /\ ~cliS[s].writeDataActive
           /\ ~cliS[s].closeWriteActive /\ cliS[s].closePhase = "none"
    /\ UNCHANGED vars

Next ==
    \/ SrvAcceptConn
    \/ SrvRecvClientFrame
    \/ SrvReadClientEOF
    \/ \E sendFinal \in BOOLEAN : SrvShutdown(sendFinal)
    \/ CliReadLoopStep
    \/ CliReadLoopEOF
    \/ CliCloseSenderPop
    \/ CliCloseSenderEmit
    \/ CliListenerClose
    \/ CliAppAccept
    \/ \E s \in StreamIDs :
           \/ SrvPumpDataBegin(s)
           \/ \E k \in DataOrCW : SrvPumpEmit(s, k)
           \/ SrvPeerEOFBegin(s)
           \/ SrvPeerEOFComplete(s)
           \/ \E side \in {"read", "write"} : SrvHalfCloseEmitClose(s, side)
           \/ SrvPeerReadErr(s)
           \/ SrvPumpOutPop(s)
           \/ SrvPumpOutWriteOk(s)
           \/ SrvPumpOutWriteErr(s)
           \/ SrvPumpOutOverflow(s)
           \/ SrvPumpOutCloseWrite(s)
           \/ SrvPumpOutCloseWriteFail(s)
           \/ CliAppRead(s)
           \/ CliWriteBeginChunk(s)
           \/ CliCloseWriteBegin(s)
           \/ \E k \in DataOrCW : CliWriteEmit(s, k)
           \/ CliAppCloseBegin(s)
           \/ CliAppCloseUnmap(s)
           \/ CliAppEmitClose(s)
    \/ Quiescent

NextHOL ==
    \/ SrvAcceptConn
    \/ SrvRecvClientFrame
    \/ SrvReadClientEOF
    \/ CliReadLoopStep
    \/ CliCloseSenderPop
    \/ CliCloseSenderEmit
    \/ CliAppAccept
    \/ \E s \in StreamIDs :
           \/ SrvPumpDataBegin(s)
           \/ \E k \in DataOrCW : SrvPumpEmit(s, k)
           \/ SrvPeerEOFBegin(s)
           \/ SrvPeerEOFComplete(s)
           \/ \E side \in {"read", "write"} : SrvHalfCloseEmitClose(s, side)
           \/ SrvPumpOutPop(s)
           \/ SrvPumpOutWriteOk(s)
           \/ SrvPumpOutCloseWrite(s)
           \/ CliAppRead(s)
           \/ CliWriteBeginChunk(s)
           \/ CliCloseWriteBegin(s)
           \/ \E k \in DataOrCW : CliWriteEmit(s, k)
    \/ Quiescent

\* Single composite weak-fairness step: outside Quiescent, every non-stutter step
\* consumes a strictly finite resource, so WF_vars(ProgressStep) is equivalent to
\* per-action WF while keeping TLC liveness checking fast.
ProgressStep ==
    \/ SrvRecvClientFrame
    \/ SrvReadClientEOF
    \/ CliReadLoopStep
    \/ CliReadLoopEOF
    \/ CliCloseSenderPop
    \/ CliCloseSenderEmit
    \/ CliAppAccept
    \/ \E s \in StreamIDs :
           \/ \E k \in DataOrCW : SrvPumpEmit(s, k)
           \/ SrvPeerEOFBegin(s)
           \/ SrvPeerEOFComplete(s)
           \/ \E side \in {"read", "write"} : SrvHalfCloseEmitClose(s, side)
           \/ (srvS[s].state = "closed" /\ SrvPeerReadErr(s))
           \/ SrvPumpOutPop(s)
           \/ SrvPumpOutWriteOk(s)
           \/ (srvS[s].state = "closed" /\ SrvPumpOutWriteErr(s))
           \/ SrvPumpOutOverflow(s)
           \/ SrvPumpOutCloseWrite(s)
           \/ CliAppRead(s)
           \/ CliCloseWriteBegin(s)
           \/ \E k \in DataOrCW : CliWriteEmit(s, k)
           \/ CliAppCloseUnmap(s)
           \/ CliAppEmitClose(s)

Fairness == WF_vars(ProgressStep)
Spec     == Init /\ [][Next]_vars /\ Fairness

\* Adversarial HOL-freedom fairness (MuxListenerBridge_HOLLiveness.cfg):
\* Intentionally EXCLUDES ALL THREE adversarial stall sources:
\*   (1) CliAppAccept (client app stops calling Accept() forever -> acceptCh fills & Stream 3 overflows);
\*   (2) SrvPumpOutPop(1) / SrvPumpOutWriteOk(1) (Stream 1's remote peer stops reading forever);
\*   (3) CliAppRead(1) (Stream 1's client app stops reading forever -> cliS[1].buf fills & stays stuck).
ProgressStepHOLLiveness ==
    \/ SrvAcceptConn
    \/ SrvRecvClientFrame
    \/ SrvReadClientEOF
    \/ CliReadLoopStep
    \/ CliCloseSenderPop
    \/ CliCloseSenderEmit
    \/ \E s \in StreamIDs :
           \/ \E k \in DataOrCW : SrvPumpEmit(s, k)
           \/ SrvPeerEOFBegin(s)
           \/ SrvPeerEOFComplete(s)
           \/ \E side \in {"read", "write"} : SrvHalfCloseEmitClose(s, side)
           \/ (s /= 1 /\ SrvPumpOutPop(s))
           \/ (s /= 1 /\ SrvPumpOutWriteOk(s))
           \/ SrvPumpOutCloseWrite(s)
           \/ (s /= 1 /\ CliAppRead(s))
           \/ CliCloseWriteBegin(s)
           \/ \E k \in DataOrCW : CliWriteEmit(s, k)

FairnessHOLLiveness == WF_vars(ProgressStepHOLLiveness)
SpecHOLLiveness     == Init /\ [][NextHOL]_vars /\ FairnessHOLLiveness

\* ---------------------------------------------------------------------------
\* Complete TypeOK & Non-Vacuous Safety Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ s2cWire \in Seq([kind : S2CKinds, sid : StreamIDs \cup {0}])
    /\ Len(s2cWire) <= MaxWireLen
    /\ c2sWire \in Seq([kind : C2SKinds, sid : StreamIDs])
    /\ Len(c2sWire) <= MaxWireLen
    /\ obs \in ObsRecs
    /\ srv \in SrvRecs
    /\ srvS \in [StreamIDs -> SrvStreamRecs]
    /\ cli \in [acceptCh : Seq(StreamIDs), blockedOn : StreamIDs \cup {0},
                closeQ : Seq(CloseItemRecs), senderItem : {NoCloseItem} \cup CloseItemRecs,
                closed : BOOLEAN, accepted : SUBSET StreamIDs]
    /\ Len(cli.acceptCh) <= AcceptChCap
    /\ Len(cli.closeQ) <= CloseQueueCap
    /\ cliS \in [StreamIDs -> CliStreamRecs]

\* 1. Non-vacuous C2S concurrency invariants (serialized by muxAcceptedConn.writeMu):
NoDataAfterClose           == \A s \in StreamIDs : obs.c2s[s] /= "bad_data_after_close"
NoDataAfterCloseWrite      == \A s \in StreamIDs : obs.c2s[s] /= "bad_data_after_cw"
NoCloseWriteAfterClose     == \A s \in StreamIDs : obs.c2s[s] /= "bad_cw_after_close"
AtMostOneClosePerStream    == \A s \in StreamIDs : obs.c2s[s] /= "bad_dup_close"

\* 2. Non-vacuous S2C concurrency invariants (serialized by s2cMu & SyncFrameWriter.WriteFinal):
NoS2CDataAfterClose            == \A s \in StreamIDs : obs.s2c[s] /= "bad_data_after_close"
NoS2CCloseWriteAfterClose      == \A s \in StreamIDs : obs.s2c[s] /= "bad_cw_after_close"
AtMostOneS2CClosePerStream     == \A s \in StreamIDs : obs.s2c[s] /= "bad_dup_close"
NoS2CFrameAfterListenerClosed  == ~obs.postClosedBad

\* 3. Historical Head-of-Line Deadlock predicate (AcceptBlocksReadLoop = TRUE):
\*    acceptCh is FULL, readLoop is stalled on a new Accept, AND an accepted stream waits on reads.
NoHOLDeadlockState ==
    ~(cli.blockedOn /= 0 /\ Len(cli.acceptCh) = AcceptChCap
      /\ \E s \in cli.accepted : cliS[s].buf = 0 /\ ~cliS[s].eof /\ ~cliS[s].closed)

\* ---------------------------------------------------------------------------
\* Temporal / Liveness Properties
\* ---------------------------------------------------------------------------

StreamsEventuallyClose ==
    \A s \in StreamIDs :
        (srvS[s].state = "open") ~> (srvS[s].state = "closed" /\ (cliS[s].closed \/ cli.closed))

ClientStreamsEventuallyClose ==
    \A s \in StreamIDs :
        cliS[s].open ~> cliS[s].closed

\* Adversarial HOL-freedom liveness (SpecHOLLiveness, all 3 stall sources excluded):
WireAndCloseQueueDrain ==
    /\ (Len(s2cWire) > 0) ~> (Len(s2cWire) = 0 \/ cli.closed)
    /\ (Len(c2sWire) > 0) ~> (Len(c2sWire) = 0 \/ srv.closed)
    /\ (Len(cli.closeQ) > 0) ~> (Len(cli.closeQ) = 0 \/ cli.closed)

ClientHOLActiveStreamProgress ==
    /\ \A s \in {x \in StreamIDs : x <= 2} :
           /\ (s \in cli.accepted /\ ~cliS[s].closed /\ ~cli.closed /\ cliS[s].buf = 0
               /\ \E i \in 1..Len(s2cWire) : s2cWire[i] = Frame("Data", s))
                  ~> (cliS[s].buf > 0 \/ cliS[s].closed \/ cli.closed)
           /\ (s \in cli.accepted /\ srvS[s].state = "open")
                  ~> (cliS[s].eof \/ cliS[s].closed \/ cli.closed)
    /\ (2 \in StreamIDs) =>
           ((2 \in cli.accepted /\ cliS[2].buf > 0) ~> (cliS[2].buf = 0 \/ cli.closed))

ClientHOLExcessRejectedClosesOnServer ==
    \A s \in StreamIDs :
        (cliS[s].closed /\ srvS[s].state = "open") ~> (srvS[s].state = "closed")

ServerHOLPeerStallFreedom ==
    (2 \in StreamIDs) =>
        /\ (srvS[2].outBuf > 0 \/ srvS[2].writeOp = "writing")
               ~> (srvS[2].outBuf = 0 /\ srvS[2].writeOp /= "writing")
        /\ (srvS[2].outFlag = "cw") ~> (srvS[2].outFlag = "closed")
        /\ (2 \in cli.accepted /\ srvS[2].state = "open")
               ~> (srvS[2].state = "closed" /\ (cliS[2].closed \/ cli.closed))

=============================================================================
