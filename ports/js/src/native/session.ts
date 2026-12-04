import { type BigNumber, type Bytes, type Datatype, type SessionStore, type Token as CoreToken, SessionAction, Token, _dafny, ev } from '../bundle.js';

// session: one SessionStore value; every rule is SessionApply. JS is
// single-threaded, so no lock is needed around it.

export class Session {
  private store: SessionStore = ev.NewSession;

  private apply(a: Datatype): SessionStore {
    return (this.store = ev.SessionApply(this.store, a));
  }

  beginSession(): BigNumber {
    return this.apply(SessionAction.create_Begin()).dtor_generation;
  }

  publishToken(generation: BigNumber, exportedSecret: Uint8Array, requestEnc: Uint8Array): void {
    this.apply(SessionAction.create_Publish(generation, Token.create_Token(new _dafny.Bytes(exportedSecret), new _dafny.Bytes(requestEnc))));
  }

  clearToken(generation: BigNumber): void {
    this.apply(SessionAction.create_Clear(generation));
  }

  /** The stored token, or undefined. */
  token(): CoreToken | undefined {
    let t = this.store.dtor_token;
    return t.is_Some ? t.dtor_value : undefined;
  }

  // The core's Session trait (PerformSession in ehbp/events.dfy): each method converts at the runtime boundary and calls one binding.
  BeginSession(): BigNumber { return this.beginSession(); }
  PublishToken(generation: BigNumber, exportedSecret: Bytes, requestEnc: Bytes): void { this.publishToken(generation, exportedSecret.toBytes(), requestEnc.toBytes()); }
  ClearToken(generation: BigNumber): void { this.clearToken(generation); }
}
