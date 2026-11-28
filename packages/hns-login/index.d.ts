/** What a TXT lookup returns: the values, and whether the resolver validated them with DNSSEC. */
export interface TxtAnswer {
  values: string[];
  authenticated?: boolean;
}

/** Looks up the TXT values at a name, through a Handshake resolver. */
export type LookupTxt = (name: string) => Promise<TxtAnswer | string[]>;

export interface LoginOptions {
  /** The site's origin, e.g. "https://example.com". Version 1 signatures are bound to it. */
  origin: string;
  /** A DNSSEC-validating Handshake resolver: "host", "host:port" or an https:// DNS-over-HTTPS URL. */
  resolver?: string;
  /** Your own lookup, instead of `resolver`. */
  lookupTxt?: LookupTxt;
  /** Where ID managers send people back; on `origin`. Default `<origin>/callback`. */
  callbackUrl?: string;
  /** Accept version 0 responses, which aren't bound to the site. Default false. */
  allowV0?: boolean;
  /** Refuse records the resolver didn't validate with DNSSEC. Default false. */
  requireDnssec?: boolean;
  /** How old a version 1 signature may be, in seconds. Default 300. */
  maxAge?: number;
}

/** What to keep (in the person's session) between start() and finish(). Use it once. */
export interface SignInState {
  name: string;
  challenge: string;
  version: 0 | 1;
  /** The ID manager's origin, from the name's _idmanager record. */
  idManager: string;
  createdAt: number;
}

export interface SignInOk {
  ok: true;
  /** The Handshake name, lower-case. */
  name: string;
  version: 0 | 1;
  /** The credential ID of the passkey that signed, as published in the _auth record. */
  keyId: string;
  /** Whether every record was validated with DNSSEC. */
  dnssec: boolean;
  /** Whether the authenticator verified the user (fingerprint, face or PIN). Always true for version 1. */
  userVerified: boolean;
}

export interface SignInRefused {
  ok: false;
  /** Why, in words you can show. */
  reason: string;
}

export type SignInResult = SignInOk | SignInRefused;

export interface Login {
  origin: string;
  lookupTxt: LookupTxt;
  /** Starts a sign-in: send the person to `url`, keep `state` for finish(). Throws if the name has no ID manager. */
  start(name: string, options?: { version?: 0 | 1 }): Promise<{ url: string; state: SignInState }>;
  /** Checks the callback URL's fragment against the state start() gave. */
  finish(fragment: string, state: SignInState | null | undefined): Promise<SignInResult>;
}

export function createLogin(options: LoginOptions): Login;
export function resolverLookup(server: string): (name: string) => Promise<TxtAnswer>;

export function newRequest(options: { name: string; callbackUrl: string; lookupTxt: LookupTxt; version?: 0 | 1 }): Promise<{ name: string; challenge: string; idManager: string; url: string }>;
export function verifyResponse(fragment: string, options: {
  challenge: string;
  origin: string;
  name?: string;
  lookupTxt: LookupTxt;
  allowV0?: boolean;
  requireDnssec?: boolean;
  maxAge?: number;
  now?: number;
}): Promise<SignInResult>;
export function requestUrl(options: { idManagerUrl: string; name: string; challenge: string; callbackUrl: string; version?: 0 | 1 }): string;
export function v1Binding(fields: { name: string; origin: string; challenge: string; time: number }): string;
export function v1Challenge(fields: { name: string; origin: string; challenge: string; time: number }): Buffer;
export const CHALLENGE_RE: RegExp;
export const V1_TAG: string;

export function prefix(name: string, idManagerHost: string): string;
export function authOwner(name: string, idManagerHost: string): string;
export function parseRecord(value: string): Record<string, string>;
export function idManagerRecord(url: string): string;
export function authRecord(fields: { fingerprint: string; keyId: string; pubKey: string }): string;
export function inspectAuthRecord(value: string): {
  value: string;
  keyId: string;
  fingerprint: string;
  status: 'ok' | 'inconsistent' | 'unreadable' | 'incomplete';
};
