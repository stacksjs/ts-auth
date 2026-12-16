/**
 * WebAuthn TypeScript type definitions
 */

export interface PublicKeyCredentialCreationOptions {
  challenge: Uint8Array
  rp: {
    name: string
    id: string
  }
  user: {
    id: Uint8Array
    name: string
    displayName: string
  }
  pubKeyCredParams: Array<{
    alg: number
    type: string
  }>
  timeout?: number
  attestation?: 'none' | 'indirect' | 'direct'
  authenticatorSelection?: {
    authenticatorAttachment?: 'platform' | 'cross-platform'
    requireResidentKey?: boolean
    residentKey?: 'discouraged' | 'preferred' | 'required'
    userVerification?: 'required' | 'preferred' | 'discouraged'
  }
  excludeCredentials?: Array<{
    /** ArrayBuffer in the browser; base64url string on the JSON wire. */
    id: ArrayBuffer | string
    type: string
    transports?: string[]
  }>
}

export interface PublicKeyCredentialRequestOptions {
  challenge: Uint8Array
  rpId?: string
  allowCredentials?: Array<{
    /** ArrayBuffer in the browser; base64url string on the JSON wire. */
    id: ArrayBuffer | string
    type: string
    transports?: string[]
  }>
  userVerification?: 'required' | 'preferred' | 'discouraged'
  timeout?: number
}

export interface RegistrationCredential {
  id: string
  rawId: ArrayBuffer
  response: AuthenticatorAttestationResponse
  type: string
}

export interface AuthenticationCredential {
  id: string
  rawId: ArrayBuffer
  response: AuthenticatorAssertionResponse
  type: string
}

export interface AuthenticatorAttestationResponse {
  clientDataJSON: ArrayBuffer
  attestationObject: ArrayBuffer
  transports?: string[]
}

export interface AuthenticatorAssertionResponse {
  clientDataJSON: ArrayBuffer
  authenticatorData: ArrayBuffer
  signature: ArrayBuffer
  userHandle: ArrayBuffer | null
}

export interface AttestationObject {
  fmt: string
  attStmt: Record<string, unknown>
  authData: {
    rpIdHash: Uint8Array
    flags: {
      userPresent: boolean
      userVerified: boolean
      backupEligible: boolean
      backupState: boolean
      attestedCredentialData: boolean
      extensionData: boolean
    }
    signCount: number
    credentialPublicKey: ArrayBuffer
  }
}

export type VerifiedRegistrationResponse =
  | {
    verified: true
    registrationInfo: {
      credential: {
        id: string
        publicKey: ArrayBuffer
        counter: number
      }
      credentialType: string
      credentialDeviceType: string
      credentialBackedUp: boolean
    }
  }
  | {
    verified: false
    registrationInfo?: undefined
  }

export type VerifiedAuthenticationResponse =
  | {
    verified: true
    authenticationInfo: {
      newCounter: number
    }
  }
  | {
    verified: false
    authenticationInfo?: undefined
  }
