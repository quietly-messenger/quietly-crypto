package quietly

// Protocol v2 constants (api/v2/PROTOCOL.md §1, §2). The v1 constants in this
// package stay until the v1 code is removed; no v2 code path reads them.
const (
	// VersionV2 is the protocol version string of v2.
	VersionV2 = "quietly/2"

	// VersionByteV2 is the leading byte of every v2 binary structure.
	VersionByteV2 = 0x02

	// SuiteV2 is the one cryptographic suite of v2 (§2). Algorithms are never
	// negotiated individually; replacing any of them means a new suite number.
	SuiteV2 = 0x0201

	// AccountKeyAlg identifies the algorithm of the account identity key
	// (aik_alg, §3.1). It is separate from the suite, so that a user id, a
	// safety number and a recovery code survive a change of suite.
	AccountKeyAlg = 0x0001
)

// Domain strings of protocol v2 (§2.3). ASCII, no trailing NUL.
const (
	DomainV2UserID          = "quietly/2 user-id"
	DomainV2AccountKey      = "quietly/2 account-key"
	DomainV2DeviceRecord    = "quietly/2 device-record"
	DomainV2DeviceList      = "quietly/2 device-list"
	DomainV2DeviceIdentity  = "quietly/2 device-identity"
	DomainV2PrekeyManifest  = "quietly/2 prekey-manifest"
	DomainV2OneTimePrekey   = "quietly/2 one-time-prekey"
	DomainV2SessionAD       = "quietly/2 session-ad"
	DomainV2Handshake       = "quietly/2 handshake"
	DomainV2Transcript      = "quietly/2 transcript"
	DomainV2SessionTag      = "quietly/2 session-tag"
	DomainV2RatchetRoot     = "quietly/2 ratchet-root"
	DomainV2RatchetMessage  = "quietly/2 ratchet-msg"
	DomainV2SealedSender    = "quietly/2 sealed-sender"
	DomainV2SealedEphemeral = "quietly/2 sealed-ephemeral"
	DomainV2Attachment      = "quietly/2 attachment"
	DomainV2LinkOffer       = "quietly/2 link-offer"
	DomainV2LinkGrant       = "quietly/2 link-grant"
	DomainV2LinkConfirm     = "quietly/2 link-confirm"
	DomainV2SafetyNumber    = "quietly/2 safety-number"
	DomainV2Request         = "quietly/2 request"
	DomainV2AccountSeed     = "quietly/2 account-seed"
	DomainV2Check           = "quietly/2 check"
	DomainV2IdentityReset   = "quietly/2 identity-reset"
	DomainV2AccountDelete   = "quietly/2 account-delete"
	DomainV2PoW             = "quietly/2 pow"
	DomainV2IntroPoW        = "quietly/2 intro-pow"
	DomainV2ServerToServer  = "quietly/2 s2s"
)
